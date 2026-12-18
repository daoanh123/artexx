// Package scout turns discovered endpoints into targeted vulnerability
// hypotheses with fixed rules and no LLM call, after cain-agent's scout:
// between recon and testing, agents get a short list of "test X on endpoint
// Y because Z" instead of loading every skill, which saves tokens and keeps
// them from converging early on one idea. Matching is conservative: an
// endpoint with no signal yields no hypothesis.
package scout

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

type Hypothesis struct {
	Endpoint string `json:"endpoint"`
	Class    string `json:"class"`
	Signal   string `json:"signal"` // what in the endpoint triggered it
	Test     string `json:"test"`   // first concrete check
	Skill    string `json:"skill"`  // skill to load for the full method
	Priority int    `json:"priority"`
}

type rule struct {
	class, test, skill string
	priority           int
	path               *regexp.Regexp // matched against the lower-cased path
	params             *regexp.Regexp // matched against each lower-cased parameter name
	methods            string         // optional: only for these methods (e.g. "POST PUT PATCH")
}

var rules = []rule{
	{class: "IDOR / broken object authorization", priority: 9, skill: "hunt-idor",
		params: regexp.MustCompile(`^(id|uid|user_?id|account_?id|order_?id|invoice_?id|doc(ument)?_?id|file_?id|customer_?id|profile_?id|org_?id|tenant_?id|.*_id)$`),
		path:   regexp.MustCompile(`/(users?|accounts?|orders?|invoices?|documents?|files?|profiles?|customers?|tickets?|messages?)/((\d+|[0-9a-f-]{8,}|\{[^}]+\}|:[a-z_]+)(/|$)|$)`),
		test:   "Replay with a second account's session using compare_access (mode=read); try sequential and other users' ids."},
	{class: "SSRF / open redirect", priority: 9, skill: "hunt-ssrf",
		params: regexp.MustCompile(`^(url|uri|link|src|source|dest|destination|target|redirect(_?ur[il])?|return(_?url|_?to)?|next|continue|callback|webhook|feed|proxy|image_?url|host|domain|endpoint)$`),
		test:   "Point it at a collaborator/OOB host, then at internal addresses (127.0.0.1, 169.254.169.254); check redirects with //evil.tld and encoded variants."},
	{class: "Path traversal / LFI", priority: 8, skill: "hunt-lfi",
		params: regexp.MustCompile(`^(file|filename|file_?path|path|dir|folder|doc|document|template|page|include|lang|locale|view|download|attachment)$`),
		path:   regexp.MustCompile(`/(download|export|files?|static|attachments?|view|preview|render)(/|$)`),
		test:   "Try ../ sequences, absolute paths, URL/double encoding and null bytes; look for /etc/passwd or win.ini content."},
	{class: "SQL / NoSQL injection", priority: 7, skill: "hunt-sqli",
		params: regexp.MustCompile(`^(q|query|search|s|keyword|filter|where|sort|sort_?by|order|order_?by|column|fields?|group|category|cat|status|type|name|email)$`),
		test:   "Send quote/boolean/time-based payloads and compare responses; for sort/order try column names and CASE expressions."},
	{class: "Reflected / stored XSS", priority: 6, skill: "hunt-xss",
		params: regexp.MustCompile(`^(q|query|search|s|keyword|message|msg|comment|text|title|name|desc(ription)?|content|body|bio|error|callback|jsonp)$`),
		test:   "Inject a unique marker, find where it is reflected (HTML, attribute, JS, JSON) and break out of that context."},
	{class: "OS command injection", priority: 8, skill: "hunt-rce",
		params: regexp.MustCompile(`^(cmd|command|exec|execute|run|ping|ip|host(name)?|addr(ess)?|daemon|process|shell|arg|args|option)$`),
		path:   regexp.MustCompile(`/(ping|traceroute|exec|run|diagnostic|tools?/(ping|dns|whois))(/|$)`),
		test:   "Append ;id, |id, $(id), backticks and time delays (sleep 5); use an OOB DNS lookup when output is blind."},
	{class: "Server-side template injection", priority: 7, skill: "hunt-ssti",
		params: regexp.MustCompile(`^(template|tpl|theme|layout|preview|render|format|email_?body|subject)$`),
		test:   "Send {{7*7}}, ${7*7}, <%= 7*7 %>, #{7*7} and look for 49."},
	{class: "Unrestricted file upload", priority: 8, skill: "hunt-file-upload",
		path:    regexp.MustCompile(`/(upload|uploads|import|avatar|attachments?|media|images?)(/|$)`),
		methods: "POST PUT",
		test:    "Upload polyglots (svg with script, html, php/jsp/aspx), double extensions and wrong Content-Type; check where the file is served."},
	{class: "XXE", priority: 7, skill: "hunt-xxe",
		path: regexp.MustCompile(`(\.xml$|/(soap|xmlrpc|wsdl|saml|sso/acs|rss|feed|import))`),
		test: "Send an XML body with an external entity to an OOB host and to file:///etc/passwd; try SVG/DOCX uploads too."},
	{class: "GraphQL abuse", priority: 7, skill: "hunt-graphql",
		path: regexp.MustCompile(`/(graphql|graphiql|gql|api/graphql|v\d/graphql)(/|$)`),
		test: "Run introspection, then test field-level authorization, batching/aliasing for brute force and nested-query DoS limits."},
	{class: "Exposed admin / debug / actuator", priority: 8, skill: "hunt-api-misconfig",
		path: regexp.MustCompile(`/(admin|administrator|internal|debug|actuator|metrics|env|heapdump|swagger|api-docs|openapi|console|phpinfo|server-status|_profiler|\.git|\.env)(/|$|\.)`),
		test: "Request it unauthenticated and with a low-privilege session; look for config, secrets, heap dumps or admin actions."},
	{class: "Authentication flaws", priority: 7, skill: "hunt-auth-bypass",
		path: regexp.MustCompile(`/(login|signin|sign-in|auth|authenticate|session|token|refresh|logout|register|signup|sso|2fa|mfa|otp|verify)(/|$)`),
		test: "Check rate limiting, user enumeration, response manipulation, token reuse after logout, MFA skip and default credentials."},
	{class: "Password reset / account takeover", priority: 8, skill: "hunt-forgot-password",
		path: regexp.MustCompile(`/(forgot|reset|recover|password|change-?email|confirm)(/|-|$)`),
		test: "Test Host-header poisoning of the reset link, token leakage/reuse/predictability and changing another user's email."},
	{class: "OAuth / SSO misconfiguration", priority: 7, skill: "hunt-oauth",
		path:   regexp.MustCompile(`/(oauth|oauth2|authorize|callback|openid|\.well-known/openid|saml)(/|$)`),
		params: regexp.MustCompile(`^(redirect_uri|state|response_type|client_id|code|id_token)$`),
		test:   "Tamper redirect_uri (subdomains, paths, encoded), drop or reuse state, and swap response_type to leak tokens."},
	{class: "Mass assignment / privilege fields", priority: 7, skill: "hunt-business-logic",
		params:  regexp.MustCompile(`^(role|roles|is_?admin|admin|permissions?|group|plan|tier|verified|is_?verified|balance|credits?|owner|owner_?id|status)$`),
		methods: "POST PUT PATCH",
		test:    "Add or change privilege fields in the JSON body (role=admin, is_admin=true, balance) and see whether they persist."},
	{class: "Business logic (price/quantity)", priority: 7, skill: "hunt-business-logic",
		params: regexp.MustCompile(`^(price|amount|total|qty|quantity|discount|coupon|promo|voucher|currency|points|fee|tip)$`),
		test:   "Try negative, zero, huge and decimal values, reuse coupons concurrently and change currency mid-flow."},
	{class: "Race condition", priority: 6, skill: "hunt-race-condition",
		path:    regexp.MustCompile(`/(redeem|transfer|withdraw|checkout|apply-?coupon|vote|like|claim|invite|purchase)(/|$)`),
		methods: "POST PUT",
		test:    "Send 20-50 identical requests in one burst (single-packet attack) and check for double spending."},
	{class: "WebSocket hijacking", priority: 6, skill: "hunt-websocket",
		path: regexp.MustCompile(`(^wss?:|/(ws|wss|websocket|socket\.io|sockjs|cable|hub)(/|$))`),
		test: "Open the socket from a foreign Origin with the victim's cookies (CSWSH) and test message-level authorization."},
	{class: "API version / shadow endpoint", priority: 5, skill: "hunt-shadow-api",
		path: regexp.MustCompile(`/v\d+/`),
		test: "Replay the same call on older/newer versions (v1↔v2, /internal/, /beta/) where checks are often missing."},
	{class: "JWT handling", priority: 6, skill: "hunt-jwt-crypto",
		params: regexp.MustCompile(`^(jwt|token|access_?token|id_?token|auth)$`),
		test:   "Try alg=none, HS/RS confusion, weak secrets, kid injection and expired-token acceptance."},
	{class: "CORS misconfiguration", priority: 4, skill: "hunt-cors",
		path: regexp.MustCompile(`^/api(/|$)`),
		test: "Send Origin: https://evil.tld and null; credentialed reflection of an arbitrary origin is exploitable."},
}

// Generate returns hypotheses for the given endpoints (absolute URLs or
// paths, optionally prefixed by an HTTP method such as "POST /api/x").
// Results are de-duplicated per (endpoint, class) and sorted by priority.
func Generate(endpoints []string, max int) []Hypothesis {
	seen := map[string]bool{}
	var out []Hypothesis
	for _, raw := range endpoints {
		method, target := splitMethod(strings.TrimSpace(raw))
		if target == "" {
			continue
		}
		path, params := pathAndParams(target)
		lp := strings.ToLower(path)
		for _, r := range rules {
			if r.methods != "" && method != "" && !strings.Contains(r.methods, method) {
				continue
			}
			signal := ""
			if r.path != nil {
				if m := r.path.FindString(lp); m != "" {
					signal = "path " + strings.Trim(m, "/")
				}
			}
			if signal == "" && r.params != nil {
				for _, p := range params {
					if r.params.MatchString(strings.ToLower(p)) {
						signal = "parameter " + p
						break
					}
				}
			}
			if signal == "" {
				continue
			}
			key := target + "|" + r.class
			if seen[key] {
				continue
			}
			seen[key] = true
			ep := target
			if method != "" {
				ep = method + " " + target
			}
			out = append(out, Hypothesis{Endpoint: ep, Class: r.class, Signal: signal, Test: r.test, Skill: r.skill, Priority: r.priority})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Priority > out[j].Priority })
	if max > 0 && len(out) > max {
		out = out[:max]
	}
	return out
}

func splitMethod(s string) (string, string) {
	if i := strings.IndexByte(s, ' '); i > 0 {
		m := strings.ToUpper(s[:i])
		switch m {
		case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
			return m, strings.TrimSpace(s[i+1:])
		}
	}
	return "", s
}

var templParam = regexp.MustCompile(`\{([A-Za-z_][\w]*)\}|:([A-Za-z_][\w]*)`)

func pathAndParams(target string) (string, []string) {
	var params []string
	path := target
	if u, err := url.Parse(target); err == nil {
		path = u.Path
		if u.Scheme == "ws" || u.Scheme == "wss" {
			path = u.Scheme + ":" + u.Path
		}
		for k := range u.Query() {
			params = append(params, k)
		}
	} else if i := strings.IndexByte(target, '?'); i >= 0 {
		path = target[:i]
		for _, kv := range strings.Split(target[i+1:], "&") {
			params = append(params, strings.SplitN(kv, "=", 2)[0])
		}
	}
	for _, m := range templParam.FindAllStringSubmatch(path, -1) {
		if m[1] != "" {
			params = append(params, m[1])
		} else {
			params = append(params, m[2])
		}
	}
	sort.Strings(params)
	return path, params
}
