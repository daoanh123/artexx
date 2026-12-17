package cloudaudit

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"
)

// PrivescRule: a principal has the path when it holds every permission of at
// least one inner set (AND within a set, OR across sets).
type PrivescRule struct {
	ID       string
	Provider string
	Perms    [][]string
	Severity string
	Title    string
}

// Rule tables. AWS entries follow Rhino Security Labs' "AWS IAM Privilege
// Escalation – Methods and Mitigation"; Aliyun RAM and Tencent CAM tables are
// cain-agent's mappings of the same primitives.
var privescRules = []PrivescRule{
	// --- AWS IAM ---
	{"aws:CreatePolicyVersion", "aws", [][]string{{"iam:CreatePolicyVersion"}}, SevCritical, "Can create a new default version of a managed policy (grant itself *:*)"},
	{"aws:SetDefaultPolicyVersion", "aws", [][]string{{"iam:SetDefaultPolicyVersion"}}, SevHigh, "Can switch a policy to an older, more permissive version"},
	{"aws:AttachPolicy", "aws", [][]string{{"iam:AttachUserPolicy"}, {"iam:AttachGroupPolicy"}, {"iam:AttachRolePolicy"}}, SevCritical, "Can attach any managed policy (e.g. AdministratorAccess) to a principal"},
	{"aws:PutInlinePolicy", "aws", [][]string{{"iam:PutUserPolicy"}, {"iam:PutGroupPolicy"}, {"iam:PutRolePolicy"}}, SevCritical, "Can write an arbitrary inline policy on a principal"},
	{"aws:CreateAccessKey", "aws", [][]string{{"iam:CreateAccessKey"}}, SevCritical, "Can create access keys for other users"},
	{"aws:LoginProfile", "aws", [][]string{{"iam:CreateLoginProfile"}, {"iam:UpdateLoginProfile"}}, SevHigh, "Can set console passwords for other users"},
	{"aws:AddUserToGroup", "aws", [][]string{{"iam:AddUserToGroup"}}, SevHigh, "Can add a user to a more privileged group"},
	{"aws:UpdateAssumeRolePolicy", "aws", [][]string{{"iam:UpdateAssumeRolePolicy", "sts:AssumeRole"}}, SevCritical, "Can rewrite a role's trust policy and assume it"},
	{"aws:PassRole-EC2", "aws", [][]string{{"iam:PassRole", "ec2:RunInstances"}}, SevCritical, "Can launch EC2 with a privileged instance profile"},
	{"aws:PassRole-Lambda", "aws", [][]string{{"iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"}, {"iam:PassRole", "lambda:CreateFunction", "lambda:CreateEventSourceMapping"}}, SevCritical, "Can run code in Lambda under a privileged role"},
	{"aws:PassRole-Glue", "aws", [][]string{{"iam:PassRole", "glue:CreateDevEndpoint"}}, SevCritical, "Can create a Glue dev endpoint under a privileged role"},
	{"aws:PassRole-CloudFormation", "aws", [][]string{{"iam:PassRole", "cloudformation:CreateStack"}}, SevCritical, "Can deploy a CloudFormation stack under a privileged role"},
	{"aws:PassRole-DataPipeline", "aws", [][]string{{"iam:PassRole", "datapipeline:CreatePipeline", "datapipeline:PutPipelineDefinition"}}, SevHigh, "Can run a Data Pipeline under a privileged role"},
	{"aws:UpdateLambdaCode", "aws", [][]string{{"lambda:UpdateFunctionCode"}}, SevHigh, "Can replace the code of existing Lambda functions (inherit their role)"},
	{"aws:UpdateGlueEndpoint", "aws", [][]string{{"glue:UpdateDevEndpoint"}}, SevHigh, "Can add an SSH key to an existing Glue dev endpoint (inherit its role)"},
	{"aws:SSM-Exec", "aws", [][]string{{"ssm:SendCommand"}, {"ssm:StartSession"}}, SevHigh, "Can run commands on EC2 instances (steal instance role credentials)"},
	{"aws:Wildcard", "aws", [][]string{{"iam:*"}}, SevCritical, "Full IAM control"},
	// --- Aliyun RAM ---
	{"ram:PassRole-to-Compute", "aliyun", [][]string{{"ram:PassRole", "fc:CreateFunction"}, {"ram:PassRole", "ecs:RunInstances"}}, SevCritical, "Can pass a role to new functions/instances and run code with it"},
	{"ram:AttachPolicy", "aliyun", [][]string{{"ram:AttachPolicyToUser"}, {"ram:AttachPolicyToGroup"}, {"ram:AttachPolicyToRole"}}, SevCritical, "Can attach any policy (e.g. AdministratorAccess) to a controllable entity"},
	{"ram:CreatePolicyVersion", "aliyun", [][]string{{"ram:CreatePolicyVersion"}}, SevCritical, "Can create a new default version of a custom policy"},
	{"ram:CreateAccessKey", "aliyun", [][]string{{"ram:CreateAccessKey"}}, SevCritical, "Can create AccessKeys for any user"},
	{"ram:LoginProfile-Hijack", "aliyun", [][]string{{"ram:CreateLoginProfile"}, {"ram:UpdateLoginProfile"}}, SevHigh, "Can create/modify console logins of other users"},
	{"ram:AddUserToGroup", "aliyun", [][]string{{"ram:AddUserToGroup"}}, SevHigh, "Can add a user to a more privileged group"},
	{"ram:AssumeRole-Chain", "aliyun", [][]string{{"sts:AssumeRole"}}, SevHigh, "Can assume roles (role chaining if a privileged role trusts this entity)"},
	// --- Tencent CAM ---
	{"cam:AttachPolicy", "tencent", [][]string{{"cam:AttachUserPolicy"}, {"cam:AttachGroupPolicy"}, {"cam:AttachRolePolicy"}}, SevCritical, "Can attach any policy to a user/group/role"},
	{"cam:CreateAccessKey", "tencent", [][]string{{"cam:CreateAccessKey"}}, SevCritical, "Can create API keys for other sub-users"},
	{"cam:PassRole", "tencent", [][]string{{"cam:PassRole", "scf:CreateFunction"}, {"cam:PassRole", "cvm:RunInstances"}}, SevCritical, "Can pass a role to new SCF functions/CVM instances"},
	{"cam:LoginProfile", "tencent", [][]string{{"cam:UpdateLoginProfile"}, {"cam:CreateLoginProfile"}}, SevHigh, "Can set console logins of other sub-users"},
	{"cam:AddUserToGroup", "tencent", [][]string{{"cam:AddUserToGroup"}}, SevHigh, "Can add a user to a more privileged group"},
	{"cam:AssumeRole", "tencent", [][]string{{"sts:AssumeRole"}}, SevHigh, "Can assume roles (role chaining)"},
}

// Rules returns the IAM rule table (read-only copy).
func Rules() []PrivescRule { return append([]PrivescRule{}, privescRules...) }

// actionSet holds allowed action patterns, lower-cased (may contain * and ?).
type actionSet []string

func (s actionSet) admin() bool {
	for _, a := range s {
		if a == "*" || a == "*:*" {
			return true
		}
	}
	return false
}

// covers reports whether any granted pattern matches the permission.
func (s actionSet) covers(perm string) bool {
	p := strings.ToLower(perm)
	for _, a := range s {
		if a == p {
			return true
		}
		if strings.ContainsAny(a, "*?") {
			if ok, _ := path.Match(a, p); ok {
				return true
			}
		}
	}
	return false
}

func (r PrivescRule) matches(s actionSet) bool {
	if s.admin() {
		return true
	}
	for _, set := range r.Perms {
		all := true
		for _, p := range set {
			if !s.covers(p) {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}

// policyActions extracts allowed Action patterns from a policy document. The
// document may be an object, a JSON string or a URL-encoded JSON string (as
// in raw IAM API output). Deny / NotAction statements are skipped.
func policyActions(doc any) actionSet {
	switch v := doc.(type) {
	case string:
		s := strings.TrimSpace(v)
		if !strings.HasPrefix(s, "{") {
			if u, err := url.QueryUnescape(s); err == nil {
				s = u
			}
		}
		var obj any
		if json.Unmarshal([]byte(s), &obj) != nil {
			return nil
		}
		return policyActions(obj)
	case map[string]any:
		var out actionSet
		stmts := v["Statement"]
		if stmts == nil {
			stmts = v["statement"]
		}
		var list []any
		switch st := stmts.(type) {
		case []any:
			list = st
		case map[string]any:
			list = []any{st}
		}
		for _, raw := range list {
			st, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			eff := st["Effect"]
			if eff == nil {
				eff = st["effect"]
			}
			if lower(fmt.Sprint(eff)) != "allow" {
				continue
			}
			act := st["Action"]
			if act == nil {
				act = st["action"]
			}
			switch a := act.(type) {
			case string:
				out = append(out, lower(a))
			case []any:
				for _, x := range a {
					if s, ok := x.(string); ok {
						out = append(out, lower(s))
					}
				}
			}
		}
		return out
	}
	return nil
}

// iamEntity is one principal and the union of its policy documents.
type iamEntity struct {
	Name    string
	Type    string
	Actions actionSet
}

// AnalyzeIAM accepts any of:
//   - a single policy document {"Statement": [...]}
//   - {"entities": [{"name","type","policies": [doc, ...]}]}
//   - AWS `aws iam get-account-authorization-details` output
//
// provider ("aws", "aliyun", "tencent" or "" to detect from action prefixes)
// picks the rule table.
func AnalyzeIAM(content []byte, provider string) (*Result, error) {
	var root any
	if err := json.Unmarshal(content, &root); err != nil {
		return nil, fmt.Errorf("input is not JSON: %w", err)
	}
	obj, ok := root.(map[string]any)
	if !ok {
		return nil, errors.New("input must be a JSON object")
	}
	var ents []iamEntity
	switch {
	case obj["UserDetailList"] != nil || obj["RoleDetailList"] != nil || obj["GroupDetailList"] != nil:
		ents = awsAuthDetails(obj)
	case obj["entities"] != nil:
		list, _ := obj["entities"].([]any)
		for i, raw := range list {
			e, _ := raw.(map[string]any)
			if e == nil {
				continue
			}
			name := strings.TrimSpace(fmt.Sprint(e["name"]))
			if name == "" || name == "<nil>" {
				name = fmt.Sprintf("entity-%d", i+1)
			}
			typ, _ := e["type"].(string)
			var acts actionSet
			pols, _ := e["policies"].([]any)
			for _, p := range pols {
				acts = append(acts, policyActions(p)...)
			}
			ents = append(ents, iamEntity{Name: name, Type: typ, Actions: acts})
		}
	case obj["Statement"] != nil || obj["statement"] != nil:
		ents = []iamEntity{{Name: "policy", Type: "policy", Actions: policyActions(obj)}}
	default:
		return nil, errors.New("unrecognized IAM input: expected a policy document, {\"entities\": [...]} or get-account-authorization-details output")
	}
	if provider == "" {
		provider = detectProvider(ents)
	}
	res := &Result{Kind: KindIAM, Provider: provider, Graph: newGraph()}
	for _, e := range ents {
		admin := e.Actions.admin()
		if admin {
			f := Finding{RuleID: provider + ":FullAdmin", Severity: SevCritical, Resource: e.Name,
				Title:    "Principal already has full administrator rights (Action \"*\")",
				Evidence: map[string]any{"entity_type": e.Type}}
			res.Findings = append(res.Findings, f)
			res.Graph.addEscalation(e.Name, f.RuleID, SevCritical)
			continue
		}
		for _, r := range privescRules {
			if r.Provider != provider || !r.matches(e.Actions) {
				continue
			}
			res.Findings = append(res.Findings, Finding{
				RuleID: r.ID, Severity: r.Severity, Resource: e.Name, Title: r.Title,
				Evidence: map[string]any{"entity_type": e.Type, "required": r.Perms, "granted": capList(uniqSorted(e.Actions), 25)},
			})
			res.Graph.addEscalation(e.Name, r.ID, r.Severity)
		}
	}
	if len(ents) == 0 {
		res.Warnings = append(res.Warnings, "no principals found in input")
	}
	res.finish()
	return res, nil
}

func capList(in []string, n int) []string {
	if len(in) > n {
		return append(in[:n:n], fmt.Sprintf("… +%d", len(in)-n))
	}
	return in
}

func detectProvider(ents []iamEntity) string {
	count := map[string]int{}
	for _, e := range ents {
		for _, a := range e.Actions {
			switch {
			case strings.HasPrefix(a, "ram:"), strings.HasPrefix(a, "ecs:"), strings.HasPrefix(a, "oss:"), strings.HasPrefix(a, "fc:"):
				count["aliyun"]++
			case strings.HasPrefix(a, "cam:"), strings.HasPrefix(a, "cvm:"), strings.HasPrefix(a, "cos:"), strings.HasPrefix(a, "scf:"):
				count["tencent"]++
			case strings.HasPrefix(a, "iam:"), strings.HasPrefix(a, "ec2:"), strings.HasPrefix(a, "s3:"), strings.HasPrefix(a, "lambda:"):
				count["aws"]++
			}
		}
	}
	best, n := "aws", 0
	for _, p := range []string{"aws", "aliyun", "tencent"} {
		if count[p] > n {
			best, n = p, count[p]
		}
	}
	return best
}

// awsAuthDetails flattens get-account-authorization-details output: inline
// policies, attached managed policies (default version) and group policies
// inherited by users.
func awsAuthDetails(obj map[string]any) []iamEntity {
	managed := map[string]actionSet{}
	if pols, ok := obj["Policies"].([]any); ok {
		for _, raw := range pols {
			p, _ := raw.(map[string]any)
			if p == nil {
				continue
			}
			arn, _ := p["Arn"].(string)
			vers, _ := p["PolicyVersionList"].([]any)
			for _, rv := range vers {
				v, _ := rv.(map[string]any)
				if v != nil && v["IsDefaultVersion"] == true {
					managed[arn] = policyActions(v["Document"])
				}
			}
		}
	}
	attached := func(m map[string]any) actionSet {
		var out actionSet
		list, _ := m["AttachedManagedPolicies"].([]any)
		for _, raw := range list {
			a, _ := raw.(map[string]any)
			if a == nil {
				continue
			}
			arn, _ := a["PolicyArn"].(string)
			if acts, ok := managed[arn]; ok {
				out = append(out, acts...)
			} else if strings.HasSuffix(arn, ":policy/AdministratorAccess") {
				out = append(out, "*")
			} else if strings.HasSuffix(arn, ":policy/IAMFullAccess") {
				out = append(out, "iam:*")
			}
		}
		return out
	}
	inline := func(m map[string]any, key string) actionSet {
		var out actionSet
		list, _ := m[key].([]any)
		for _, raw := range list {
			p, _ := raw.(map[string]any)
			if p != nil {
				out = append(out, policyActions(p["PolicyDocument"])...)
			}
		}
		return out
	}
	groups := map[string]actionSet{}
	var ents []iamEntity
	if list, ok := obj["GroupDetailList"].([]any); ok {
		for _, raw := range list {
			g, _ := raw.(map[string]any)
			if g == nil {
				continue
			}
			name, _ := g["GroupName"].(string)
			acts := append(inline(g, "GroupPolicyList"), attached(g)...)
			groups[name] = acts
			ents = append(ents, iamEntity{Name: "group/" + name, Type: "group", Actions: acts})
		}
	}
	if list, ok := obj["UserDetailList"].([]any); ok {
		for _, raw := range list {
			u, _ := raw.(map[string]any)
			if u == nil {
				continue
			}
			name, _ := u["UserName"].(string)
			acts := append(inline(u, "UserPolicyList"), attached(u)...)
			if gl, ok := u["GroupList"].([]any); ok {
				for _, g := range gl {
					if gs, ok := g.(string); ok {
						acts = append(acts, groups[gs]...)
					}
				}
			}
			ents = append(ents, iamEntity{Name: "user/" + name, Type: "user", Actions: acts})
		}
	}
	if list, ok := obj["RoleDetailList"].([]any); ok {
		for _, raw := range list {
			r, _ := raw.(map[string]any)
			if r == nil {
				continue
			}
			name, _ := r["RoleName"].(string)
			if strings.HasPrefix(fmt.Sprint(r["Path"]), "/aws-service-role/") {
				continue // AWS-managed service-linked roles are not attacker-controllable
			}
			acts := append(inline(r, "RolePolicyList"), attached(r)...)
			ents = append(ents, iamEntity{Name: "role/" + name, Type: "role", Actions: acts})
		}
	}
	sort.SliceStable(ents, func(i, j int) bool { return ents[i].Name < ents[j].Name })
	return ents
}
