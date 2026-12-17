package cloudaudit

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// TFFile is one Terraform file handed to AnalyzeTerraform.
type TFFile struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

type tfBlock struct {
	File, Type, Name, Body string
	Line                   int
}

var tfResourceRe = regexp.MustCompile(`(?m)^\s*resource\s+"([^"]+)"\s+"([^"]+)"\s*\{`)

// tfBlocks extracts top-level resource blocks with brace matching that skips
// strings, comments and heredocs well enough for static checks.
func tfBlocks(f TFFile) []tfBlock {
	src := f.Content
	var out []tfBlock
	for _, m := range tfResourceRe.FindAllStringSubmatchIndex(src, -1) {
		start := m[1] // just after '{'
		depth := 1
		i := start
		inStr := false
		for i < len(src) && depth > 0 {
			c := src[i]
			switch {
			case inStr:
				if c == '\\' {
					i++
				} else if c == '"' {
					inStr = false
				}
			case c == '"':
				inStr = true
			case c == '#' || (c == '/' && i+1 < len(src) && src[i+1] == '/'):
				for i < len(src) && src[i] != '\n' {
					i++
				}
			case c == '{':
				depth++
			case c == '}':
				depth--
			}
			i++
		}
		out = append(out, tfBlock{
			File: f.Name, Type: src[m[2]:m[3]], Name: src[m[4]:m[5]],
			Body: src[start:max(start, i-1)], Line: strings.Count(src[:m[0]], "\n") + 1,
		})
	}
	return out
}

func tfAttr(body, name string) (string, bool) {
	re := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(name) + `\s*=\s*("([^"]*)"|[^\s#]+)`)
	m := re.FindStringSubmatch(body)
	if m == nil {
		return "", false
	}
	if m[2] != "" || strings.HasPrefix(m[1], `"`) {
		return m[2], true
	}
	return m[1], true
}

type tfCheck struct {
	ID       string
	Severity string
	Title    string
	Types    []string
	Check    func(b tfBlock) (bool, string)
}

func attrIn(attr string, vals ...string) func(b tfBlock) (bool, string) {
	return func(b tfBlock) (bool, string) {
		v, ok := tfAttr(b.Body, attr)
		if !ok {
			return false, ""
		}
		for _, x := range vals {
			if strings.EqualFold(v, x) {
				return true, fmt.Sprintf("%s = %q", attr, v)
			}
		}
		return false, ""
	}
}

var (
	reAllUsers      = regexp.MustCompile(`"(allUsers|allAuthenticatedUsers)"`)
	reWildAction    = regexp.MustCompile(`(?i)"?Action"?\s*[:=]\s*\[?\s*"\*(:\*)?"`)
	reWildResource  = regexp.MustCompile(`(?i)"?Resource"?\s*[:=]\s*\[?\s*"\*"`)
	reIAMAction     = regexp.MustCompile(`(?i)"((?:iam|ram|cam|sts|lambda|ec2|ssm|glue|cloudformation|fc|ecs|scf|cvm|datapipeline):[A-Za-z*?]+)"`)
	reOpenCIDR      = regexp.MustCompile(`"0\.0\.0\.0/0"|"::/0"`)
	reHardSecret    = regexp.MustCompile(`(?m)^\s*(access_key|secret_key|secret_id|password|token|client_secret)\s*=\s*"([^"$]{8,})"`)
	reAdminAttach   = regexp.MustCompile(`(?i)(policy/AdministratorAccess|"AdministratorAccess"|"QcloudAccessForAdmin"|"AdministratorAccess"|policy_name\s*=\s*"AdministratorAccess")`)
	rePortField     = regexp.MustCompile(`(?m)^\s*(from_port|to_port|port_range)\s*=\s*"?([0-9/\-]+)"?`)
	reIngressBlocks = regexp.MustCompile(`(?s)ingress\s*\{.*?\}`)
)

var tfChecks = []tfCheck{
	{"tf:aws-s3-public-acl", SevHigh, "S3 bucket ACL allows public access", []string{"aws_s3_bucket", "aws_s3_bucket_acl"}, attrIn("acl", "public-read", "public-read-write", "authenticated-read")},
	{"tf:aws-s3-public-access-block-off", SevMedium, "S3 public access block is disabled", []string{"aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block"}, func(b tfBlock) (bool, string) {
		for _, a := range []string{"block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"} {
			if v, ok := tfAttr(b.Body, a); ok && v == "false" {
				return true, a + " = false"
			}
		}
		return false, ""
	}},
	{"tf:aliyun-oss-public-acl", SevHigh, "OSS bucket ACL allows public access", []string{"alicloud_oss_bucket", "alicloud_oss_bucket_acl"}, attrIn("acl", "public-read", "public-read-write")},
	{"tf:tencent-cos-public-acl", SevHigh, "COS bucket ACL allows public access", []string{"tencentcloud_cos_bucket"}, attrIn("acl", "public-read", "public-read-write")},
	{"tf:huawei-obs-public-acl", SevHigh, "OBS bucket ACL allows public access", []string{"huaweicloud_obs_bucket"}, attrIn("acl", "public-read", "public-read-write", "public-read-delivered", "public-read-write-delivered")},
	{"tf:azure-container-public", SevHigh, "Azure storage container allows anonymous access", []string{"azurerm_storage_container"}, attrIn("container_access_type", "blob", "container")},
	{"tf:azure-storage-public-blob", SevMedium, "Azure storage account allows public blob access", []string{"azurerm_storage_account"}, attrIn("allow_nested_items_to_be_public", "true")},
	{"tf:gcp-bucket-public", SevHigh, "GCS bucket grants allUsers / allAuthenticatedUsers", []string{"google_storage_bucket_iam_member", "google_storage_bucket_iam_binding", "google_storage_bucket_acl", "google_storage_default_object_acl"}, func(b tfBlock) (bool, string) {
		if m := reAllUsers.FindString(b.Body); m != "" {
			return true, "member " + m
		}
		return false, ""
	}},
	{"tf:iam-admin-wildcard", SevCritical, "Policy allows Action \"*\" on Resource \"*\"", []string{"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy", "alicloud_ram_policy", "tencentcloud_cam_policy", "huaweicloud_identity_role", "aws_iam_policy_document"}, func(b tfBlock) (bool, string) {
		if reWildAction.MatchString(b.Body) && reWildResource.MatchString(b.Body) {
			return true, `Action "*" + Resource "*"`
		}
		return false, ""
	}},
	{"tf:iam-admin-attach", SevCritical, "Administrator policy attached to a principal", []string{"aws_iam_user_policy_attachment", "aws_iam_role_policy_attachment", "aws_iam_group_policy_attachment", "aws_iam_policy_attachment", "alicloud_ram_user_policy_attachment", "alicloud_ram_role_policy_attachment", "alicloud_ram_group_policy_attachment", "tencentcloud_cam_user_policy_attachment", "tencentcloud_cam_role_policy_attachment"}, func(b tfBlock) (bool, string) {
		if m := reAdminAttach.FindString(b.Body); m != "" {
			return true, m
		}
		return false, ""
	}},
	{"tf:sg-open-admin-port", SevHigh, "Security group opens SSH/RDP/all ports to the internet", []string{"aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule", "alicloud_security_group_rule", "tencentcloud_security_group_rule", "huaweicloud_networking_secgroup_rule"}, func(b tfBlock) (bool, string) {
		bodies := reIngressBlocks.FindAllString(b.Body, -1)
		if b.Type != "aws_security_group" {
			if t, ok := tfAttr(b.Body, "type"); ok && !strings.EqualFold(t, "ingress") {
				return false, ""
			}
			if d, ok := tfAttr(b.Body, "direction"); ok && !strings.EqualFold(d, "ingress") {
				return false, ""
			}
			bodies = []string{b.Body}
		}
		for _, body := range bodies {
			if !reOpenCIDR.MatchString(body) {
				continue
			}
			ports := rePortField.FindAllStringSubmatch(body, -1)
			if len(ports) == 0 {
				return true, "0.0.0.0/0, no port restriction"
			}
			for _, p := range ports {
				for _, x := range strings.FieldsFunc(p[2], func(r rune) bool { return r == '/' || r == '-' }) {
					if x == "22" || x == "3389" || x == "0" || x == "-1" || x == "1" || x == "65535" {
						return true, fmt.Sprintf("0.0.0.0/0, %s = %s", p[1], p[2])
					}
				}
			}
		}
		return false, ""
	}},
	{"tf:db-public", SevHigh, "Database instance is publicly accessible", []string{"aws_db_instance", "aws_rds_cluster_instance", "alicloud_db_instance"}, attrIn("publicly_accessible", "true")},
	{"tf:db-unencrypted", SevMedium, "Database storage is not encrypted", []string{"aws_db_instance", "aws_rds_cluster"}, attrIn("storage_encrypted", "false")},
	{"tf:ec2-imdsv1", SevMedium, "Instance allows IMDSv1 (SSRF → credential theft)", []string{"aws_instance", "aws_launch_template"}, func(b tfBlock) (bool, string) {
		if strings.Contains(b.Body, "metadata_options") {
			if v, ok := tfAttr(b.Body, "http_tokens"); ok && v == "optional" {
				return true, `http_tokens = "optional"`
			}
			return false, ""
		}
		return false, ""
	}},
}

// AnalyzeTerraform runs the static checks over the given files.
func AnalyzeTerraform(files []TFFile) (*Result, error) {
	res := &Result{Kind: KindTerraform}
	blocks := 0
	for _, f := range files {
		// Hard-coded secrets anywhere in the file (provider blocks included).
		for _, m := range reHardSecret.FindAllStringSubmatchIndex(f.Content, -1) {
			key := f.Content[m[2]:m[3]]
			res.Findings = append(res.Findings, Finding{
				RuleID: "tf:hardcoded-secret", Severity: SevHigh,
				Resource: fmt.Sprintf("%s:%d", f.Name, strings.Count(f.Content[:m[0]], "\n")+1),
				Title:    "Credential hard-coded in Terraform", Detail: key + " = \"<redacted>\"",
			})
		}
		for _, b := range tfBlocks(f) {
			blocks++
			for _, c := range tfChecks {
				if !has(c.Types, b.Type) {
					continue
				}
				if ok, ev := c.Check(b); ok {
					res.Findings = append(res.Findings, Finding{
						RuleID: c.ID, Severity: c.Severity,
						Resource: fmt.Sprintf("%s.%s (%s:%d)", b.Type, b.Name, b.File, b.Line),
						Title:    c.Title, Detail: ev,
					})
				}
			}
			// Privilege-escalation primitives granted by inline policy JSON.
			if strings.Contains(b.Type, "polic") {
				var acts actionSet
				for _, m := range reIAMAction.FindAllStringSubmatch(b.Body, -1) {
					acts = append(acts, strings.ToLower(m[1]))
				}
				if len(acts) == 0 {
					continue
				}
				prov := detectProvider([]iamEntity{{Actions: acts}})
				for _, r := range privescRules {
					if r.Provider == prov && r.matches(acts) {
						res.Findings = append(res.Findings, Finding{
							RuleID: "tf:" + r.ID, Severity: r.Severity,
							Resource: fmt.Sprintf("%s.%s (%s:%d)", b.Type, b.Name, b.File, b.Line),
							Title:    "Policy grants a privilege-escalation path: " + r.Title,
						})
					}
				}
			}
		}
	}
	if blocks == 0 {
		res.Warnings = append(res.Warnings, "no resource blocks found")
	}
	// Drop exact duplicates (e.g. wildcard + privesc on the same block stay; same rule twice does not).
	seen := map[string]bool{}
	out := res.Findings[:0]
	for _, f := range res.Findings {
		k := f.RuleID + "\x00" + f.Resource
		if !seen[k] {
			seen[k] = true
			out = append(out, f)
		}
	}
	res.Findings = out
	sort.SliceStable(res.Findings, func(i, j int) bool { return res.Findings[i].Resource < res.Findings[j].Resource })
	res.finish()
	return res, nil
}
