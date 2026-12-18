package cloudaudit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func ruleIDs(r *Result) map[string]Finding {
	out := map[string]Finding{}
	for _, f := range r.Findings {
		out[f.RuleID+"|"+f.Resource] = f
	}
	return out
}

func TestIAMSinglePolicy(t *testing.T) {
	doc := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:Attach*Policy","s3:GetObject"],"Resource":"*"},{"Effect":"Deny","Action":"iam:CreateAccessKey","Resource":"*"}]}`
	r, err := AnalyzeIAM([]byte(doc), "")
	if err != nil {
		t.Fatal(err)
	}
	if r.Provider != "aws" {
		t.Fatalf("provider %q", r.Provider)
	}
	ids := ruleIDs(r)
	if _, ok := ids["aws:AttachPolicy|policy"]; !ok {
		t.Fatalf("glob iam:Attach*Policy must match AttachPolicy: %+v", r.Findings)
	}
	if _, ok := ids["aws:CreateAccessKey|policy"]; ok {
		t.Fatal("Deny statement must not grant")
	}
	if len(r.Paths) == 0 || r.Paths[0][len(r.Paths[0])-1] != "admin" {
		t.Fatalf("paths %+v", r.Paths)
	}
	if !strings.Contains(r.Graph.DOT(), "digraph") {
		t.Fatal("dot")
	}
}

func TestIAMEntitiesAliyun(t *testing.T) {
	in := `{"entities":[{"name":"dev","type":"user","policies":[{"Statement":[{"Effect":"Allow","Action":["ram:PassRole","ecs:RunInstances"]}]}]},{"name":"ops","policies":[{"Statement":[{"Effect":"Allow","Action":"*"}]}]},{"name":"ro","policies":[{"Statement":[{"Effect":"Allow","Action":"oss:Get*"}]}]}]}`
	r, err := AnalyzeIAM([]byte(in), "")
	if err != nil {
		t.Fatal(err)
	}
	if r.Provider != "aliyun" {
		t.Fatalf("provider %q", r.Provider)
	}
	ids := ruleIDs(r)
	if _, ok := ids["ram:PassRole-to-Compute|dev"]; !ok {
		t.Fatalf("%+v", r.Findings)
	}
	if _, ok := ids["aliyun:FullAdmin|ops"]; !ok {
		t.Fatalf("%+v", r.Findings)
	}
	for _, f := range r.Findings {
		if f.Resource == "ro" {
			t.Fatalf("read-only entity flagged: %+v", f)
		}
	}
	if r.Summary[SevCritical] != 2 {
		t.Fatalf("summary %+v", r.Summary)
	}
}

func TestIAMAWSAuthDetails(t *testing.T) {
	enc := url.QueryEscape(`{"Statement":[{"Effect":"Allow","Action":"iam:CreatePolicyVersion","Resource":"*"}]}`)
	in := `{"UserDetailList":[{"UserName":"alice","GroupList":["admins"],"UserPolicyList":[{"PolicyName":"p","PolicyDocument":"` + enc + `"}]},{"UserName":"bob","AttachedManagedPolicies":[{"PolicyArn":"arn:aws:iam::1:policy/custom"}]}],
	"GroupDetailList":[{"GroupName":"admins","AttachedManagedPolicies":[{"PolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}]}],
	"RoleDetailList":[{"RoleName":"svc","Path":"/aws-service-role/x/","RolePolicyList":[{"PolicyDocument":{"Statement":[{"Effect":"Allow","Action":"*"}]}}]}],
	"Policies":[{"Arn":"arn:aws:iam::1:policy/custom","PolicyVersionList":[{"IsDefaultVersion":false,"Document":{"Statement":[{"Effect":"Allow","Action":"*"}]}},{"IsDefaultVersion":true,"Document":{"Statement":[{"Effect":"Allow","Action":["iam:PassRole","lambda:CreateFunction","lambda:InvokeFunction"]}]}}]}]}`
	r, err := AnalyzeIAM([]byte(in), "aws")
	if err != nil {
		t.Fatal(err)
	}
	ids := ruleIDs(r)
	for _, want := range []string{"aws:FullAdmin|user/alice", "aws:FullAdmin|group/admins", "aws:PassRole-Lambda|user/bob"} {
		if _, ok := ids[want]; !ok {
			t.Fatalf("missing %s in %+v", want, r.Findings)
		}
	}
	for _, f := range r.Findings {
		if f.Resource == "role/svc" {
			t.Fatal("service-linked role must be skipped")
		}
		if f.Resource == "user/bob" && f.RuleID == "aws:FullAdmin" {
			t.Fatal("non-default policy version must be ignored")
		}
	}
}

func TestIAMBadInput(t *testing.T) {
	if _, err := AnalyzeIAM([]byte(`[1]`), ""); err == nil {
		t.Fatal("want error")
	}
	if _, err := AnalyzeIAM([]byte(`{"foo":1}`), ""); err == nil {
		t.Fatal("want error")
	}
}

const rbacJSON = `{"apiVersion":"v1","kind":"List","items":[
{"kind":"ClusterRole","metadata":{"name":"pod-runner"},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["create","get"]},{"apiGroups":[""],"resources":["secrets"],"verbs":["list"]}]},
{"kind":"Role","metadata":{"name":"viewer","namespace":"app"},"rules":[{"apiGroups":[""],"resources":["configmaps"],"verbs":["get"]}]},
{"kind":"ClusterRole","metadata":{"name":"system:controller:foo"},"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]},
{"kind":"ClusterRoleBinding","metadata":{"name":"ci"},"roleRef":{"kind":"ClusterRole","name":"pod-runner"},"subjects":[{"kind":"ServiceAccount","name":"ci","namespace":"build"},{"kind":"ServiceAccount","name":"x","namespace":"kube-system"}]},
{"kind":"ClusterRoleBinding","metadata":{"name":"oops"},"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"kind":"Group","name":"system:unauthenticated"}]},
{"kind":"RoleBinding","metadata":{"name":"v","namespace":"app"},"roleRef":{"kind":"Role","name":"viewer"},"subjects":[{"kind":"User","name":"bob"}]}
]}`

func TestK8sRBAC(t *testing.T) {
	r, err := AnalyzeK8sRBAC([]byte(rbacJSON))
	if err != nil {
		t.Fatal(err)
	}
	ids := ruleIDs(r)
	if f, ok := ids["k8s:role:create_pods+secrets_access|ClusterRole/pod-runner"]; !ok || f.Severity != SevHigh {
		t.Fatalf("%+v", r.Findings)
	}
	if f, ok := ids["k8s:binding|ServiceAccount:build/ci"]; !ok || f.Severity != SevHigh {
		t.Fatalf("%+v", r.Findings)
	}
	if f, ok := ids["k8s:anonymous-binding|Group:system:unauthenticated"]; !ok || f.Severity != SevCritical {
		t.Fatalf("%+v", r.Findings)
	}
	for _, f := range r.Findings {
		if strings.Contains(f.Resource, "kube-system") || strings.Contains(f.Resource, "system:controller") || strings.Contains(f.Resource, "bob") {
			t.Fatalf("unexpected finding %+v", f)
		}
	}
	if len(r.Paths) == 0 {
		t.Fatal("no paths")
	}
}

func TestK8sRBACYAMLMultiDoc(t *testing.T) {
	y := "kind: Role\nmetadata:\n  name: r\n  namespace: d\nrules:\n- resources: [\"pods/exec\"]\n  verbs: [\"create\"]\n---\nkind: RoleBinding\nmetadata:\n  name: b\n  namespace: d\nroleRef:\n  kind: Role\n  name: r\nsubjects:\n- kind: User\n  name: eve\n"
	r, err := AnalyzeK8sRBAC([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ruleIDs(r)["k8s:binding|User:eve"]; !ok {
		t.Fatalf("%+v", r.Findings)
	}
}

const tf = `
provider "alicloud" {
  access_key = "LTAI5tAbCdEfGhIjKlMn"
}
resource "alicloud_oss_bucket" "pub" {
  bucket = "x"
  acl    = "public-read"
}
resource "alicloud_oss_bucket" "priv" {
  bucket = "y" # acl = "public-read"
  acl    = "private"
}
resource "alicloud_ram_policy" "admin" {
  document = <<EOF
  {"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}],"Version":"1"}
  EOF
}
resource "aws_iam_policy" "esc" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = ["iam:PassRole", "ec2:RunInstances"], Resource = "*" }] })
}
resource "aws_security_group" "web" {
  ingress {
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 443
    to_port     = 443
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "google_storage_bucket_iam_member" "m" {
  member = "allUsers"
}
resource "aws_instance" "i" {
  metadata_options {
    http_tokens = "optional"
  }
}
`

func TestTerraform(t *testing.T) {
	r, err := AnalyzeTerraform([]TFFile{{Name: "main.tf", Content: tf}})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range r.Findings {
		got[f.RuleID+"|"+strings.SplitN(f.Resource, " ", 2)[0]] = true
		if strings.Contains(f.Detail, "LTAI5t") {
			t.Fatal("secret must be redacted in detail")
		}
	}
	for _, want := range []string{
		"tf:hardcoded-secret|main.tf:3",
		"tf:aliyun-oss-public-acl|alicloud_oss_bucket.pub",
		"tf:iam-admin-wildcard|alicloud_ram_policy.admin",
		"tf:aws:PassRole-EC2|aws_iam_policy.esc",
		"tf:sg-open-admin-port|aws_security_group.web",
		"tf:gcp-bucket-public|google_storage_bucket_iam_member.m",
		"tf:ec2-imdsv1|aws_instance.i",
	} {
		if !got[want] {
			t.Errorf("missing %s; got %v", want, got)
		}
	}
	if got["tf:aliyun-oss-public-acl|alicloud_oss_bucket.priv"] {
		t.Error("private bucket flagged")
	}
}

func TestParseStorageTarget(t *testing.T) {
	ok := map[string]string{
		"s3://my-bucket":                       "https://my-bucket.s3.amazonaws.com/",
		"oss://bk1@cn-shanghai":                "https://bk1.oss-cn-shanghai.aliyuncs.com/",
		"cos://b-125000@ap-beijing":            "https://b-125000.cos.ap-beijing.myqcloud.com/",
		"gs://bkt":                             "https://storage.googleapis.com/storage/v1/b/bkt/o?maxResults=20",
		"azure://acct/cont":                    "https://acct.blob.core.windows.net/cont?restype=container&comp=list&maxresults=20",
		"http://x.s3.eu-west-1.amazonaws.com/": "https://x.s3.eu-west-1.amazonaws.com/",
	}
	for in, want := range ok {
		got, err := ParseStorageTarget(in)
		if err != nil || got.URL != want {
			t.Errorf("%s → %q %v", in, got.URL, err)
		}
	}
	for _, bad := range []string{"http://127.0.0.1/", "https://evil.com/", "https://amazonaws.com.evil.com/", "s3://a/../b", "oss://b@x/../y", "ftp://x"} {
		if _, err := ParseStorageTarget(bad); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
}

func TestProbeClassify(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/list":
			_, _ = w.Write([]byte(`<ListBucketResult><Name>b</Name><Contents><Key>backup.sql</Key></Contents></ListBucketResult>`))
		case "/deny":
			w.WriteHeader(403)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	for path, want := range map[string]string{"/list": "storage:public-list", "/deny": "storage:private", "/none": "storage:not-found"} {
		f := probeOne(context.Background(), srv.Client(), StorageTarget{Input: path, URL: srv.URL + path})
		if f.RuleID != want {
			t.Errorf("%s: %s", path, f.RuleID)
		}
	}
	r := ProbeStorage(context.Background(), nil, []string{"http://169.254.169.254/latest"})
	if len(r.Findings) != 0 || len(r.Warnings) != 1 {
		t.Fatalf("internal host must be refused: %+v", r)
	}
}
