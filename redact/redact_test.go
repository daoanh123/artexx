package redact

import (
	"strings"
	"testing"
)

func TestText(t *testing.T) {
	cases := map[string]string{
		"key AKIAQWERTYUIOPASDFGH here":                                 "aws_ak",
		"Authorization: Bearer abcdefghijklmnop1234567890":              "bearer",
		"password=Sup3rS3cretValue&x=1":                                 "password",
		`"client_secret": "a8f7d6s5a4f3d2s1"`:                           "password",
		"tok eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U": "jwt",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIBOg\n-----END RSA PRIVATE KEY-----": "pem_private_key",
		"Cookie: session=0123456789abcdef0123":                          "cookie",
		"ghp_0123456789abcdefghijklmnopqrstuvwxyzAB":                    "github_token",
	}
	for in, kind := range cases {
		out := Text(in)
		if !strings.Contains(out, "<REDACTED:"+kind+":") {
			t.Errorf("%q → %q, want %s placeholder", in, out, kind)
		}
		if Text(out) != out {
			t.Errorf("not idempotent: %q", out)
		}
	}
	keep := []string{"AKIAIOSFODNN7EXAMPLE", "password: ${DB_PASSWORD}", "token: xxxxxxxxxxxx", "short pwd=abc", "GET /api/v1/users HTTP/1.1"}
	for _, in := range keep {
		if out := Text(in); out != in {
			t.Errorf("should keep %q, got %q", in, out)
		}
	}
	if Text("Bearer abcdefghijklmnop1234567890") != Text("Bearer abcdefghijklmnop1234567890") {
		t.Fatal("placeholder must be stable")
	}
}
