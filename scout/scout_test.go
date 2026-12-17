package scout

import "testing"

func TestGenerate(t *testing.T) {
	hs := Generate([]string{
		"https://shop.test/api/v1/orders/123",
		"/api/fetch?url=http://x",
		"POST /api/upload",
		"GET /api/upload",
		"/about",
		"/download?file=report.pdf",
		"/graphql",
		"PATCH /api/users/{userId}",
	}, 0)
	got := map[string]bool{}
	for _, h := range hs {
		got[h.Endpoint+"|"+h.Skill] = true
		if h.Endpoint == "/about" {
			t.Fatalf("no-signal endpoint produced %+v", h)
		}
	}
	for _, want := range []string{
		"https://shop.test/api/v1/orders/123|hunt-idor",
		"/api/fetch?url=http://x|hunt-ssrf",
		"POST /api/upload|hunt-file-upload",
		"/download?file=report.pdf|hunt-lfi",
		"/graphql|hunt-graphql",
		"PATCH /api/users/{userId}|hunt-idor",
	} {
		if !got[want] {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	if got["GET /api/upload|hunt-file-upload"] {
		t.Error("upload rule must respect methods")
	}
	if len(Generate([]string{"/api/fetch?url=1"}, 1)) != 1 {
		t.Error("max not applied")
	}
}
