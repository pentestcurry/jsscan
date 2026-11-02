package secrets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestE1DetectorMatches(t *testing.T) {
	a := strings.Repeat("a", 58)
	admin := "sk-admin-" + a + "T3BlbkFJ" + a
	svc := "sk-svcacct-" + a + "T3BlbkFJ" + a
	anthropic := "sk-ant-api03-" + strings.Repeat("aB3xK9", 16)[:93] + "AA"
	cases := []struct{ typ, body string }{
		{"deepseek_api_key", `deepseek: "Qw3rTy9Pz2Lm5Nv8Qw3rTy9Pz2Lm5Nv8";`},
		{"cohere_api_key", `cohere: "` + strings.Repeat("Qw3rTy9Pz2", 4) + `";`},
		{"vercel_api_token", `vercel: "Qw3rTy9Pz2Lm5Nv8Qw3rTy9";`},
		{"mistral_api_key", `mistral: "Qw3rTy9Pz2Lm5Nv8Qw3rTy9Pz2Lm5Nv8";`},
		{"huggingface_org_token", `api_org_abcdefghijklmnopqrstuvwxyzabcdefgh`},
		{"huggingface_token", `hf_Qw3rQw3rQw3rQw3rQw3rQw3rQw3rQw3rQw`},
		{"openai_api_key", `k = "` + admin + `";`},
		{"openai_api_key", `k = "` + svc + `";`},
		{"anthropic_api_key", `k = "` + anthropic + `";`},
	}
	for _, c := range cases {
		t.Run(c.typ+"_"+c.body[:12], func(t *testing.T) {
			for _, s := range ExtractSecrets([]byte(c.body), "https://example.com/app.js") {
				if s.Type == c.typ {
					return
				}
			}
			t.Errorf("no %s reported for %q", c.typ, c.body)
		})
	}
}

func TestE1DetectorsRejectNearMisses(t *testing.T) {
	cases := []struct{ typ, body string }{
		{"deepseek_api_key", `deepseek: "short";`},
		{"cohere_api_key", `cohere: "short";`},
		{"vercel_api_token", `vercel: "prj_aaaaaaaaaaaaaaaaaaaa";`},
		{"mistral_api_key", `mistral: "short";`},
		{"huggingface_org_token", `api_org_short`},
		{"huggingface_org_token", `api_org_ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGH`},
		{"openai_api_key", `k = "sk-admin-` + strings.Repeat("a", 58) + `";`},
		{"anthropic_api_key", `k = "sk-ant-api03-` + strings.Repeat("a", 20) + `";`},
	}
	for _, c := range cases {
		t.Run(c.typ, func(t *testing.T) {
			for _, s := range ExtractSecrets([]byte(c.body), "https://example.com/app.js") {
				if s.Type == c.typ {
					t.Errorf("a near-miss was reported as %s: %+v", c.typ, s)
				}
			}
		})
	}
}

func TestE1NoVerifyTypes(t *testing.T) {
	for _, typ := range []string{"cohere_api_key", "mistral_api_key"} {
		if VerifiableTypes()[typ] {
			t.Errorf("%s should not be marked verifiable", typ)
		}
	}
}

func TestVerifyDeepSeekKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer good" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	orig := deepSeekBalanceURL
	deepSeekBalanceURL = srv.URL
	defer func() { deepSeekBalanceURL = orig }()

	out := Verify(context.Background(), []Candidate{
		{Type: "deepseek_api_key", Value: "good"},
		{Type: "deepseek_api_key", Value: "bad"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["good"].Verified {
		t.Errorf("live DeepSeek key did not verify: %+v", byVal["good"])
	}
	if v := byVal["bad"]; v.Verified || !strings.Contains(v.Detail, "unpinned") {
		t.Errorf("DeepSeek 401 = %+v, want inconclusive (failure body unpinned)", v)
	}
}

func TestVerifyVercelToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer good" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	orig := vercelUserURL
	vercelUserURL = srv.URL
	defer func() { vercelUserURL = orig }()

	out := Verify(context.Background(), []Candidate{{Type: "vercel_api_token", Value: "good"}})
	if len(out) != 1 || !out[0].Verified {
		t.Fatalf("live Vercel token did not verify: %+v", out)
	}
}

func TestVerifyHuggingFaceOrgToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer org-good" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	orig := huggingFaceWhoamiURL
	huggingFaceWhoamiURL = srv.URL
	defer func() { huggingFaceWhoamiURL = orig }()

	out := Verify(context.Background(), []Candidate{{Type: "huggingface_org_token", Value: "org-good"}})
	if len(out) != 1 || !out[0].Verified {
		t.Fatalf("live Hugging Face org token did not verify: %+v", out)
	}
}
