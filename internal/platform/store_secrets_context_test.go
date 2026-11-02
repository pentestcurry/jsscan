package platform

import "testing"

// TestSecretVerifyContext pins the context seam: token_meta_json is read as the
// primary source, and the row's own source line supplies the Algolia app id and
// the Shopify shop host.
func TestSecretVerifyContext(t *testing.T) {
	algolia := secretVerifyContext(SecretRow{
		Type: "algolia_admin_key", Value: "admin",
		Context: `const appId = "ABC1234567"; algolia_key = "admin";`,
	})
	if algolia["app_id"] != "ABC1234567" {
		t.Errorf("algolia context = %v, want app_id ABC1234567", algolia)
	}

	meta := secretVerifyContext(SecretRow{
		Type: "algolia_admin_key", Value: "admin",
		TokenMeta: `{"algolia_app_id":"XYZ9876543"}`,
	})
	if meta["app_id"] != "XYZ9876543" {
		t.Errorf("token_meta context = %v, want app_id XYZ9876543", meta)
	}

	shop := secretVerifyContext(SecretRow{
		Type: "shopify_access_token", Value: "shpat",
		SourceURL: "https://my-shop.myshopify.com/app.js",
	})
	if shop["shop"] != "my-shop.myshopify.com" {
		t.Errorf("shopify context = %v, want the shop host", shop)
	}

	aws := secretVerifyContext(SecretRow{
		Type: "aws_access_key_id", Value: "AKIA",
		TokenMeta: `{"aws_account_id":"209870515381"}`,
	})
	if aws["aws_account_id"] != "209870515381" {
		t.Errorf("aws context = %v", aws)
	}

	ph := secretVerifyContext(SecretRow{
		Type: "posthog_api_key", Value: "phx",
		Context: `posthog.init("phx", {api_host: "https://eu.i.posthog.com"})`,
	})
	if ph["posthog_host"] != "https://eu.posthog.com" {
		t.Errorf("posthog context = %v, want the EU API host", ph)
	}

	g := secretVerifyContext(SecretRow{
		Type: "grafana_service_account_token", Value: "glsa",
		Context: `grafanaUrl = "https://ops-grafana.example.com"`,
	})
	if g["grafana_host"] != "https://ops-grafana.example.com" {
		t.Errorf("grafana context = %v, want the stack host", g)
	}
	// A link to the vendor's own site is not a stack host.
	if vendor := secretVerifyContext(SecretRow{
		Type: "grafana_service_account_token", Value: "glsa",
		Context: `see https://grafana.com/docs for setup`,
	}); vendor != nil {
		t.Errorf("vendor link produced %v, want nil", vendor)
	}

	o := secretVerifyContext(SecretRow{
		Type: "okta_api_token", Value: "00",
		Context: `issuer: "https://acme.okta.com/oauth2/default"`,
	})
	if o["okta_domain"] != "https://acme.okta.com" {
		t.Errorf("okta context = %v, want the org domain", o)
	}
	if vendor := secretVerifyContext(SecretRow{
		Type: "okta_api_token", Value: "00",
		Context: `see https://developer.okta.com/docs for setup`,
	}); vendor != nil {
		t.Errorf("Okta vendor link produced %v, want nil", vendor)
	}

	if ctx := secretVerifyContext(SecretRow{Type: "github_token", Value: "ghp"}); ctx != nil {
		t.Errorf("a context-free row produced %v, want nil", ctx)
	}
}
