package crawl

import (
	"encoding/json"
	"testing"
)

// A replay has to send a body the server will accept. "{}" gets a 400 from any
// validating endpoint, which makes the differential say nothing at all.
func TestBodyPayloadBuildsTheShapeItWasGiven(t *testing.T) {
	out, ok := bodyPayload("{orderId,customer_ref}", nil)
	if !ok {
		t.Fatal("declined a shape extraction produces")
	}
	var body map[string]any
	if err := json.Unmarshal(out, &body); err != nil {
		t.Fatalf("not JSON: %v (%s)", err, out)
	}
	// The name picks the kind: an id is int-shaped, an unknown name falls to a slug.
	if body["orderId"] != "1" {
		t.Errorf("orderId = %v, want the int default", body["orderId"])
	}
	if body["customer_ref"] != "example" {
		t.Errorf("customer_ref = %v, want the slug default", body["customer_ref"])
	}
}

func TestBodyPayloadKeepsNesting(t *testing.T) {
	out, ok := bodyPayload("{profile:{name,email},marketId}", nil)
	if !ok {
		t.Fatal("declined a nested shape")
	}
	var body map[string]any
	if err := json.Unmarshal(out, &body); err != nil {
		t.Fatalf("not JSON: %v (%s)", err, out)
	}
	profile, ok := body["profile"].(map[string]any)
	if !ok {
		t.Fatalf("profile is %T, want an object", body["profile"])
	}
	if profile["email"] != "probe@example.com" {
		t.Errorf("profile.email = %v, want the email default", profile["email"])
	}
	if _, ok := profile["name"]; !ok {
		t.Error("profile.name missing")
	}
	if body["marketId"] != "1" {
		t.Errorf("marketId = %v, want the int default", body["marketId"])
	}
}

// An empty or malformed shape is refused so the caller keeps "{}" — never a guess,
// and never a form body sent as JSON.
func TestBodyPayloadDeclinesWhatItCannotCarry(t *testing.T) {
	for _, shape := range []string{"", "{}", "not a shape", "{a", "{a:}", "{:{b}}", "{a,b"} {
		if out, ok := bodyPayload(shape, nil); ok {
			t.Errorf("bodyPayload(%q) = %s, true; want a refusal", shape, out)
		}
	}
}

// When the crawl saw an exemplar of the right kind, it is used verbatim: a body with
// a real id routes to a real object instead of a 404.
func TestBodyPayloadSeedsAnExemplarItSaw(t *testing.T) {
	observed := CollectObservedValues([]URLRecord{{URL: "https://example.com/orders/4242"}})
	out, ok := bodyPayload("{orderId}", observed)
	if !ok {
		t.Fatal("declined")
	}
	var body map[string]any
	if err := json.Unmarshal(out, &body); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if body["orderId"] != "4242" {
		t.Errorf("orderId = %v, want the observed exemplar", body["orderId"])
	}
}

func TestMutateBodyIdentifierChangesExactlyOneValue(t *testing.T) {
	payload := []byte(`{"orderId":"7","customer_ref":"acme","profile":{"email":"a@example.com"}}`)
	out, ok := mutateBodyIdentifier(payload, nil)
	if !ok {
		t.Fatal("declined a body carrying an int identifier")
	}
	var before, after map[string]any
	_ = json.Unmarshal(payload, &before)
	if err := json.Unmarshal(out, &after); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	changed := 0
	for k, v := range before {
		if m, ok := v.(map[string]any); ok {
			for kk, vv := range m {
				if after[k].(map[string]any)[kk] != vv {
					changed++
				}
			}
			continue
		}
		if after[k] != v {
			changed++
		}
	}
	if changed != 1 {
		t.Errorf("%d values changed, want exactly one: %s", changed, out)
	}
	// The strongest kind wins, so the int moves and the email does not.
	if after["orderId"] == "7" {
		t.Errorf("orderId unchanged: %s", out)
	}
	if after["profile"].(map[string]any)["email"] != "a@example.com" {
		t.Errorf("the email moved as well: %s", out)
	}
}

func TestMutateBodyIdentifierDeclinesWhenNothingIsIdentifierShaped(t *testing.T) {
	for _, payload := range []string{"", "{}", "not json", `{"note":"","flag":true}`} {
		if out, ok := mutateBodyIdentifier([]byte(payload), nil); ok {
			t.Errorf("mutateBodyIdentifier(%q) = %s, true; want a refusal", payload, out)
		}
	}
}

func TestMutateBodyIdentifierKeepsTheShape(t *testing.T) {
	payload := []byte(`{"a":{"b":"12","c":"x"},"d":"y"}`)
	out, ok := mutateBodyIdentifier(payload, nil)
	if !ok {
		t.Fatal("declined")
	}
	var before, after map[string]any
	_ = json.Unmarshal(payload, &before)
	if err := json.Unmarshal(out, &after); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if len(after) != len(before) {
		t.Fatalf("top-level keys changed: %s", out)
	}
	if len(after["a"].(map[string]any)) != len(before["a"].(map[string]any)) {
		t.Errorf("nested keys changed: %s", out)
	}
}

// The two sides of the body-shape lookup are a stored endpoint and a full URL, so the
// key has to reduce both to the same path.
func TestBodyShapeKeyMatchesAURLAndAnEndpoint(t *testing.T) {
	fromRow := bodyShapeKey("post", "/svc/api/v2/orders")
	fromURL := bodyShapeKey("POST", "https://example.com/svc/api/v2/orders?x=1")
	if fromRow != fromURL {
		t.Errorf("keys differ: %q vs %q", fromRow, fromURL)
	}
	if got := bodyShapeKey("", "/x"); got != "POST /x" {
		t.Errorf("unknown verb = %q, want POST", got)
	}
}
