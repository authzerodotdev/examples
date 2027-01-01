package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const resource = "https://mcp.example.com/mcp"

type application struct {
	url string
	key *ecdsa.PrivateKey
}

func newApplication(t *testing.T) application {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	site := httptest.NewServer(mux)
	t.Cleanup(site.Close)
	answer := func(v any) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(v)
		}
	}
	mux.HandleFunc("/.well-known/openid-configuration", answer(map[string]any{"issuer": site.URL, "jwks_uri": site.URL + "/keys"}))
	mux.HandleFunc("/keys", answer(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "1", Algorithm: "ES256", Use: "sig"}}}))
	return application{site.URL, key}
}

func (te application) token(t *testing.T, typ, scope string, change map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: te.key, KeyID: "1"}}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{"iss": te.url, "aud": resource, "sub": "user-1", "client_id": "assistant", "scope": scope, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
	for k, v := range change {
		claims[k] = v
	}
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func start(t *testing.T) (application, string) {
	t.Helper()
	te := newApplication(t)
	guard, err := NewGuard(t.Context(), te.url, resource)
	if err != nil {
		t.Fatal(err)
	}
	site := httptest.NewServer(guard.Protect(NewDocuments().Server()))
	t.Cleanup(site.Close)
	return te, site.URL
}

func post(t *testing.T, address, token, message string) (*http.Response, string) {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, address, bytes.NewBufferString(message))
	if err != nil {
		t.Fatal(err)
	}
	r.Host = "mcp.example.com"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	answer, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer answer.Body.Close()
	body, err := io.ReadAll(answer.Body)
	if err != nil {
		t.Fatal(err)
	}
	return answer, string(body)
}

func call(tool, arguments string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + arguments + `}}`
}

const listing = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

func TestAClientLearnsWhereToSignIn(t *testing.T) {
	te, site := start(t)
	answer, _ := post(t, site+"/mcp", "", listing)
	want := `resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"`
	if got := answer.Header.Get("WWW-Authenticate"); answer.StatusCode != http.StatusUnauthorized || !strings.Contains(strings.ReplaceAll(got, "resource_metadata=https", `resource_metadata="https`)+`"`, want) {
		t.Errorf("%d with %q", answer.StatusCode, got)
	}
	metadata, err := http.Get(site + "/.well-known/oauth-protected-resource/mcp")
	if err != nil {
		t.Fatal(err)
	}
	defer metadata.Body.Close()
	var said struct {
		Resource string   `json:"resource"`
		Servers  []string `json:"authorization_servers"`
	}
	if err := json.NewDecoder(metadata.Body).Decode(&said); err != nil || said.Resource != resource || len(said.Servers) != 1 || said.Servers[0] != te.url {
		t.Errorf("%+v, %v", said, err)
	}
}

func TestOnlyATokenForThisServerPasses(t *testing.T) {
	te, site := start(t)
	stranger := newApplication(t)
	stranger.url = te.url
	for name, token := range map[string]string{
		"for another API":          te.token(t, "at+jwt", read, map[string]any{"aud": "https://api.example.com"}),
		"from another application": te.token(t, "at+jwt", read, map[string]any{"iss": "https://other.example.com"}),
		"expired":                  te.token(t, "at+jwt", read, map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}),
		"signed by a stranger":     stranger.token(t, "at+jwt", read, nil),
		"an ID token":              te.token(t, "JWT", read, nil),
		"bound to a key":           te.token(t, "at+jwt", read, map[string]any{"cnf": map[string]any{"jkt": "x"}}),
		"not a token":              "abc",
	} {
		if answer, _ := post(t, site+"/mcp", token, listing); answer.StatusCode != http.StatusUnauthorized {
			t.Errorf("a token %s is answered with %d", name, answer.StatusCode)
		}
	}
	if answer, body := post(t, site+"/mcp", te.token(t, "at+jwt", "", nil), listing); answer.StatusCode != http.StatusOK || !strings.Contains(body, "list_documents") {
		t.Errorf("a valid token is answered with %d %s", answer.StatusCode, body)
	}
}

func TestEachToolNeedsItsScope(t *testing.T) {
	te, site := start(t)
	reader := te.token(t, "at+jwt", read, nil)
	if answer, body := post(t, site+"/mcp", reader, call("list_documents", "{}")); answer.StatusCode != http.StatusOK || !strings.Contains(body, `"titles":[]`) {
		t.Errorf("%d %s", answer.StatusCode, body)
	}
	answer, _ := post(t, site+"/mcp", reader, call("create_document", `{"title":"Plan"}`))
	if got := answer.Header.Get("WWW-Authenticate"); answer.StatusCode != http.StatusForbidden || !strings.Contains(got, "insufficient_scope") || !strings.Contains(got, write) {
		t.Errorf("%d with %q", answer.StatusCode, got)
	}
	// Two members that differ only in case: the look ahead reads the other one, and the tool still refuses.
	hidden := strings.Replace(call("create_document", `{"title":"Plan"}`), `"method":"tools/call"`, `"method":"tools/call","Method":"tools/list"`, 1)
	if _, body := post(t, site+"/mcp", reader, hidden); strings.Contains(body, `"titles"`) {
		t.Errorf("the tool ran without its scope: %s", body)
	}
	if _, body := post(t, site+"/mcp", reader, call("list_documents", "{}")); strings.Contains(body, "Plan") {
		t.Errorf("a document was created: %s", body)
	}
}

func TestEverybodySeesOnlyTheirOwn(t *testing.T) {
	te, site := start(t)
	both := read + " " + write
	first, second := te.token(t, "at+jwt", both, nil), te.token(t, "at+jwt", both, map[string]any{"sub": "user-2"})
	if _, body := post(t, site+"/mcp", first, call("create_document", `{"title":"Plan"}`)); !strings.Contains(body, `"titles":["Plan"]`) {
		t.Fatal(body)
	}
	if _, body := post(t, site+"/mcp", second, call("list_documents", "{}")); strings.Contains(body, "Plan") {
		t.Errorf("user-2 sees the document of user-1: %s", body)
	}
}

func TestARequestForAnotherNameIsRefused(t *testing.T) {
	te, site := start(t)
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, site+"/mcp", strings.NewReader(listing))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+te.token(t, "at+jwt", read, nil))
	answer, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer answer.Body.Close()
	if answer.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("a request for %s is answered with %d", r.URL.Host, answer.StatusCode)
	}
}

func TestTheAddressOfTheServer(t *testing.T) {
	te := newApplication(t)
	for _, wrong := range []string{"", "http://mcp.example.com/mcp", "https://mcp.example.com", "https://mcp.example.com/mcp/"} {
		if _, err := NewGuard(t.Context(), te.url, wrong); err == nil {
			t.Errorf("%q was accepted", wrong)
		}
	}
}
