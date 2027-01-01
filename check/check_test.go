// Package check runs the examples against a real AuthZero that up.sh has started.
package check

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	issuer   = "https://examples.authzero.localhost"
	console  = "https://console.authzero.localhost"
	resource = "https://mcp.localhost/mcp"
)

func TestExamples(t *testing.T) {
	if os.Getenv("CHECK_WORK") == "" {
		t.Skip("CHECK_WORK is the folder that up.sh filled")
	}
	mail, err := newMailbox(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	terraform := newTerraform(t, mail)
	visitor := newPerson("person@example.com", mail)

	t.Run("sign-in", func(t *testing.T) {
		client := terraform(t, "sign-in", "-var", "application=examples")
		start(t, "sign-in", "127.0.0.1:3000", []string{"AUTHZERO_ISSUER=" + issuer, "AUTHZERO_CLIENT_ID=" + client}, "node", "app.mjs")
		home := "http://127.0.0.1:3000"
		signedOut := visit(t, visitor, home+"/")
		if strings.Contains(signedOut.body, "person@") {
			t.Fatal("somebody is signed in already")
		}
		got := visit(t, visitor, home+"/invoices")
		if got.at.Path != "/" || !strings.Contains(got.body, "Signed in as person@example.com") {
			t.Fatalf("the sign-in ended at %s: %s", got.at, got.body)
		}
		if got = visit(t, visitor, home+"/invoices"); !strings.Contains(got.body, "No invoices for ") {
			t.Errorf("the page behind the sign-in: %s", got.body)
		}
		out, _ := url.Parse(home + "/signout")
		if got, err = visitor.send(t.Context(), http.MethodPost, out, url.Values{}); err != nil || strings.Contains(got.body, "person@") {
			t.Errorf("after signing out: %s, %v", got.body, err)
		}
		if got = visit(t, visitor, home+"/callback?code=x&state=y"); got.status != http.StatusBadRequest {
			t.Errorf("an answer that nobody asked for: %d", got.status)
		}
	})

	t.Run("mcp-server", func(t *testing.T) {
		terraform(t, "mcp-server", "-var", "application=examples", "-var", "resource="+resource)
		client := terraform(t, "check")
		start(t, "mcp-server", "127.0.0.1:4000", []string{"AUTHZERO_ISSUER=" + issuer, "RESOURCE=" + resource}, build(t, "mcp-server"))

		if status, header, _ := call(t, "", "tools/list", nil); status != http.StatusUnauthorized || !strings.Contains(header.Get("WWW-Authenticate"), "/.well-known/oauth-protected-resource/mcp") {
			t.Fatalf("without a token: %d %v", status, header)
		}
		reader := authorize(t, visitor, client, "documents:read")
		create := map[string]any{"name": "create_document", "arguments": map[string]any{"title": "Plan"}}
		if status, header, _ := call(t, reader, "tools/call", create); status != http.StatusForbidden || !strings.Contains(header.Get("WWW-Authenticate"), "documents:write") {
			t.Errorf("without the scope: %d %v", status, header)
		}
		writer := authorize(t, visitor, client, "documents:read documents:write")
		if status, _, body := call(t, writer, "tools/call", create); status != http.StatusOK || !strings.Contains(body, `"titles":["Plan"]`) {
			t.Errorf("creating a document: %d %s", status, body)
		}
		if status, _, body := call(t, reader, "tools/call", map[string]any{"name": "list_documents"}); status != http.StatusOK || !strings.Contains(body, "Plan") {
			t.Errorf("listing the documents: %d %s", status, body)
		}

		t.Run("agent", func(t *testing.T) {
			command(t, "agent", "openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", "private-key.pem")
			public := command(t, "agent", "node", "public-key.mjs")
			if err := os.WriteFile("../agent/public-key.json", []byte(public), 0o600); err != nil {
				t.Fatal(err)
			}
			client := terraform(t, "agent", "-var", "application=examples", "-var", "mcp_server="+resource)
			model := newModel(t)
			agent := exec.CommandContext(t.Context(), build(t, "agent"), "Which documents do I have?")
			agent.Dir = "../agent"
			agent.Env = append(os.Environ(), "AUTHZERO_ISSUER="+issuer, "AUTHZERO_CLIENT_ID="+client, "PRIVATE_KEY_FILE=private-key.pem",
				"MCP_SERVER="+resource, "MODEL_URL="+model.URL, "MODEL=practice", "MODEL_KEY=none")
			var problems bytes.Buffer
			agent.Stderr = &problems
			answer, err := agent.Output()
			if err != nil || strings.TrimSpace(string(answer)) != "You have no documents." {
				t.Fatalf("%q, %v\n%s", answer, err, &problems)
			}
			if len(model.heard) != 2 || !strings.Contains(model.heard[0], "Forbidden") || !strings.Contains(model.heard[1], "titles") || strings.Contains(model.heard[1], "Plan") {
				t.Errorf("the model heard %q", model.heard)
			}
		})
	})
}

// newTerraform makes a service client in the console, as the administrator would, and gives a
// function that applies the authzero.tf of a folder and returns its client_id.
func newTerraform(t *testing.T, mail *mailbox) func(*testing.T, string, ...string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	text := base64.RawURLEncoding.EncodeToString
	client, _ := json.Marshal(map[string]any{
		"client_id": "deployment", "client_name": "Deployment",
		"jwks":  map[string]any{"keys": []any{map[string]string{"kty": "EC", "crv": "P-256", "kid": "key-1", "x": text(point[1:33]), "y": text(point[33:])}}},
		"roles": []any{map[string]string{"role": "application_admin", "application": "examples"}},
	})
	admin := newPerson("admin@example.com", mail)
	visit(t, admin, console+"/signin")
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, console+"/bff/api/organizations/examples/clients", bytes.NewReader(client))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-AuthZero-Console", "1")
	r.Header.Set("Origin", console)
	res, err := admin.web.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if body, _ := io.ReadAll(res.Body); res.StatusCode != http.StatusCreated {
		t.Fatalf("the service client: %d %s", res.StatusCode, body)
	}
	t.Setenv("AUTHZERO_URL", console)
	t.Setenv("AUTHZERO_CLIENT_ID", "deployment")
	t.Setenv("AUTHZERO_PRIVATE_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
	return func(t *testing.T, folder string, variables ...string) string {
		t.Helper()
		command(t, folder, "terraform", "init", "-no-color")
		command(t, folder, "terraform", append([]string{"apply", "-no-color", "-auto-approve"}, variables...)...)
		command(t, folder, "terraform", append([]string{"plan", "-no-color", "-detailed-exitcode"}, variables...)...)
		var out map[string]struct{ Value string }
		if err := json.Unmarshal([]byte(command(t, folder, "terraform", "output", "-json")), &out); err != nil {
			t.Fatal(err)
		}
		return out["client_id"].Value
	}
}

func command(t *testing.T, folder, name string, args ...string) string {
	t.Helper()
	c := exec.CommandContext(t.Context(), name, args...)
	c.Dir = in(folder)
	var problems bytes.Buffer
	c.Stderr = &problems
	out, err := c.Output()
	if err != nil {
		t.Fatalf("%s %s in %s: %v\n%s%s", name, args[0], folder, err, out, &problems)
	}
	return string(out)
}

func in(folder string) string { return filepath.Join("..", folder) }

func build(t *testing.T, folder string) string {
	t.Helper()
	to := filepath.Join(t.TempDir(), folder)
	command(t, folder, "go", "build", "-o", to, ".")
	return to
}

func start(t *testing.T, folder, address string, env []string, name string, args ...string) {
	t.Helper()
	c := exec.Command(name, args...)
	c.Dir, c.Env = in(folder), append(os.Environ(), env...)
	var said bytes.Buffer
	c.Stdout, c.Stderr = &said, &said
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = c.Process.Signal(syscall.SIGTERM)
		_ = c.Wait()
		if t.Failed() {
			t.Logf("%s said:\n%s", folder, &said)
		}
	})
	for range 100 {
		if conn, err := net.DialTimeout("tcp", address, time.Second); err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s does not listen at %s", folder, address)
}

func visit(t *testing.T, p *person, address string) page {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	got, err := p.visit(ctx, address)
	if err != nil {
		t.Fatalf("%s: %v", address, err)
	}
	return got
}

// authorize does what an MCP client does: PKCE, the browser, the consent page and the exchange.
func authorize(t *testing.T, p *person, client, scope string) string {
	t.Helper()
	verifier, back := rand.Text()+rand.Text(), "http://127.0.0.1:9999/callback"
	sum := sha256.Sum256([]byte(verifier))
	got := visit(t, p, issuer+"/oauth/authorize?"+url.Values{
		"response_type": {"code"}, "client_id": {client}, "redirect_uri": {back}, "scope": {scope}, "resource": {resource}, "state": {"s"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}.Encode())
	if got.at.Query().Get("code") == "" {
		t.Fatalf("no code: %s %s", got.at, got.body)
	}
	res, err := http.PostForm(issuer+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "client_id": {client}, "redirect_uri": {back}, "resource": {resource},
		"code": {got.at.Query().Get("code")}, "code_verifier": {verifier},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var tokens struct {
		Access string `json:"access_token"`
		Error  string `json:"error_description"`
	}
	if err := json.NewDecoder(res.Body).Decode(&tokens); err != nil || tokens.Access == "" {
		t.Fatalf("%d %s %v", res.StatusCode, tokens.Error, err)
	}
	return tokens.Access
}

func call(t *testing.T, token, method string, params any) (int, http.Header, string) {
	t.Helper()
	message, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, resource, bytes.NewReader(message))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, res.Header, string(body)
}

type model struct {
	*httptest.Server
	heard []string
}

// newModel answers with a script, so that the check needs no key and ends the same way every
// time: it tries a tool that the agent may not use, then one that it may, and then it answers.
func newModel(t *testing.T) *model {
	t.Helper()
	m := &model{}
	tool := func(id, name, arguments string) map[string]any {
		return map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{
			map[string]any{"id": id, "type": "function", "function": map[string]string{"name": name, "arguments": arguments}},
		}}
	}
	script := []map[string]any{
		tool("1", "create_document", `{"title":"Notes"}`),
		tool("2", "list_documents", `{}`),
		{"role": "assistant", "content": "You have no documents."},
	}
	turn := 0
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var asked struct {
			Messages []struct {
				Role    string `json:"role"`
				Content any    `json:"content"`
			} `json:"messages"`
		}
		if !strings.HasSuffix(r.URL.Path, "/chat/completions") || turn >= len(script) || json.NewDecoder(r.Body).Decode(&asked) != nil {
			http.Error(w, "not in the script", http.StatusBadRequest)
			return
		}
		if last := asked.Messages[len(asked.Messages)-1]; last.Role == "tool" {
			said, _ := json.Marshal(last.Content)
			m.heard = append(m.heard, string(said))
		}
		reason := "tool_calls"
		if turn == len(script)-1 {
			reason = "stop"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "1", "object": "chat.completion", "created": 1, "model": "practice",
			"choices": []any{map[string]any{"index": 0, "finish_reason": reason, "message": script[turn]}},
			"usage":   map[string]int{"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
		})
		turn++
	}))
	t.Cleanup(m.Close)
	return m
}
