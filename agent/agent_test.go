package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/firebase/genkit/go/ai"
	"github.com/firebase/genkit/go/genkit"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type application struct {
	*httptest.Server
	asked   int
	seconds int
}

// newApplication is an application that checks the statement of the agent and hands out token-1, token-2 and so on.
func newApplication(t *testing.T, key *ecdsa.PublicKey) *application {
	t.Helper()
	te := &application{seconds: 3600}
	mux := http.NewServeMux()
	te.Server = httptest.NewServer(mux)
	t.Cleanup(te.Close)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": te.URL, "token_endpoint": te.URL + "/token"})
	})
	used := map[string]bool{}
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		statement, err := jwt.ParseSigned(r.FormValue("client_assertion"), []jose.SignatureAlgorithm{jose.ES256})
		var claims jwt.Claims
		if err == nil {
			err = statement.Claims(key, &claims)
		}
		if err == nil {
			err = claims.ValidateWithLeeway(jwt.Expected{Issuer: "document-agent", Subject: "document-agent", AnyAudience: jwt.Audience{te.URL}, Time: time.Now()}, 0)
		}
		if err != nil || used[claims.ID] || r.FormValue("grant_type") != "client_credentials" || r.FormValue("scope") != "documents:read" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client"})
			return
		}
		used[claims.ID] = true
		te.asked++
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "token-" + string(rune('0'+te.asked)), "token_type": "Bearer", "expires_in": te.seconds})
	})
	return te
}

func newKey(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func TestATokenIsKeptUntilShortlyBeforeItEnds(t *testing.T) {
	key, private := newKey(t)
	te := newApplication(t, &key.PublicKey)
	who := Identity{Issuer: te.URL, ClientID: "document-agent", PrivateKey: private, Resource: "https://mcp.example.com/mcp", Scopes: []string{"documents:read"}}
	source, err := NewTokens(t.Context(), who)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if got, err := source.Token(); err != nil || got.AccessToken != "token-1" {
			t.Fatalf("%+v, %v", got, err)
		}
	}
	te.seconds = 30
	if source, err = NewTokens(t.Context(), who); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"token-2", "token-3"} {
		if got, err := source.Token(); err != nil || got.AccessToken != want {
			t.Fatalf("%+v, %v, want %s", got, err, want)
		}
	}
	_, who.PrivateKey = newKey(t)
	if source, err = NewTokens(t.Context(), who); err != nil {
		t.Fatal(err)
	}
	if got, err := source.Token(); err == nil || !strings.Contains(err.Error(), "invalid_client") {
		t.Errorf("with the key of a stranger: %+v, %v", got, err)
	}
}

func TestTheAgentUsesTheToolsAndTheModelLearnsOfARefusal(t *testing.T) {
	key, private := newKey(t)
	te := newApplication(t, &key.PublicKey)

	server := mcp.NewServer(&mcp.Implementation{Name: "documents", Version: "1"}, nil)
	type title struct {
		Title string `json:"title"`
	}
	mcp.AddTool(server, &mcp.Tool{Name: "list_documents", Description: "Lists the titles."}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, []string, error) {
		return nil, []string{"Plan"}, nil
	})
	mcp.AddTool(server, &mcp.Tool{Name: "create_document", Description: "Creates one."}, func(context.Context, *mcp.CallToolRequest, title) (*mcp.CallToolResult, any, error) {
		t.Error("the tool ran without its scope")
		return nil, nil, nil
	})
	calls := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token-1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if bytes.Contains(body, []byte("create_document")) {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="documents:write"`)
			http.Error(w, "insufficient scope", http.StatusForbidden)
			return
		}
		calls.ServeHTTP(w, r)
	}))
	t.Cleanup(site.Close)

	source, err := NewTokens(t.Context(), Identity{Issuer: te.URL, ClientID: "document-agent", PrivateKey: private, Resource: site.URL, Scopes: []string{"documents:read"}})
	if err != nil {
		t.Fatal(err)
	}
	session, err := Connect(t.Context(), site.URL, source)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	// A model with a script, so that the test ends the same way every time and needs no key.
	g := genkit.Init(t.Context(), genkit.WithDefaultModel("test/script"))
	var heard []string
	script := []*ai.Part{
		ai.NewToolRequestPart(&ai.ToolRequest{Name: "create_document", Ref: "1", Input: map[string]any{"title": "Notes"}}),
		ai.NewToolRequestPart(&ai.ToolRequest{Name: "list_documents", Ref: "2", Input: map[string]any{}}),
		ai.NewTextPart("You have one document, Plan."),
	}
	genkit.DefineModelAction(g, "test/script", &ai.ModelOptions{Supports: &ai.ModelSupports{Tools: true, Multiturn: true, SystemRole: true}},
		func(_ context.Context, r *ai.ModelRequest, _ *struct{}, _ ai.ModelStreamCallback) (*ai.ModelResponse, error) {
			for _, p := range r.Messages[len(r.Messages)-1].Content {
				if p.IsToolResponse() {
					said, _ := json.Marshal(p.ToolResponse.Output)
					heard = append(heard, string(said))
				}
			}
			next := script[0]
			script = script[1:]
			return &ai.ModelResponse{Message: ai.NewModelMessage(next), FinishReason: ai.FinishReasonStop}, nil
		})
	got, err := Do(t.Context(), g, session, "What do I have?")
	if err != nil || got != "You have one document, Plan." {
		t.Fatalf("%q, %v", got, err)
	}
	if len(heard) != 2 || !strings.Contains(heard[0], "error") || !strings.Contains(heard[1], "Plan") {
		t.Errorf("the model heard %q", heard)
	}
}
