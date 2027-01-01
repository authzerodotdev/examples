package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

const (
	read  = "documents:read"
	write = "documents:write"

	maxBody = 1 << 20
)

// Every tool needs one scope. The tools check it themselves, see documents.go.
var scopeOf = map[string]string{
	"list_documents":  read,
	"create_document": write,
}

// Guard lets a request pass only with a token that the application made for this server.
type Guard struct {
	issuer, resource, metadata string
	host, path, metadataPath   string
	tokens                     *oidc.IDTokenVerifier
}

func NewGuard(ctx context.Context, issuer, resource string) (*Guard, error) {
	u, err := url.Parse(resource)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path == "" || strings.HasSuffix(u.Path, "/") {
		return nil, fmt.Errorf("RESOURCE is the address that clients connect to, such as https://mcp.example.com/mcp, not %q", resource)
	}
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("AUTHZERO_ISSUER: %w", err)
	}
	// The path of the server follows the well-known part (RFC 9728).
	wellKnown := "/.well-known/oauth-protected-resource" + u.Path
	return &Guard{
		issuer: issuer, resource: resource, metadata: u.Scheme + "://" + u.Host + wellKnown,
		host: u.Host, path: u.Path, metadataPath: wellKnown,
		// This checks the signature, the issuer, the audience and the expiry.
		tokens: provider.VerifierContext(ctx, &oidc.Config{ClientID: resource, SupportedSigningAlgs: []string{oidc.ES256}}),
	}, nil
}

func (g *Guard) Protect(server *mcp.Server) http.Handler {
	calls := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{
		Stateless: true, JSONResponse: true,
		// The SDK refuses every public name when a proxy on the same machine passes the request on.
		// This server knows its own name and checks it below instead.
		DisableLocalhostProtection: true,
	})
	mux := http.NewServeMux()
	mux.Handle(g.metadataPath, auth.ProtectedResourceMetadataHandler(&oauthex.ProtectedResourceMetadata{
		Resource:               g.resource,
		AuthorizationServers:   []string{g.issuer},
		ScopesSupported:        []string{read, write},
		BearerMethodsSupported: []string{"header"},
	}))
	mux.HandleFunc(g.path, func(w http.ResponseWriter, r *http.Request) {
		if r.Host != g.host {
			http.Error(w, "this server has another name", http.StatusMisdirectedRequest)
			return
		}
		scopes, err := needed(w, r)
		if err != nil {
			http.Error(w, "the request is too large", http.StatusRequestEntityTooLarge)
			return
		}
		// Without a valid token this answers 401 and says where the metadata is,
		// and without the scope 403 and says which one is missing.
		auth.RequireBearerToken(g.check, &auth.RequireBearerTokenOptions{ResourceMetadataURL: g.metadata, Scopes: scopes})(calls).ServeHTTP(w, r)
	})
	return mux
}

// needed looks ahead at which tool a request calls and gives the scope for it, so that
// a missing scope is answered in the way that lets a client ask the person for more.
// Everything else, such as listing the tools, works with any valid token.
func needed(w http.ResponseWriter, r *http.Request) ([]string, error) {
	if r.Method != http.MethodPost {
		return nil, nil
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		return nil, err
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	var call struct {
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	if json.Unmarshal(body, &call) != nil || call.Method != "tools/call" || scopeOf[call.Params.Name] == "" {
		return nil, nil
	}
	return []string{scopeOf[call.Params.Name]}, nil
}

func (g *Guard) check(ctx context.Context, raw string, _ *http.Request) (*auth.TokenInfo, error) {
	refuse := func(why string) (*auth.TokenInfo, error) { return nil, fmt.Errorf("%w: %s", auth.ErrInvalidToken, why) }
	token, err := g.tokens.Verify(ctx, raw)
	if err != nil {
		return refuse("it is not a valid token of the application for this server")
	}
	// An ID token is signed with the same keys. Only typ tells the two apart for sure.
	signed, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || signed.Signatures[0].Header.ExtraHeaders[jose.HeaderType] != "at+jwt" {
		return refuse("it is not an access token")
	}
	var claims struct {
		Scope        string          `json:"scope"`
		Client       string          `json:"client_id"`
		Confirmation json.RawMessage `json:"cnf"`
	}
	if err := token.Claims(&claims); err != nil {
		return refuse("its claims cannot be read")
	}
	if claims.Confirmation != nil {
		return refuse("it is bound to a key, and this server does not check the proof")
	}
	return &auth.TokenInfo{
		UserID: token.Subject, Scopes: strings.Fields(claims.Scope), Expiration: token.Expiry,
		Extra: map[string]any{"client_id": claims.Client},
	}, nil
}
