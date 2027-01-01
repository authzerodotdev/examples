package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"
)

// Identity says who the agent is and what it wants a token for.
type Identity struct {
	Issuer, ClientID string
	PrivateKey       []byte
	Resource         string
	Scopes           []string
}

type tokens struct {
	Identity
	ctx      context.Context
	endpoint string
	signer   jose.Signer
}

// NewTokens gives a source that keeps a token and asks for the next one shortly before it ends.
func NewTokens(ctx context.Context, who Identity) (oauth2.TokenSource, error) {
	block, _ := pem.Decode(who.PrivateKey)
	if block == nil {
		return nil, errors.New("the private key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("read the private key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("the private key has to be for ES256")
	}
	// Without a kid in the statement, AuthZero tries the keys that you registered.
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil)
	if err != nil {
		return nil, err
	}
	var application struct {
		Issuer   string `json:"issuer"`
		Endpoint string `json:"token_endpoint"`
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, who.Issuer+"/.well-known/oauth-authorization-server", nil)
	if err != nil {
		return nil, err
	}
	if err := answer(r, &application); err != nil {
		return nil, fmt.Errorf("read the metadata of the application: %w", err)
	}
	if application.Issuer != who.Issuer {
		return nil, fmt.Errorf("the metadata belongs to %s, not to %s", application.Issuer, who.Issuer)
	}
	return oauth2.ReuseTokenSourceWithExpiry(nil, &tokens{who, ctx, application.Endpoint, signer}, time.Minute), nil
}

func (t *tokens) Token() (*oauth2.Token, error) {
	now := time.Now()
	statement, err := jwt.Signed(t.signer).Claims(jwt.Claims{
		// The audience is the application, and the statement works once.
		Issuer: t.ClientID, Subject: t.ClientID, Audience: jwt.Audience{t.Issuer}, ID: rand.Text(),
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Minute)),
	}).Serialize()
	if err != nil {
		return nil, err
	}
	r, err := http.NewRequestWithContext(t.ctx, http.MethodPost, t.endpoint, strings.NewReader(url.Values{
		"grant_type":            {"client_credentials"},
		"resource":              {t.Resource},
		"scope":                 {strings.Join(t.Scopes, " ")},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {statement},
	}.Encode()))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var got struct {
		Token   string `json:"access_token"`
		Type    string `json:"token_type"`
		Seconds int    `json:"expires_in"`
	}
	if err := answer(r, &got); err != nil {
		return nil, fmt.Errorf("get a token: %w", err)
	}
	if got.Token == "" || !strings.EqualFold(got.Type, "Bearer") {
		return nil, errors.New("the application did not answer with a bearer token")
	}
	return &oauth2.Token{AccessToken: got.Token, TokenType: "Bearer", Expiry: now.Add(time.Duration(got.Seconds) * time.Second)}, nil
}

func answer(r *http.Request, into any) error {
	client := &http.Client{Timeout: 10 * time.Second}
	res, err := client.Do(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		var said struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		_ = json.Unmarshal(body, &said)
		return fmt.Errorf("%s %s %s", res.Status, said.Error, said.Description)
	}
	return json.Unmarshal(body, into)
}
