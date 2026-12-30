// An agent that works for itself, without a person. It holds no password and no API key for
// the MCP server: it signs a short statement with its own key and gets a token for one hour.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/firebase/genkit/go/genkit"
	"github.com/firebase/genkit/go/plugins/compat_oai"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	task := strings.Join(os.Args[1:], " ")
	if task == "" {
		return fmt.Errorf(`say what to do, such as: go run . "Which documents do I have?"`)
	}
	private, err := os.ReadFile(os.Getenv("PRIVATE_KEY_FILE"))
	if err != nil {
		return fmt.Errorf("PRIVATE_KEY_FILE: %w", err)
	}
	server := os.Getenv("MCP_SERVER")
	tokens, err := NewTokens(ctx, Identity{
		Issuer: os.Getenv("AUTHZERO_ISSUER"), ClientID: os.Getenv("AUTHZERO_CLIENT_ID"), PrivateKey: private,
		Resource: server, Scopes: []string{"documents:read"},
	})
	if err != nil {
		return err
	}
	session, err := Connect(ctx, server, tokens)
	if err != nil {
		return err
	}
	defer session.Close()

	// Any service that speaks the chat completions API works, also one on your own machine.
	model := &compat_oai.OpenAICompatible{Provider: "model", BaseURL: os.Getenv("MODEL_URL"), APIKey: os.Getenv("MODEL_KEY")}
	g := genkit.Init(ctx, genkit.WithPlugins(model), genkit.WithDefaultModel("model/"+os.Getenv("MODEL")))
	answer, err := Do(ctx, g, session, task)
	if err != nil {
		return err
	}
	fmt.Println(answer)
	return nil
}
