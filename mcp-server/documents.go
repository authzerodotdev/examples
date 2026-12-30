package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Documents keeps the documents of each user in memory.
type Documents struct {
	mu sync.Mutex
	of map[string][]string
}

func NewDocuments() *Documents { return &Documents{of: map[string][]string{}} }

type nothing struct{}

type list struct {
	Titles []string `json:"titles"`
}

type newDocument struct {
	Title string `json:"title" jsonschema:"the title of the document, at most 100 characters"`
}

func (d *Documents) Server() *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "documents", Title: "Documents", Version: "1.0.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{
		Name: "list_documents", Description: "Lists the titles of your documents.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, d.list)
	mcp.AddTool(server, &mcp.Tool{
		Name: "create_document", Description: "Creates an empty document with a title.",
	}, d.create)
	return server
}

// The user comes from the token. A tool never takes one as an argument,
// because the model fills in the arguments.
func user(ctx context.Context, tool string) (string, error) {
	info := auth.TokenInfoFromContext(ctx)
	if info == nil || info.UserID == "" {
		return "", errors.New("nobody is signed in")
	}
	if !slices.Contains(info.Scopes, scopeOf[tool]) {
		return "", fmt.Errorf("the scope %q is missing", scopeOf[tool])
	}
	return info.UserID, nil
}

func (d *Documents) list(ctx context.Context, r *mcp.CallToolRequest, _ nothing) (*mcp.CallToolResult, list, error) {
	id, err := user(ctx, r.Params.Name)
	if err != nil {
		return nil, list{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return nil, list{append([]string{}, d.of[id]...)}, nil
}

func (d *Documents) create(ctx context.Context, r *mcp.CallToolRequest, in newDocument) (*mcp.CallToolResult, list, error) {
	id, err := user(ctx, r.Params.Name)
	if err != nil {
		return nil, list{}, err
	}
	if in.Title == "" || len([]rune(in.Title)) > 100 {
		return nil, list{}, errors.New("a title has 1 to 100 characters")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.of[id]) >= 100 {
		return nil, list{}, errors.New("you have 100 documents, which is the limit")
	}
	d.of[id] = append(d.of[id], in.Title)
	return nil, list{slices.Clone(d.of[id])}, nil
}
