// A remote MCP server that people connect their AI applications to.
// AuthZero signs the people in; this server checks the tokens and decides per tool.
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	issuer, resource := os.Getenv("AUTHZERO_ISSUER"), os.Getenv("RESOURCE")
	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = "127.0.0.1:4000"
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	guard, err := NewGuard(ctx, issuer, resource)
	if err != nil {
		return err
	}
	server := &http.Server{Addr: addr, Handler: guard.Protect(NewDocuments().Server()), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		last, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(last)
	}()
	log.Printf("%s is served at %s", resource, addr)
	if err := server.ListenAndServe(); err != http.ErrServerClosed {
		return err
	}
	return nil
}
