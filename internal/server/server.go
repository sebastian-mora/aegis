// Package server is the Aegis HTTP API: a standard library router that runs the same
// behind a Lambda function URL or a local net/http server.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/sebastian-mora/aegis/internal/audit"
	"github.com/sebastian-mora/aegis/internal/auth"
	"github.com/sebastian-mora/aegis/internal/handler"
	"github.com/sebastian-mora/aegis/internal/logger"
	"golang.org/x/crypto/ssh"
)

// maxPublicKeyBytes caps the sign request body; an authorized_keys line is far smaller.
const maxPublicKeyBytes = 16 << 10

type server struct {
	signer      handler.Signer
	verifier    auth.TokenVerifier
	caPublicKey []byte // authorized_keys format
	auditReader audit.AuditReader
}

// New returns the API's routes:
//
//	POST /sign_user_key  bearer token required; body is the user's SSH public key
//	GET  /aegis.pub      the CA public key, no auth
func New(signer handler.Signer, verifier auth.TokenVerifier, caPublicKey ssh.PublicKey, auditReader audit.AuditReader) http.Handler {
	s := &server{
		signer:      signer,
		verifier:    verifier,
		auditReader: auditReader,
		caPublicKey: ssh.MarshalAuthorizedKey(caPublicKey),
	}

	mux := http.NewServeMux()
	mux.Handle("POST /sign_user_key", s.requireAuth(http.HandlerFunc(s.handleSign)))
	mux.HandleFunc("GET /aegis.pub", s.handlePublicKey)
	mux.Handle("GET /audit", s.requireAuth(http.HandlerFunc(s.handleAudit)))

	return withRecover(withRequestContext(mux))
}

type claimsKey struct{}

// requireAuth verifies the bearer token and passes its claims on in the request context.
func (s *server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		header := r.Header.Get("Authorization")
		if header == "" {
			http.Error(w, "Missing Authorization header", http.StatusUnauthorized)
			return
		}
		if !strings.HasPrefix(header, prefix) {
			http.Error(w, "Invalid Authorization format", http.StatusUnauthorized)
			return
		}

		claims, err := s.verifier.Verify(r.Context(), strings.TrimPrefix(header, prefix))
		if err != nil {
			logger.Error(r.Context(), "token verification failed", "error", err)
			http.Error(w, "Unauthorized: invalid or missing authentication", http.StatusUnauthorized)
			return
		}

		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), claimsKey{}, claims)))
	})
}

func (s *server) handleSign(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	claims, _ := ctx.Value(claimsKey{}).(map[string]any)

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPublicKeyBytes))
	if err != nil {
		http.Error(w, "Bad request: invalid input parameters", http.StatusBadRequest)
		return
	}

	resp, err := s.signer.SignRequest(ctx, &handler.SigningRequest{
		Claims:    claims,
		PublicKey: string(body),
		TTL:       r.URL.Query().Get("ttl"),
		SourceIP:  clientIP(r),
		UserAgent: r.UserAgent(),
	})
	if err != nil {
		logger.Error(ctx, "signing request failed", "error", err)
		switch {
		case errors.Is(err, handler.ErrUnauthorized):
			http.Error(w, "Unauthorized: invalid or missing authentication", http.StatusUnauthorized)
		case errors.Is(err, handler.ErrInvalidRequest):
			http.Error(w, "Bad request: invalid input parameters", http.StatusBadRequest)
		default:
			http.Error(w, "Internal server error", http.StatusInternalServerError)
		}
		return
	}

	w.Header().Set("Content-Type", "text/plain")
	io.WriteString(w, resp.Certificate)
}

func (s *server) handlePublicKey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.Write(s.caPublicKey)
}

func (s *server) handleAudit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// default to 30 days
	days := 30

	daysStr := r.URL.Query().Get("days")
	if daysStr != "" {
		if d, err := strconv.Atoi(daysStr); err == nil {
			days = d
		}
	}

	events, err := s.auditReader.Read(days)
	if err != nil {
		logger.Error(ctx, "failed to read audit events", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(events)
}

// withRecover turns a handler panic into a 500. lambdaurl runs handlers on a goroutine it
// does not recover, so an unrecovered panic would kill the Lambda instance.
func withRecover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				logger.Error(r.Context(), "handler panicked", "panic", v, "stack", string(debug.Stack()))
				http.Error(w, "Internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// withRequestContext adds the caller's IP to the context for logging.
func withRequestContext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), logger.SourceIPKey, clientIP(r))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// clientIP is RemoteAddr without the port. A local server sets "ip:port"; the
// function URL adapter sets the bare source IP.
func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}
