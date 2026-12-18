package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sebastian-mora/aegis/internal/audit"
	"github.com/sebastian-mora/aegis/internal/handler"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// staticVerifier accepts only the token "good".
type staticVerifier struct{}

func (staticVerifier) Verify(_ context.Context, raw string) (map[string]any, error) {
	if raw != "good" {
		return nil, errors.New("bad token")
	}
	return map[string]any{"sub": "alice"}, nil
}

// recordingSigner records the last request and returns err, or a fixed certificate.
type recordingSigner struct {
	got *handler.SigningRequest
	err error
}

func (s *recordingSigner) SignRequest(_ context.Context, req *handler.SigningRequest) (*handler.SigningResponse, error) {
	s.got = req
	if s.err != nil {
		return nil, s.err
	}
	return &handler.SigningResponse{Certificate: "cert"}, nil
}

// mock auditReader
type mockAuditReader struct {
	gotDays int
	err     error
}

func (m *mockAuditReader) Read(days int) ([]audit.KeySignEvent, error) {
	m.gotDays = days
	if m.err != nil {
		return nil, m.err
	}
	return []audit.KeySignEvent{}, nil
}

func newTestServer(t *testing.T, signer *recordingSigner) (http.Handler, ssh.PublicKey) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	caKey, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	return New(signer, staticVerifier{}, caKey, &mockAuditReader{}), caKey
}

func serve(h http.Handler, method, target, auth, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	req.Header.Set("User-Agent", "aegis-test")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestSignPassesVerifiedRequestToSigner(t *testing.T) {
	signer := &recordingSigner{}
	h, _ := newTestServer(t, signer)

	rec := serve(h, "POST", "/sign_user_key?ttl=60", "Bearer good", "ssh-ed25519 AAAA")

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "cert", rec.Body.String())
	require.NotNil(t, signer.got)
	assert.Equal(t, map[string]any{"sub": "alice"}, signer.got.Claims)
	assert.Equal(t, "ssh-ed25519 AAAA", signer.got.PublicKey)
	assert.Equal(t, "60", signer.got.TTL)
	assert.Equal(t, "192.0.2.1", signer.got.SourceIP) // httptest's RemoteAddr, port stripped
	assert.Equal(t, "aegis-test", signer.got.UserAgent)
}

func TestSignRejectsBadAuthBeforeSigning(t *testing.T) {
	for name, auth := range map[string]string{
		"missing header": "",
		"not bearer":     "Basic Zm9vOmJhcg==",
		"invalid token":  "Bearer forged",
	} {
		t.Run(name, func(t *testing.T) {
			signer := &recordingSigner{}
			h, _ := newTestServer(t, signer)

			rec := serve(h, "POST", "/sign_user_key", auth, "ssh-ed25519 AAAA")

			assert.Equal(t, http.StatusUnauthorized, rec.Code)
			assert.Nil(t, signer.got, "signer must not run")
		})
	}
}

func TestSignMapsSignerErrors(t *testing.T) {
	tests := map[error]int{
		handler.ErrInvalidRequest: http.StatusBadRequest,
		handler.ErrUnauthorized:   http.StatusUnauthorized,
		handler.ErrInternalServer: http.StatusInternalServerError,
		errors.New("kms down"):    http.StatusInternalServerError,
	}
	for err, want := range tests {
		t.Run(err.Error(), func(t *testing.T) {
			h, _ := newTestServer(t, &recordingSigner{err: err})
			rec := serve(h, "POST", "/sign_user_key", "Bearer good", "ssh-ed25519 AAAA")
			assert.Equal(t, want, rec.Code)
		})
	}
}

func TestSignRejectsOversizedBody(t *testing.T) {
	signer := &recordingSigner{}
	h, _ := newTestServer(t, signer)

	rec := serve(h, "POST", "/sign_user_key", "Bearer good", strings.Repeat("a", maxPublicKeyBytes+1))

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Nil(t, signer.got)
}

func TestPublicKeyNeedsNoAuth(t *testing.T) {
	h, caKey := newTestServer(t, &recordingSigner{})

	rec := serve(h, "GET", "/aegis.pub", "", "")

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, string(ssh.MarshalAuthorizedKey(caKey)), rec.Body.String())
}

func TestRouting(t *testing.T) {
	h, _ := newTestServer(t, &recordingSigner{})

	assert.Equal(t, http.StatusNotFound, serve(h, "GET", "/nope", "", "").Code)
	assert.Equal(t, http.StatusMethodNotAllowed, serve(h, "GET", "/sign_user_key", "Bearer good", "").Code)
	assert.Equal(t, http.StatusMethodNotAllowed, serve(h, "POST", "/aegis.pub", "", "").Code)
}

func TestPanicBecomes500(t *testing.T) {
	h := withRecover(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))

	assert.Equal(t, http.StatusInternalServerError, rec.Code)
}
