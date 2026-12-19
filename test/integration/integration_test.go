//go:build integration

// Package integration tests a deployed Aegis stack from GitHub Actions, using the job's
// own OIDC token. See .github/workflows/integration.yml.
package integration

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sebastian-mora/aegis/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// These must match the test stack's jwt_audience and the principal in its jsme_expression.
const (
	audience  = "aegis-integration-test"
	principal = "ci-test"
)

var httpClient = &http.Client{Timeout: 30 * time.Second}

func TestSign_IssuesValidCertificate(t *testing.T) {
	pubKey := newPublicKey(t)

	out, err := client.NewAegisClient(env(t, "AEGIS_URL"), githubToken(t, audience)).
		SubmitPublicKey(client.PublicKeySignRequest{PublicKey: pubKey, TTL: 5 * time.Minute})
	require.NoError(t, err)

	cert := requireValidCert(t, out)
	assert.Equal(t, pubKey, string(ssh.MarshalAuthorizedKey(cert.Key)), "certificate is for a different key")
	assert.InDelta(t, 300, cert.ValidBefore-cert.ValidAfter, 2, "certificate lifetime in seconds")
}

func TestSign_RejectsRequest(t *testing.T) {
	tests := []struct {
		name     string
		audience string // empty sends no token
		body     string // empty sends a valid public key
		want     int
	}{
		{name: "no token", want: http.StatusUnauthorized},
		{name: "wrong audience", audience: "wrong-audience", want: http.StatusUnauthorized},
		{name: "invalid public key", audience: audience, body: "not a key", want: http.StatusBadRequest},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := tt.body
			if body == "" {
				body = newPublicKey(t)
			}
			endpoint, err := url.JoinPath(env(t, "AEGIS_URL"), "sign_user_key")
			require.NoError(t, err)
			req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
			require.NoError(t, err)
			if tt.audience != "" {
				req.Header.Set("Authorization", "Bearer "+githubToken(t, tt.audience))
			}

			status, _ := do(t, req)
			assert.Equal(t, tt.want, status)
		})
	}
}

// requireValidCert checks that a certificate is accepted by OpenSSH, is in date, names exactly
// the test principal and is signed by the key the stack publishes at /aegis.pub.
func requireValidCert(t *testing.T, raw []byte) *ssh.Certificate {
	t.Helper()

	key, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	require.NoError(t, err)
	cert, ok := key.(*ssh.Certificate)
	require.True(t, ok, "expected a certificate, got %s", key.Type())

	endpoint, err := url.JoinPath(env(t, "AEGIS_URL"), "aegis.pub")
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	require.NoError(t, err)
	status, body := do(t, req)
	require.Equal(t, http.StatusOK, status)
	ca, _, _, _, err := ssh.ParseAuthorizedKey(body)
	require.NoError(t, err)

	assert.EqualValues(t, ssh.UserCert, cert.CertType)
	assert.Equal(t, []string{principal}, cert.ValidPrincipals)
	assert.Equal(t, ca.Marshal(), cert.SignatureKey.Marshal(), "not signed by the key at /aegis.pub")

	// CheckCert verifies the signature and dates. Looking slightly ahead tolerates clock skew.
	checker := ssh.CertChecker{Clock: func() time.Time { return time.Now().Add(30 * time.Second) }}
	require.NoError(t, checker.CheckCert(principal, cert))
	return cert
}

// githubToken asks GitHub for an OIDC token; the job needs the id-token: write permission.
func githubToken(t *testing.T, audience string) string {
	t.Helper()
	u, err := url.Parse(env(t, "ACTIONS_ID_TOKEN_REQUEST_URL"))
	require.NoError(t, err)
	query := u.Query()
	query.Set("audience", audience)
	u.RawQuery = query.Encode()

	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+env(t, "ACTIONS_ID_TOKEN_REQUEST_TOKEN"))
	status, body := do(t, req)
	require.Equal(t, http.StatusOK, status, "requesting a GitHub OIDC token")

	var token struct{ Value string }
	require.NoError(t, json.Unmarshal(body, &token))
	require.NotEmpty(t, token.Value)
	return token.Value
}

func newPublicKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	sshPub, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	return string(ssh.MarshalAuthorizedKey(sshPub))
}

func do(t *testing.T, req *http.Request) (int, []byte) {
	t.Helper()
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, body
}

// env fails rather than skips, so a missing setting can't pass as a green run.
func env(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	require.NotEmpty(t, value, "%s is not set", name)
	return value
}
