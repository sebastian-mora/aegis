package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testKid = "test-key"

// fakeIdP serves OIDC discovery and a JWKS holding one RSA key.
type fakeIdP struct {
	*httptest.Server
	key *rsa.PrivateKey
}

func newFakeIdP(t *testing.T) *fakeIdP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	idp := &fakeIdP{key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                idp.URL,
			"jwks_uri":                              idp.URL + "/jwks",
			"authorization_endpoint":                idp.URL + "/authorize",
			"token_endpoint":                        idp.URL + "/token",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA",
			"kid": testKid,
			"alg": "RS256",
			"use": "sig",
			"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	idp.Server = httptest.NewServer(mux)
	t.Cleanup(idp.Close)
	return idp
}

func (idp *fakeIdP) claims() jwt.MapClaims {
	return jwt.MapClaims{
		"iss":   idp.URL,
		"sub":   "alice",
		"aud":   "aegis",
		"exp":   time.Now().Add(time.Hour).Unix(),
		"iat":   time.Now().Unix(),
		"email": "alice@example.com",
	}
}

func signRS256(t *testing.T, key *rsa.PrivateKey, claims jwt.MapClaims) string {
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = testKid
	s, err := tok.SignedString(key)
	require.NoError(t, err)
	return s
}

func TestOIDCVerifier(t *testing.T) {
	idp := newFakeIdP(t)
	v, err := NewOIDCVerifier(context.Background(), idp.URL, "aegis")
	require.NoError(t, err)

	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	with := func(k string, val any) jwt.MapClaims {
		c := idp.claims()
		c[k] = val
		return c
	}

	noneToken, err := jwt.NewWithClaims(jwt.SigningMethodNone, idp.claims()).SignedString(jwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)

	tests := []struct {
		name  string
		token string
		ok    bool
	}{
		{"valid", signRS256(t, idp.key, idp.claims()), true},
		{"audience list containing an allowed one", signRS256(t, idp.key, with("aud", []string{"other", "aegis"})), true},
		{"wrong audience", signRS256(t, idp.key, with("aud", "someone-else")), false},
		{"wrong issuer", signRS256(t, idp.key, with("iss", "https://evil.example.com")), false},
		{"expired", signRS256(t, idp.key, with("exp", time.Now().Add(-time.Hour).Unix())), false},
		{"signed by another key", signRS256(t, otherKey, idp.claims()), false},
		{"alg none", noneToken, false},
		{"garbage", "not-a-jwt", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims, err := v.Verify(context.Background(), tt.token)
			if !tt.ok {
				assert.Error(t, err)
				assert.Nil(t, claims)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "alice", claims["sub"])
			assert.Equal(t, "alice@example.com", claims["email"])
		})
	}
}

func TestNewOIDCVerifier_RequiresAudience(t *testing.T) {
	_, err := NewOIDCVerifier(context.Background(), "https://idp.example.com", "")
	assert.Error(t, err)
}

func TestNewOIDCVerifier_IssuerUnreachable(t *testing.T) {
	_, err := NewOIDCVerifier(context.Background(), "http://127.0.0.1:1", "aegis")
	assert.Error(t, err)
}
