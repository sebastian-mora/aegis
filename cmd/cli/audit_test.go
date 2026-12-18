package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sebastian-mora/aegis/internal/audit"
	"github.com/stretchr/testify/assert"
)

func runAuditAgainst(t *testing.T, handler http.HandlerFunc) error {
	t.Helper()
	aegisServer := httptest.NewServer(handler)
	defer aegisServer.Close()
	authServer := mockDeviceCodeServer()
	defer authServer.Close()

	configPathFlag = t.TempDir()

	return runAudit(ClientConfig{
		AuthDomain:           authServer.URL,
		ClientID:             "mock-client-id",
		AegisEndpoint:        aegisServer.URL,
		AuthenticationMethod: "device_code",
	}, 7, new(bool))
}

func TestRunAudit(t *testing.T) {
	called := false
	err := runAuditAgainst(t, func(w http.ResponseWriter, r *http.Request) {
		called = true
		assert.Equal(t, "/audit", r.URL.Path)
		assert.Equal(t, "7", r.URL.Query().Get("days"))
		assert.True(t, strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ey"))
		json.NewEncoder(w).Encode([]audit.KeySignEvent{{Sub: "alice", SignedAt: time.Now()}})
	})
	assert.NoError(t, err)
	assert.True(t, called)
}

func TestRunAudit_ServerError(t *testing.T) {
	err := runAuditAgainst(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "internal server error", http.StatusInternalServerError)
	})
	assert.ErrorContains(t, err, "failed to read audit events")
}

func TestWriteAuditTable(t *testing.T) {
	var buf bytes.Buffer
	err := writeAuditTable(&buf, []audit.KeySignEvent{{
		SignedAt:         time.Now(),
		Sub:              "alice",
		Principals:       []string{"admin", "dev"},
		SourceIp:         "203.0.113.7",
		CertificateKeyId: "key-1",
	}})
	assert.NoError(t, err)

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	assert.Len(t, lines, 2)
	assert.Contains(t, lines[0], "SIGNED AT")
	for _, want := range []string{"alice", "admin,dev", "203.0.113.7", "key-1", " -  "} {
		assert.Contains(t, lines[1], want)
	}
}
