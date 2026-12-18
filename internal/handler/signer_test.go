package handler

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDisplayName(t *testing.T) {
	tests := []struct {
		name     string
		claims   map[string]any
		expected string
	}{
		{"prefers email", map[string]any{"email": "alice@example.com", "preferred_username": "alice"}, "alice@example.com"},
		{"falls back to username", map[string]any{"email": "", "preferred_username": "alice"}, "alice"},
		{"falls back to subject", map[string]any{}, "test-sub"},
		{"ignores non-string claims", map[string]any{"email": 42}, "test-sub"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, displayName(tt.claims, "test-sub"))
		})
	}
}
