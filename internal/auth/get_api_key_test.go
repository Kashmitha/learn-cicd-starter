package auth

import (
	"errors"
	"net/http"
	"testing"
)

func TestGetAPIKey(t *testing.T) {
	// 1. Valid header
	headers := http.Header{}
	headers.Set("Authorization", "ApiKey secret123")

	key, err := GetAPIKey(headers)
	if err != nil || key != "secret123" {
		t.Fatalf("expected 'secret123' and nil error, got %q and %v", key, err)
	}

	// 2. Missing header
	_, err = GetAPIKey(http.Header{})
	if !errors.Is(err, ErrNoAuthHeaderIncluded) {
		t.Fatalf("expected ErrNoAuthHeaderIncluded, got %v", err)
	}

	// 3. Malformed header
	headers.Set("Authorization", "Bearer secret123")
	_, err = GetAPIKey(headers)
	if err == nil {
		t.Fatalf("expected error for malformed header, got nil")
	}
}
