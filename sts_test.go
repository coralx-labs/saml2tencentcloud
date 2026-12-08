package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSTSExchangeFailures(t *testing.T) {
	for _, tc := range []struct{ name, response, want string }{
		{"api error", `{"Response":{"Error":{"Code":"UnauthorizedOperation","Message":"sensitive-details"},"RequestId":"request-123"}}`, "UnauthorizedOperation (request ID: request-123)"},
		{"missing token", `{"Response":{"Credentials":{"TmpSecretId":"id","TmpSecretKey":"sensitive-details"},"ExpiredTime":4102444800}}`, "incomplete or expired"},
		{"expired", `{"Response":{"Credentials":{"TmpSecretId":"id","TmpSecretKey":"sensitive-details","Token":"token"},"ExpiredTime":1}}`, "incomplete or expired"},
		{"malformed JSON", `sensitive-details {`, "invalid STS response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprint(w, tc.response)
			}))
			defer server.Close()
			got, err := newSTSClient(server.URL).assumeRole(context.Background(), "ap-guangzhou", assumeRoleRequest{})
			if got != (credentials{}) || err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "sensitive-details") {
				t.Fatalf("expected a redacted error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestSTSDoesNotForwardAssertionToRedirect(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			t.Error("STS request was redirected")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, "/other-endpoint", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	_, err := newSTSClient(server.URL).assumeRole(context.Background(), "ap-guangzhou", assumeRoleRequest{Assertion: "test-assertion"})
	if err == nil || !strings.Contains(err.Error(), "assertion was not forwarded") {
		t.Fatalf("unexpected redirect result: %v", err)
	}
}
