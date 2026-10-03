package apiclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNew(t *testing.T) {
	client := New("http://127.0.0.1:8080", "secret")

	if client == nil {
		t.Fatal("New가 nil을 반환함")
	}
	if client.baseURL != "http://127.0.0.1:8080" {
		t.Fatalf(
			"baseURL = %q, 예상값 = %q",
			client.baseURL,
			"http://127.0.0.1:8080",
		)
	}
	if client.apiKey != "secret" {
		t.Fatalf(
			"apiKey = %q, 예상값 = %q",
			client.apiKey,
			"secret",
		)
	}
}

func TestDown(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		},
	))
	defer server.Close()

	client := New(server.URL, "secret")

	err := client.Down(context.Background())
	if err != nil {
		t.Fatalf("Down() 에러: %v", err)
	}
}
