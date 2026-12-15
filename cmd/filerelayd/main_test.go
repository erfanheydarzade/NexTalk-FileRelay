package main

import "testing"

func TestBaseURL(t *testing.T) {
	ok := map[[2]string]string{
		{"127.0.0.1:8080", ""}:                     "http://127.0.0.1:8080",
		{"localhost:9", ""}:                        "http://localhost:9",
		{"0.0.0.0:8080", "https://relay.example/"}: "https://relay.example",
	}
	for in, want := range ok {
		if got, err := baseURL(in[0], in[1]); err != nil || got != want {
			t.Errorf("baseURL(%q,%q) = %q, %v; want %q", in[0], in[1], got, err, want)
		}
	}
	for _, addr := range []string{"0.0.0.0:8080", ":8080", "[::]:8080", "nonsense"} {
		if _, err := baseURL(addr, ""); err == nil {
			t.Errorf("baseURL(%q) should fail without --public-url", addr)
		}
	}
}
