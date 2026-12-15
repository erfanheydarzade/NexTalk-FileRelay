package cors

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNormalizeOrigin(t *testing.T) {
	cases := map[string]string{
		"HTTP://LOCALHOST:80/":      "http://localhost",
		"https://Relay.Example:443": "https://relay.example",
		"http://127.0.0.1:8000":     "http://127.0.0.1:8000",
		"https://[::1]:9443":        "https://[::1]:9443",
	}
	for input, want := range cases {
		got, err := NormalizeOrigin(input)
		if err != nil || got != want {
			t.Errorf("NormalizeOrigin(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, input := range []string{
		"", "*", "https://*.example", "https://relay.example/path",
		"https://relay.example/?x=1", "ftp://relay.example",
		"https://user:pass@relay.example",
	} {
		if _, err := NormalizeOrigin(input); err == nil {
			t.Errorf("NormalizeOrigin(%q) should fail", input)
		}
	}
}

func TestParseOrigins(t *testing.T) {
	got, err := ParseOrigins(" http://127.0.0.1:8000,https://relay.example/, ")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d origins, want 2", len(got))
	}
	if _, ok := got["http://127.0.0.1:8000"]; !ok {
		t.Fatal("loopback origin missing")
	}
	if _, err := ParseOrigins("https://good.example,*"); err == nil {
		t.Fatal("wildcard should be rejected")
	}
}

func TestMiddlewarePreflightAndExactMatch(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})
	allowed, _ := ParseOrigins("http://localhost:8000")
	h := Middleware(allowed, next)

	req := httptest.NewRequest(http.MethodOptions, "http://127.0.0.1:8080/fr/v1/register", nil)
	req.Header.Set("Origin", "http://localhost:8000")
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "content-type")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent || called {
		t.Fatalf("preflight status=%d next called=%v", w.Code, called)
	}
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:8000" {
		t.Fatalf("allow-origin=%q", got)
	}
	if !strings.Contains(w.Header().Get("Access-Control-Allow-Headers"), "Content-Type") {
		t.Fatal("Content-Type missing from allowed headers")
	}

	called = false
	bad := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/fr/v1/register", strings.NewReader("x"))
	bad.Header.Set("Origin", "http://127.0.0.1:8000")
	badW := httptest.NewRecorder()
	h.ServeHTTP(badW, bad)
	if badW.Code != http.StatusForbidden || called {
		t.Fatalf("foreign origin status=%d next called=%v", badW.Code, called)
	}
}

func TestMiddlewareAllowsApprovedAndNonBrowserRequests(t *testing.T) {
	called := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	})
	allowed, _ := ParseOrigins("https://relay.example")
	h := Middleware(allowed, next)

	approved := httptest.NewRequest(http.MethodPost, "https://relay.example/fr/v1/register", nil)
	approved.Header.Set("Origin", "https://relay.example")
	approvedW := httptest.NewRecorder()
	h.ServeHTTP(approvedW, approved)
	if approvedW.Code != http.StatusOK || approvedW.Header().Get("Access-Control-Allow-Origin") != "https://relay.example" {
		t.Fatalf("approved request status=%d headers=%v", approvedW.Code, approvedW.Header())
	}

	plain := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/fr/v1/hello", nil)
	plainW := httptest.NewRecorder()
	h.ServeHTTP(plainW, plain)
	if plainW.Code != http.StatusOK {
		t.Fatalf("originless request status=%d", plainW.Code)
	}
	if called != 2 {
		t.Fatalf("next called %d times, want 2", called)
	}
}

func TestMiddlewareRejectsUnexpectedPreflightHeaders(t *testing.T) {
	allowed, _ := ParseOrigins("http://localhost:8000")
	h := Middleware(allowed, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler must not receive failed preflight")
	}))
	req := httptest.NewRequest(http.MethodOptions, "http://127.0.0.1:8080/fr/v1/register", nil)
	req.Header.Set("Origin", "http://localhost:8000")
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "x-evil")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status=%d, want 403", w.Code)
	}
}

func TestMiddlewareEmptyPolicyAllowsAnyOriginWithoutCredentials(t *testing.T) {
	called := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	})
	h := Middleware(nil, next)

	preflight := httptest.NewRequest(http.MethodOptions, "http://127.0.0.1:8080/fr/v1/register", nil)
	preflight.Header.Set("Origin", "https://app.example")
	preflight.Header.Set("Access-Control-Request-Method", "POST")
	preflight.Header.Set("Access-Control-Request-Headers", "content-type,x-filerelay-schema")
	preflightW := httptest.NewRecorder()
	h.ServeHTTP(preflightW, preflight)
	if preflightW.Code != http.StatusNoContent || called != 0 {
		t.Fatalf("preflight status=%d next called=%d", preflightW.Code, called)
	}
	if got := preflightW.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("preflight allow-origin=%q, want *", got)
	}
	if got := strings.ToLower(preflightW.Header().Get("Access-Control-Allow-Headers")); !strings.Contains(got, "x-filerelay-schema") {
		t.Fatalf("preflight allowed headers %q do not include X-FileRelay-Schema", got)
	}
	if got := preflightW.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Fatalf("credentialed CORS must remain disabled, got %q", got)
	}

	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/fr/v1/resolve", strings.NewReader("body"))
	request.Header.Set("Origin", "http://localhost:3000")
	requestW := httptest.NewRecorder()
	h.ServeHTTP(requestW, request)
	if requestW.Code != http.StatusOK || called != 1 {
		t.Fatalf("request status=%d next called=%d", requestW.Code, called)
	}
	if got := requestW.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("request allow-origin=%q, want *", got)
	}
	if got := requestW.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Fatalf("credentialed CORS must remain disabled, got %q", got)
	}
}
