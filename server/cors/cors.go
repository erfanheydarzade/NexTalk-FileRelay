// Package cors provides browser CORS policy for FileRelay HTTP clients.
package cors

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// NormalizeOrigin validates and canonicalizes an HTTP(S) origin. Paths are
// rejected except for a single trailing slash, so callers cannot accidentally
// configure a URL path as though it were an origin. Wildcards are never valid.
func NormalizeOrigin(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("origin must not be empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid origin %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Opaque != "" || u.Host == "" ||
		u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" ||
		u.Fragment != "" {
		return "", fmt.Errorf("%q must be an origin such as https://relay.example (wildcards and URL paths are not allowed)", raw)
	}

	host := strings.ToLower(u.Hostname())
	if host == "" || strings.ContainsAny(host, "* \t\r\n") {
		return "", fmt.Errorf("invalid host in origin %q", raw)
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("invalid port in origin %q", raw)
		}
		if (scheme == "http" && n == 80) || (scheme == "https" && n == 443) {
			port = ""
		}
	}

	hostPort := host
	if strings.Contains(host, ":") {
		hostPort = "[" + host + "]"
	}
	if port != "" {
		hostPort += ":" + port
	}
	return scheme + "://" + hostPort, nil
}

// ParseOrigins parses a comma-separated exact-origin allowlist. An empty
// value selects wildcard access for browser clients. An explicit value remains an exact-origin allowlist.
func ParseOrigins(raw string) (map[string]struct{}, error) {
	out := make(map[string]struct{})
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		origin, err := NormalizeOrigin(item)
		if err != nil {
			return nil, err
		}
		out[origin] = struct{}{}
	}
	return out, nil
}

// SortedOrigins returns a stable representation for startup logs.
func SortedOrigins(origins map[string]struct{}) []string {
	out := make([]string, 0, len(origins))
	for origin := range origins {
		out = append(out, origin)
	}
	sort.Strings(out)
	return out
}

func setVaryOrigin(h http.Header) {
	for _, value := range h.Values("Vary") {
		for _, token := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "Origin") {
				return
			}
		}
	}
	h.Add("Vary", "Origin")
}

func setCORSHeaders(w http.ResponseWriter, origin string) {
	h := w.Header()
	setVaryOrigin(h)
	h.Set("Access-Control-Allow-Origin", origin)
	h.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	h.Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-FileRelay-Schema, X-FileRelay-Limits")
	h.Set("Access-Control-Expose-Headers", "X-FileRelay-Limits, X-FileRelay-Limits-Hash")
	h.Set("Access-Control-Max-Age", "600")
}

// Middleware applies an exact-origin allowlist when configured. With an empty
// allowlist it emits Access-Control-Allow-Origin: * for any valid HTTP(S)
// origin. It never enables credentialed CORS; FileRelay authenticates operations
// with signed protocol messages and explicit mailbox secrets, not browser cookies.
// Requests without an Origin header are left untouched.
func Middleware(allowed map[string]struct{}, next http.Handler) http.Handler {
	policy := make(map[string]struct{}, len(allowed))
	for origin := range allowed {
		policy[origin] = struct{}{}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawOrigin := r.Header.Get("Origin")
		if rawOrigin == "" {
			next.ServeHTTP(w, r)
			return
		}
		origin, err := NormalizeOrigin(rawOrigin)
		if err != nil {
			http.Error(w, "invalid Origin header", http.StatusForbidden)
			return
		}
		allowOrigin := "*"
		if len(policy) != 0 {
			if _, ok := policy[origin]; !ok {
				http.Error(w, "browser origin is not allowed", http.StatusForbidden)
				return
			}
			allowOrigin = origin
		}

		if r.Method == http.MethodOptions {
			method := strings.ToUpper(strings.TrimSpace(r.Header.Get("Access-Control-Request-Method")))
			if method != http.MethodGet && method != http.MethodPost {
				http.Error(w, "preflight method is not allowed", http.StatusMethodNotAllowed)
				return
			}
			for _, requested := range strings.Split(r.Header.Get("Access-Control-Request-Headers"), ",") {
				header := strings.ToLower(strings.TrimSpace(requested))
				if header == "" {
					continue
				}
				if header != "content-type" && header != "authorization" && header != "x-filerelay-schema" && header != "x-filerelay-limits" {
					http.Error(w, "preflight header is not allowed", http.StatusForbidden)
					return
				}
			}
			setCORSHeaders(w, allowOrigin)
			w.WriteHeader(http.StatusNoContent)
			return
		}

		setCORSHeaders(w, allowOrigin)
		next.ServeHTTP(w, r)
	})
}
