// Package admin serves the operator panel. It listens on loopback only and has
// no password: whoever can read the config file mints a short-lived, single-use
// login link.
package admin

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/erfanheydarzade/NexTalk-FileRelay/server/limits"
)

//go:embed panel.html
var panel []byte

const (
	linkTTL    = 10 * time.Minute
	sessionTTL = 8 * time.Hour
	cookieName = "filerelay_admin"
)

// CheckAddr refuses any non-loopback listen address.
func CheckAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if !loopback(host) {
		return fmt.Errorf("admin address %q must be loopback (reach it remotely with an SSH tunnel)", addr)
	}
	return nil
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

func sign(key, msg string) string {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte("filerelay-admin-link\x00" + msg))
	return hex.EncodeToString(m.Sum(nil))
}

func random() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic(err) // no entropy: nothing safe to do
	}
	return hex.EncodeToString(b)
}

// LoginLink mints a one-time URL. The token travels in the fragment, so it
// never reaches access logs or Referer headers.
func LoginLink(addr, key string, now time.Time) string {
	msg := strconv.FormatInt(now.Add(linkTTL).Unix(), 10) + "." + random()
	return "http://" + addr + "/#t=" + msg + "." + sign(key, msg)
}

// Server is the panel's HTTP handler.
type Server struct {
	key    string
	limits *limits.Holder
	save   func(limits.Set) error

	mu       sync.Mutex
	used     map[string]bool
	sessions map[string]time.Time
}

// New builds a panel. save persists a validated set.
func New(key string, h *limits.Holder, save func(limits.Set) error) *Server {
	return &Server{key: key, limits: h, save: save, used: map[string]bool{}, sessions: map[string]time.Time{}}
}

func (s *Server) redeem(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	msg := parts[0] + "." + parts[1]
	exp, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || time.Now().Unix() > exp || !hmac.Equal([]byte(parts[2]), []byte(sign(s.key, msg))) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used[msg] {
		return false
	}
	s.used[msg] = true
	return true
}

func (s *Server) authed(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Now().Before(s.sessions[c.Value])
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")

	// A foreign Host means DNS rebinding.
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	if !loopback(strings.Trim(host, "[]")) {
		http.Error(w, "forbidden host", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodPost {
		if o := r.Header.Get("Origin"); o != "" && o != "http://"+r.Host {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
		if r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "expected JSON", http.StatusUnsupportedMediaType)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	}

	switch r.Method + " " + r.URL.Path {
	case "GET /":
		h.Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(panel)
	case "POST /api/login":
		var in struct{ Token string }
		if json.NewDecoder(r.Body).Decode(&in) != nil || !s.redeem(in.Token) {
			http.Error(w, "link expired or already used", http.StatusUnauthorized)
			return
		}
		id := random()
		s.mu.Lock()
		s.sessions[id] = time.Now().Add(sessionTTL)
		s.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: id, Path: "/", HttpOnly: true,
			SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
		w.WriteHeader(http.StatusNoContent)
	case "GET /api/settings", "POST /api/settings":
		if !s.authed(r) {
			http.Error(w, "not signed in", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost {
			next := s.limits.Get()
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			if err := dec.Decode(&next); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if err := next.Validate(); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			s.mu.Lock()
			err := s.save(next) // persist first so a failed write changes nothing
			if err == nil {
				err = s.limits.Update(next)
			}
			s.mu.Unlock()
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		h.Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			Current  limits.Set `json:"current"`
			Defaults limits.Set `json:"defaults"`
		}{s.limits.Get(), limits.Defaults()})
	default:
		http.NotFound(w, r)
	}
}
