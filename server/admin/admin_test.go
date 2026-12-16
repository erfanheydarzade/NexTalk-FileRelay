package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/erfanheydarzade/NexTalk-FileRelay/server/limits"
)

func TestLoginAndSettings(t *testing.T) {
	h, _ := limits.NewHolder(limits.Defaults())
	saved := 0
	s := New("key", h, func(limits.Set) error { saved++; return nil })
	do := func(method, path, host, body string, c *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = host
		r.Header.Set("Content-Type", "application/json")
		if c != nil {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	const host = "127.0.0.1:8787"
	if do("GET", "/api/settings", host, "", nil).Code != 401 {
		t.Fatal("anonymous access")
	}
	if do("GET", "/", "evil.example", "", nil).Code != 403 {
		t.Fatal("foreign host")
	}
	token := strings.SplitN(LoginLink(host, "key", time.Now()), "#t=", 2)[1]
	body := `{"token":"` + token + `"}`
	w := do("POST", "/api/login", host, body, nil)
	if w.Code != 204 {
		t.Fatal(w.Code)
	}
	if do("POST", "/api/login", host, body, nil).Code != 401 {
		t.Fatal("link reused")
	}
	old := strings.SplitN(LoginLink(host, "key", time.Now().Add(-time.Hour)), "#t=", 2)[1]
	if do("POST", "/api/login", host, `{"token":"`+old+`"}`, nil).Code != 401 {
		t.Fatal("expired link accepted")
	}
	c := w.Result().Cookies()[0]
	if got := do("POST", "/api/settings", host, `{"limits":{"max_file_bytes":2048}}`, c); got.Code != 200 {
		t.Fatal(got.Code, got.Body)
	}
	if l := h.Get().Limits; l.MaxFileBytes != 2048 || l.MaxChunkBytes == 0 || saved != 1 {
		t.Fatal("partial update not applied")
	}
	if do("POST", "/api/settings", host, `{"limits":{"max_file_bytes":1}}`, c).Code != 400 || saved != 1 {
		t.Fatal("invalid value accepted")
	}
	if CheckAddr("0.0.0.0:1") == nil || CheckAddr(":1") == nil || CheckAddr(host) != nil {
		t.Fatal("CheckAddr")
	}
}
