package limits

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMiddlewarePiggyback(t *testing.T) {
	h, err := NewHolder(Defaults())
	if err != nil {
		t.Fatal(err)
	}
	srv := h.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	call := func(hash string) http.Header {
		r := httptest.NewRequest("POST", "/", nil)
		if hash != "" {
			r.Header.Set(Header, hash)
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w.Header()
	}
	first := call("")
	hash := first.Get(HashHeader)
	if hash == "" || first.Get(Header) == "" {
		t.Fatal("first response must carry hash and limits")
	}
	if call(hash).Get(Header) != "" {
		t.Fatal("matching hash must not resend limits")
	}
	s := h.Get()
	s.Limits.MaxFileBytes = 4096
	if err := h.Update(s); err != nil {
		t.Fatal(err)
	}
	if got := call(hash); got.Get(Header) == "" || got.Get(HashHeader) == hash {
		t.Fatal("change must be pushed to a stale client")
	}
	s.Limits.MaxChunkBytes = 1 << 30
	if h.Update(s) == nil {
		t.Fatal("above wire ceiling must be rejected")
	}
}
