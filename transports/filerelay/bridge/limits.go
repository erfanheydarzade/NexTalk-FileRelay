package main

import (
	"encoding/json"
	"net/http"
	"sync"

	"github.com/erfanheydarzade/NexTalk-FileRelay/server/limits"
)

// limitsCache remembers each relay's limits, learned from ordinary responses.
// The zero value is ready to use. Relays that advertise nothing are ignored.
type limitsCache struct {
	mu      sync.Mutex
	entries map[string]limitsEntry
}

type limitsEntry struct {
	hash   string
	limits limits.Limits
}

func origin(req *http.Request) string { return req.URL.Scheme + "://" + req.URL.Host }

// annotate sends the cached hash. It is only sent to relays already known to
// support it, so older relays never see an unknown header.
func (c *limitsCache) annotate(req *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries[origin(req)]; ok {
		req.Header.Set(limits.Header, e.hash)
	}
}

func (c *limitsCache) learn(req *http.Request, res *http.Response) {
	raw, hash := res.Header.Get(limits.Header), res.Header.Get(limits.HashHeader)
	if raw == "" || hash == "" {
		return
	}
	var l limits.Limits
	if json.Unmarshal([]byte(raw), &l) != nil || l.MaxMessageBytes <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]limitsEntry{}
	}
	c.entries[origin(req)] = limitsEntry{hash, l}
}

// get returns the limits of the relay behind a base URL.
func (c *limitsCache) get(base string) (limits.Limits, bool) {
	req, err := http.NewRequest(http.MethodGet, base, nil)
	if err != nil {
		return limits.Limits{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[origin(req)]
	return e.limits, ok
}
