// Package limits holds the operator-adjustable limits and advertises them to
// clients by piggybacking on ordinary protocol traffic.
package limits

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"

	"github.com/erfanheydarzade/NexTalk-FileRelay/protocol"
)

const (
	// Header carries the client's cached hash on requests and the full JSON
	// limits on responses whose request hash was missing or stale.
	Header = "X-FileRelay-Limits"
	// HashHeader is set on every response.
	HashHeader = "X-FileRelay-Limits-Hash"
)

// Limits is the set clients are told about.
type Limits struct {
	MaxMessageBytes    int   `json:"max_message_bytes"`
	MaxChunkBytes      int   `json:"max_chunk_bytes"`
	MaxFileBytes       int64 `json:"max_file_bytes"`
	MaxQueuedMessages  int   `json:"max_queued_messages"`
	MaxMailboxBytes    int64 `json:"max_mailbox_bytes"`
	MaxActiveTransfers int   `json:"max_active_transfers"`
	MessageTTLSeconds  int64 `json:"message_ttl_seconds"`
	UploadTTLSeconds   int64 `json:"upload_ttl_seconds"`
	FileTTLSeconds     int64 `json:"file_ttl_seconds"`
}

// Rates are per-minute rate limits. They are not advertised.
type Rates struct {
	SendsPerSender int `json:"sends_per_sender"`
	SendsPerTarget int `json:"sends_per_target"`
	SendsPerIP     int `json:"sends_per_ip"`
	ReceivesPerIP  int `json:"receives_per_ip"`
	PutsPerXfer    int `json:"puts_per_transfer"`
	PutsPerIP      int `json:"puts_per_ip"`
	RegistersPerIP int `json:"registers_per_ip"`
	ResolvesPerIP  int `json:"resolves_per_ip"`
}

// Set is everything an operator can change.
type Set struct {
	Limits Limits `json:"limits"`
	Rates  Rates  `json:"rates_per_minute"`
}

// Defaults matches the behavior of a relay without any configuration.
func Defaults() Set {
	return Set{
		Limits: Limits{
			MaxMessageBytes: protocol.MaxMessageBytes, MaxChunkBytes: protocol.MaxChunkBytes,
			MaxFileBytes: protocol.MaxFileBytes, MaxQueuedMessages: protocol.MaxQueuedMessages,
			MaxMailboxBytes: protocol.MaxStoredBytesPerMailbox, MaxActiveTransfers: protocol.MaxActiveTransfersPerMailbox,
			MessageTTLSeconds: protocol.MsgTTLSeconds, UploadTTLSeconds: protocol.UploadTTLSeconds,
			FileTTLSeconds: protocol.CompleteTTLSeconds,
		},
		Rates: Rates{600, 600, 1200, 1200, 2000, 4000, 600, 1200},
	}
}

// Validate rejects values outside what the wire protocol or a sane server allows.
func (s Set) Validate() error {
	l, r := s.Limits, s.Rates
	check := func(name string, v, lo, hi int64) error {
		if v < lo || v > hi {
			return fmt.Errorf("%s must be between %d and %d", name, lo, hi)
		}
		return nil
	}
	for _, c := range []struct {
		name      string
		v, lo, hi int64
	}{
		{"max_message_bytes", int64(l.MaxMessageBytes), 1024, protocol.MaxMessageBytes},
		{"max_chunk_bytes", int64(l.MaxChunkBytes), 1024, protocol.MaxChunkBytes},
		{"max_file_bytes", l.MaxFileBytes, 1024, protocol.MaxFileBytes},
		{"max_queued_messages", int64(l.MaxQueuedMessages), 1, 100_000},
		{"max_mailbox_bytes", l.MaxMailboxBytes, 64 << 10, 16 << 30},
		{"max_active_transfers", int64(l.MaxActiveTransfers), 1, 10_000},
		{"message_ttl_seconds", l.MessageTTLSeconds, 60, 365 * 24 * 3600},
		{"upload_ttl_seconds", l.UploadTTLSeconds, 60, protocol.UploadTTLMaxSeconds},
		{"file_ttl_seconds", l.FileTTLSeconds, 60, 365 * 24 * 3600},
		{"sends_per_sender", int64(r.SendsPerSender), 1, 1_000_000},
		{"sends_per_target", int64(r.SendsPerTarget), 1, 1_000_000},
		{"sends_per_ip", int64(r.SendsPerIP), 1, 1_000_000},
		{"receives_per_ip", int64(r.ReceivesPerIP), 1, 1_000_000},
		{"puts_per_transfer", int64(r.PutsPerXfer), 1, 1_000_000},
		{"puts_per_ip", int64(r.PutsPerIP), 1, 1_000_000},
		{"registers_per_ip", int64(r.RegistersPerIP), 1, 1_000_000},
		{"resolves_per_ip", int64(r.ResolvesPerIP), 1, 1_000_000},
	} {
		if err := check(c.name, c.v, c.lo, c.hi); err != nil {
			return err
		}
	}
	return nil
}

type snapshot struct {
	set        Set
	json, hash string
}

// Holder is a concurrency-safe, live-updatable Set.
type Holder struct{ p atomic.Pointer[snapshot] }

// NewHolder validates s and wraps it.
func NewHolder(s Set) (*Holder, error) {
	h := &Holder{}
	return h, h.Update(s)
}

// Update swaps in a new set; it applies to the next request.
func (h *Holder) Update(s Set) error {
	if err := s.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(s.Limits)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	h.p.Store(&snapshot{set: s, json: string(raw), hash: hex.EncodeToString(sum[:8])})
	return nil
}

// Get returns the current set.
func (h *Holder) Get() Set { return h.p.Load().set }

// Middleware adds the hash to every response and the full limits when the
// client's hash is missing or different. No extra request is ever needed.
func (h *Holder) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := h.p.Load()
		w.Header().Set(HashHeader, s.hash)
		if r.Header.Get(Header) != s.hash {
			w.Header().Set(Header, s.json)
		}
		next.ServeHTTP(w, r)
	})
}
