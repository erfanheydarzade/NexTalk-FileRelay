// Command filerelayd runs a single-binary FileRelay deployment: router +
// shard sharing one in-memory store. For demos, LAN relays, and the NexTalk
// courier-bridge real scenario — not for multi-shard production (deploy the
// shard/router handlers separately with shared KV there).
//
// Usage:
//
//	filerelayd --addr 127.0.0.1:8080 [--server-secret <64-hex>]
//	filerelayd --addr 0.0.0.0:8080 --public-url https://relay.example.com
//	filerelayd --addr 127.0.0.1:8080 --print-template
//	filerelayd admin-link
//	filerelayd --version
//
// The first start creates a config file holding SERVER_SECRET (rotating it
// orphans every mailbox), the admin key and the limits. Router signing keys
// are generated ephemerally at boot and published in the routing table.
//
// The shard URL the router hands to clients (and thus to the NexTalk
// transport) is --public-url, or http://<addr> when --addr is a concrete
// host. Behind a wildcard bind (0.0.0.0, ::, :8080) --public-url is required.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/erfanheydarzade/NexTalk-FileRelay/internal/buildinfo"
	"github.com/erfanheydarzade/NexTalk-FileRelay/server/admin"
	"github.com/erfanheydarzade/NexTalk-FileRelay/server/config"
	"github.com/erfanheydarzade/NexTalk-FileRelay/server/cors"
	"github.com/erfanheydarzade/NexTalk-FileRelay/server/limits"
	"github.com/erfanheydarzade/NexTalk-FileRelay/server/router"
	"github.com/erfanheydarzade/NexTalk-FileRelay/server/shard"
	"github.com/erfanheydarzade/NexTalk-FileRelay/server/storage"
)

// baseURL returns the URL clients must use to reach this server.
func baseURL(addr, publicURL string) (string, error) {
	if publicURL != "" {
		return strings.TrimRight(publicURL, "/"), nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("bad --addr %q: %v", addr, err)
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		return "", fmt.Errorf("--addr %q is a wildcard bind: pass --public-url (the URL clients will use)", addr)
	}
	return "http://" + addr, nil
}

// adminLink prints a fresh one-time login link for the panel.
func adminLink(args []string) error {
	fs := flag.NewFlagSet("admin-link", flag.ExitOnError)
	path := fs.String("config", "", "config file (default: per-user config directory)")
	addr := fs.String("admin-addr", "", "admin address, if overridden on the server")
	_ = fs.Parse(args)
	var err error
	if *path == "" {
		if *path, err = config.DefaultPath(); err != nil {
			return err
		}
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	if *addr == "" {
		*addr = cfg.AdminAddr
	}
	if err := admin.CheckAddr(*addr); err != nil {
		return err
	}
	fmt.Println(admin.LoginLink(*addr, cfg.AdminKey, time.Now()))
	return nil
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "admin-link" {
		if err := adminLink(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "admin-link:", err)
			os.Exit(1)
		}
		return
	}
	addr := flag.String("addr", "127.0.0.1:8080", "listen address")
	publicURL := flag.String("public-url", "", "URL clients use to reach this server (default http://<addr>)")
	secretHex := flag.String("server-secret", "", "SERVER_SECRET as 64 hex chars (default: from the config file)")
	configPath := flag.String("config", "", "config file, created on first start (default: per-user config directory)")
	adminAddr := flag.String("admin-addr", "", "loopback address of the admin panel, or \"off\" (default: from the config file)")
	trustProxy := flag.Bool("trust-proxy", false, "use X-Forwarded-For for per-IP rate limits (only behind a trusted reverse proxy)")
	corsOrigins := flag.String("cors-origins", os.Getenv("FILERELAY_CORS_ORIGINS"), "optional comma-separated exact browser origins; empty allows all origins without credentials")
	printTemplate := flag.Bool("print-template", false, "print a client config template and exit")
	printVersion := flag.Bool("version", false, "print version, commit, and build date, then exit")
	flag.Parse()

	if *printVersion {
		fmt.Printf("filerelayd %s (commit %s, built %s)\n", buildinfo.Version, buildinfo.Commit, buildinfo.Date)
		return
	}

	url, err := baseURL(*addr, *publicURL)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if *printTemplate {
		fmt.Printf("ROUTER_URL=%s\nSHARD_URL=%s\n", url, url)
		return
	}

	allowedOrigins, err := cors.ParseOrigins(*corsOrigins)
	if err != nil {
		fmt.Fprintln(os.Stderr, "CORS origins:", err)
		os.Exit(2)
	}

	if *configPath == "" {
		if *configPath, err = config.DefaultPath(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	}
	cfg, created, err := config.LoadOrCreate(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		os.Exit(2)
	}
	if created {
		fmt.Fprintln(os.Stderr, "created config (back it up: it holds SERVER_SECRET):", *configPath)
	} else {
		fmt.Fprintln(os.Stderr, "config:", *configPath)
	}
	if *secretHex == "" {
		*secretHex = cfg.ServerSecret
	}
	secret, err := hex.DecodeString(*secretHex)
	if err != nil || len(secret) != 32 {
		fmt.Fprintln(os.Stderr, "server-secret must be 64 hex chars")
		os.Exit(2)
	}
	holder, err := limits.NewHolder(cfg.Set)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		os.Exit(2)
	}

	rpub, rpriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Fprintln(os.Stderr, "keygen:", err)
		os.Exit(1)
	}
	var rpubArr [32]byte
	copy(rpubArr[:], rpub)

	store := storage.NewMemStore()
	store.Limits = holder.Get
	routerH := router.NewHandler(router.Config{
		Secret:     secret,
		Shards:     []router.ShardRef{{URL: url, Store: store}},
		Version:    1,
		RouterPub:  rpubArr,
		RouterPriv: rpriv,
		TrustProxy: *trustProxy,
		Dynamic:    holder.Get,
	})
	rateLimits := shard.DefaultRateLimits()
	rateLimits.TrustProxy = *trustProxy
	shardH := shard.NewHandler(store, nil, rateLimits)
	shardH.Dynamic = holder.Get

	mux := http.NewServeMux()
	mux.Handle("/fr/v1/register", routerH)
	mux.Handle("/fr/v1/resolve", routerH)
	mux.Handle("/fr/v1/table", routerH)
	mux.Handle("/fr/v1/hello", routerH) // router answers hello; shard hello shares the path
	mux.Handle("/fr/v1/send", shardH)
	mux.Handle("/fr/v1/receive", shardH)
	mux.Handle("/fr/v1/ack", shardH)
	mux.Handle("/fr/v1/xfer/", shardH)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Expired messages/transfers/mailboxes are only reclaimed by Sweep.
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				store.Sweep(ctx)
			}
		}
	}()

	srv := &http.Server{
		Addr:              *addr,
		Handler:           cors.Middleware(allowedOrigins, holder.Middleware(mux)),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	if *adminAddr == "" {
		*adminAddr = cfg.AdminAddr
	}
	if *adminAddr != "off" {
		if err := admin.CheckAddr(*adminAddr); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		panel := admin.New(cfg.AdminKey, holder, func(set limits.Set) error {
			cfg.Set = set
			return config.Save(*configPath, cfg)
		})
		// A busy port disables the panel but not the relay.
		if ln, err := net.Listen("tcp", *adminAddr); err != nil {
			fmt.Fprintln(os.Stderr, "admin panel disabled:", err)
		} else {
			adminSrv := &http.Server{Handler: panel, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
			defer adminSrv.Close()
			go func() { _ = adminSrv.Serve(ln) }()
			fmt.Fprintln(os.Stderr, "admin panel (one-time link, 10 min):", admin.LoginLink(*adminAddr, cfg.AdminKey, time.Now()))
		}
	}

	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()

	fmt.Fprintf(os.Stderr, "filerelayd listening on %s, clients use %s (router+shard, replication=1)\n", *addr, url)
	if len(allowedOrigins) == 0 {
		fmt.Fprintln(os.Stderr, "browser CORS: allow all valid origins (Access-Control-Allow-Origin: *, credentials disabled)")
	} else {
		fmt.Fprintf(os.Stderr, "browser CORS exact allowlist: %s\\n", strings.Join(cors.SortedOrigins(allowedOrigins), ", "))
	}
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintln(os.Stderr, "serve:", err)
		os.Exit(1)
	}
}
