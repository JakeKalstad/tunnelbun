package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"tunnelbun/internal/buildinfo"
	"tunnelbun/internal/control"
	"tunnelbun/internal/core"
	"tunnelbun/internal/localtls"
	"tunnelbun/internal/rtcice"
	"tunnelbun/internal/telemetry"
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func enabled(k string) bool {
	v := os.Getenv(k)
	if v == "" {
		return false
	}
	b, e := strconv.ParseBool(v)
	if e != nil {
		log.Fatalf("%s must be true or false", k)
	}
	return b
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version":
			fmt.Println("tunnelbun", buildinfo.String())
			return
		case "turn-check":
			c, e := loadTURN()
			if e != nil {
				log.Fatal(e)
			}
			if c == nil {
				log.Fatal("TURN not configured; run make turn-setup")
			}
			if e = c.Probe(context.Background()); e != nil {
				log.Fatal("STUN probe failed: ", e)
			}
			log.Printf("STUN binding passed at %s; test TURN in a relay-only RTC room", c.Endpoint())
			return
		case "rotate-oidc-key", "revoke-oidc-keys":
			if len(os.Args) != 3 || os.Args[2] != "--confirm" {
				log.Fatal("usage: tunnelbun [rotate-oidc-key|revoke-oidc-keys] --confirm (stop controller first)")
			}
			rotateOIDCKey(os.Args[1] == "revoke-oidc-keys")
			return
		case "revoke-restored-credentials":
			if len(os.Args) != 3 || os.Args[2] != "--confirm" {
				log.Fatal("usage: tunnelbun revoke-restored-credentials --confirm (stop controller first)")
			}
			revokeRestoredCredentials()
			return
		case "reset-mfa":
			target := env("BOOTSTRAP_USER", "admin")
			if len(os.Args) == 5 && os.Args[2] == "--user" && os.Args[4] == "--confirm" && os.Args[3] != "" {
				target = os.Args[3]
			} else if len(os.Args) != 3 || os.Args[2] != "--confirm" {
				log.Fatal("usage: tunnelbun reset-mfa [--user USER] --confirm (stop controller first)")
			}
			resetMFA(target)
			return
		case "reset-password":
			resetPassword()
			return
		default:
			log.Fatal("usage: tunnelbun [version|reset-password|turn-check|rotate-oidc-key --confirm|revoke-oidc-keys --confirm]")
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	local := enabled("LOCAL_MODE")
	base := env("BASE_URL", "http://127.0.0.1:8080")
	addr := env("LISTEN_ADDR", "127.0.0.1:8080")
	state := env("STATE_FILE", "./data/state.sqlite3")
	for _, path := range []string{state} {
		lock, e := core.LockState(path)
		if e != nil {
			log.Fatal(e)
		}
		defer lock.Close()
	}
	cert, key := os.Getenv("TLS_CERT_FILE"), os.Getenv("TLS_KEY_FILE")
	if (cert == "") != (key == "") {
		log.Fatal("TLS_CERT_FILE and TLS_KEY_FILE must be configured together")
	}
	// Check under the controller database lock before opening TLS or storage.
	caDir := ""
	if local && cert == "" {
		caDir = env("LOCAL_TLS_DIR", filepath.Join(filepath.Dir(state), "tls"))
	}
	db, e := openControllerStorage(state, caDir, env("BOOTSTRAP_USER", "admin"), os.Getenv("BOOTSTRAP_PASSWORD_FILE"), true)
	if e != nil {
		log.Fatal(e)
	}
	defer db.close()
	var authority *localtls.Authority
	if local {
		host, e := os.Hostname()
		if e != nil {
			log.Fatal(e)
		}
		host = env("LAN_HOST", strings.Split(strings.ToLower(host), ".")[0]+".local")
		port := env("LAN_PORT", "8443")
		base, e = localtls.Origin(host, port)
		if e != nil {
			log.Fatal(e)
		}
		if v := os.Getenv("BASE_URL"); v != "" && strings.TrimRight(v, "/") != base {
			log.Fatal("LOCAL_MODE conflicts with BASE_URL; unset BASE_URL or set it to the exact LAN origin")
		}
		addr = env("LISTEN_ADDR", net.JoinHostPort("::", port))
		bind, p, e := net.SplitHostPort(addr)
		if e != nil || p != port || bind == "localhost" || net.ParseIP(bind) != nil && net.ParseIP(bind).IsLoopback() {
			log.Fatal("LOCAL_MODE requires a non-loopback LISTEN_ADDR on LAN_PORT")
		}
		if cert == "" {
			dir := caDir
			authority, e = localtls.Open(dir, base)
			if e != nil {
				log.Fatal(e)
			}
			log.Printf("Public CA certificate: %s (transfer securely to clients)", filepath.Join(dir, "ca.crt"))
			log.Print(authority)
		}
	}
	if cert != "" && !strings.HasPrefix(base, "https://") {
		log.Fatal("native TLS requires an HTTPS BASE_URL")
	}
	if strings.HasPrefix(base, "http://") {
		host, _, e := net.SplitHostPort(addr)
		if e != nil || !(host == "localhost" || net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback()) {
			log.Fatal("HTTP development mode must listen on loopback; use LOCAL_MODE=true for LAN access")
		}
	}
	s, ids := db.network, db.identity
	var ca []byte
	var fingerprint string
	if authority != nil {
		ca = authority.PEM
		fingerprint = authority.Fingerprint
	}
	log.Printf("Controller database: %s", state)
	turn, e := loadTURN()
	if e != nil {
		log.Fatal(e)
	}
	if turn != nil {
		log.Printf("RTC STUN/TURN configured at %s (not yet allocation-tested)", turn.Endpoint())
	}
	retention := env("TUNNELBUN_RETENTION", "standard")
	if retention != "standard" && retention != "zdr" {
		log.Fatal("TUNNELBUN_RETENTION must be standard or zdr")
	}
	h, e := control.New(ctx, s, control.Settings{Inbox: db.inbox, Push: db.push, PushSender: db.pushSender, ZeroDataRetention: retention == "zdr", AuditHistory: db.audit, CommitDomains: db.commitDomains, IdentityStore: ids, TURN: turn, AgentDownloadDir: env("AGENT_DOWNLOAD_DIR", "./bin"), PrivateCA: ca, CAFingerprint: fingerprint, BaseURL: base})
	if e != nil {
		log.Fatal(e)
	}
	if local {
		u, _ := url.Parse(base)
		next := h
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.EqualFold(r.Host, u.Host) {
				http.Error(w, "Use the configured Tunnelbun address: "+base, http.StatusMisdirectedRequest)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	if endpoint := os.Getenv("TUNNELBUN_TRACE_ENDPOINT"); endpoint != "" && retention != "zdr" {
		exporter, err := telemetry.New(ctx, endpoint)
		if err != nil {
			log.Fatal(err)
		}
		h = exporter.Wrap(h)
	}
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if authority != nil {
		srv.TLSConfig = authority.Config()
	}
	listener, e := net.Listen("tcp", addr)
	if e != nil {
		log.Fatal(e)
	}
	defer listener.Close()
	if local && (os.Getenv("MDNS_ADVERTISE") == "" || enabled("MDNS_ADVERTISE")) {
		u, _ := url.Parse(base)
		port := u.Port()
		if port == "" {
			port = "443"
		}
		if strings.HasSuffix(u.Hostname(), ".local") {
			go advertise(ctx, u.Hostname(), port, base)
		} else {
			log.Print("mDNS service advertisement skipped for IP origin; use the LAN IP directly")
		}
	}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(c)
	}()
	log.Printf("tunnelbun listening on %s; open %s (use this address on all devices)", addr, base)
	if authority != nil || cert != "" {
		e = srv.ServeTLS(listener, cert, key)
	} else {
		e = srv.Serve(listener)
	}
	if e != nil && !errors.Is(e, http.ErrServerClosed) {
		log.Fatal(e)
	}
}

func loadTURN() (*rtcice.Config, error) {
	path := os.Getenv("TURN_CONFIG_FILE")
	explicit := path != ""
	if !explicit {
		path = filepath.Join(filepath.Dir(env("STATE_FILE", "./data/state.sqlite3")), "turn.json")
	}
	c, e := rtcice.Load(path)
	if !explicit && errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	return c, e
}

// Avahi handles interface changes, address publication and multicast conflict detection.
// The administrator must configure Avahi's host name to match LAN_HOST.
func advertise(ctx context.Context, host, port, base string) {
	path, e := exec.LookPath("avahi-publish-service")
	if e != nil {
		log.Print("mDNS advertisement unavailable: install avahi-utils and enable avahi-daemon")
		return
	}
	for ctx.Err() == nil {
		cmd := exec.CommandContext(ctx, path, "-H", host, "Tunnelbun ("+host+")", "_https._tcp", port, "path=/", "url="+base)
		cmd.Stdout = os.Stderr
		cmd.Stderr = os.Stderr
		e = cmd.Run()
		if ctx.Err() != nil {
			return
		}
		log.Printf("mDNS publication exited: %v; retrying", e)
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Second):
		}
	}
}

func resetPassword() {
	state := env("STATE_FILE", "./data/state.sqlite3")
	for _, p := range []string{state} {
		lock, e := core.LockState(p)
		if e != nil {
			log.Fatal("Stop the running controller before resetting the password: ", e)
		}
		defer lock.Close()
	}
	db, e := openControllerStorage(state, "", "", "", false)
	if e != nil {
		log.Fatal(e)
	}
	defer db.close()
	st := db.identity
	pw := os.Getenv("RESET_PASSWORD_FILE")
	info, e := os.Stat(pw)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 1026 {
		log.Fatal("RESET_PASSWORD_FILE must be a private regular file")
	}
	b, e := os.ReadFile(pw)
	if e != nil {
		log.Fatal(e)
	}
	if len(strings.TrimRight(string(b), "\r\n")) < 12 {
		log.Fatal("password must be at least 12 bytes")
	}
	if e = st.ResetAdminPassword(env("BOOTSTRAP_USER", "admin"), strings.TrimRight(string(b), "\r\n")); e != nil {
		log.Fatal(e)
	}
	log.Print("Administrator password reset; users, groups and signing keys preserved")
}

func rotateOIDCKey(emergency bool) {
	state := env("STATE_FILE", "./data/state.sqlite3")
	lock, e := core.LockState(state)
	if e != nil {
		log.Fatal("Stop the controller before rotating its signing key: ", e)
	}
	defer lock.Close()
	db, e := openControllerStorage(state, "", "", "", false)
	if e != nil {
		log.Fatal(e)
	}
	defer db.close()
	ids := db.identity
	if emergency {
		e = ids.EmergencyRotateSigningKey(env("BOOTSTRAP_USER", "admin"))
	} else {
		e = ids.RotateSigningKey(env("BOOTSTRAP_USER", "admin"))
	}
	if e != nil {
		log.Fatal(e)
	}
	if emergency {
		log.Print("OIDC signing keys revoked; restart controller and purge relying-party JWKS caches immediately")
		return
	}
	log.Print("OIDC signing key rotated; previous public keys remain in JWKS for 24 hours. Restart controller; browser sessions and opaque access tokens require renewed authentication.")
}

func resetMFA(target string) {
	state := env("STATE_FILE", "./data/state.sqlite3")
	for _, p := range []string{state} {
		lock, e := core.LockState(p)
		if e != nil {
			log.Fatal("Stop the running controller before resetting MFA: ", e)
		}
		defer lock.Close()
	}
	db, e := openControllerStorage(state, "", "", "", false)
	if e != nil {
		log.Fatal(e)
	}
	defer db.close()
	st := db.identity
	if e = st.ResetUserMFA(env("BOOTSTRAP_USER", "admin"), target); e != nil {
		log.Fatal(e)
	}
	log.Print("Account MFA reset; re-enroll immediately")
}

func revokeRestoredCredentials() {
	state := env("STATE_FILE", "./data/state.sqlite3")
	lock, err := core.LockState(state)
	if err != nil {
		log.Fatal("Stop the controller first: ", err)
	}
	defer lock.Close()
	db, err := openControllerStorage(state, "", "", "", false)
	if err != nil {
		log.Fatal(err)
	}
	defer db.close()
	if err = db.identity.RevokeRestoredCredentials(env("BOOTSTRAP_USER", "admin")); err != nil {
		log.Fatal(err)
	}
	log.Print("Restored human credentials invalidated; replace recovery codes, review passwords and MFA seeds, revoke restored machine/device credentials separately, purge relying-party JWKS caches")
}
