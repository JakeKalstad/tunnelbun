package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"tunnelbun/internal/core"
	"tunnelbun/internal/identity"
	"tunnelbun/internal/mobilepush"
	"tunnelbun/internal/persistence"
	"tunnelbun/internal/relational"
)

type controllerStorage struct {
	network       *core.Store
	identity      *identity.Store
	audit         func(int64, int) ([]persistence.AuditRecord, error)
	close         func()
	commitDomains func(core.Data, core.Data, identity.State, identity.State) error
	inbox         core.InboxRepository
	push          core.PushRepository
	pushSender    *mobilepush.Sender
}

type databaseConfig struct{ driver string }

func selectDatabase(driver string) (databaseConfig, error) {
	if driver == "" {
		driver = "sqlite"
	}
	if driver != "sqlite" && driver != "postgres" {
		return databaseConfig{}, errors.New("unsupported DATABASE_DRIVER")
	}
	return databaseConfig{driver}, nil
}
func openControllerStorage(state, caDir, username, bootstrap string, allowInitialize bool) (*controllerStorage, error) {
	cfg, err := selectDatabase(os.Getenv("DATABASE_DRIVER"))
	if err != nil {
		return nil, err
	}
	if os.Getenv("DATABASE_FORMAT") != "" {
		return nil, errors.New("DATABASE_FORMAT removed; unset it before starting")
	}
	if cfg.driver == "sqlite" && os.Getenv("DATABASE_DSN_FILE") != "" {
		return nil, errors.New("DATABASE_DSN_FILE requires DATABASE_DRIVER=postgres")
	}
	return openRelationalStorage(cfg, state, caDir, username, bootstrap, allowInitialize)
}

type installation struct {
	Version  int    `json:"version"`
	Driver   string `json:"driver"`
	Instance string `json:"instance"`
}

// captureRepository is used only for constructing fresh state before the single SQL transaction.
type captureRepository[T any] struct {
	value       T
	initialized bool
}

func (r *captureRepository[T]) Load() (T, error) {
	if !r.initialized {
		return r.value, os.ErrNotExist
	}
	return r.value, nil
}
func (r *captureRepository[T]) Initialize(v T) error {
	if r.initialized {
		return errors.New("already initialized")
	}
	r.value = v
	r.initialized = true
	return nil
}
func (r *captureRepository[T]) Commit(_, next T) error { r.value = next; return nil }

func openRelationalStorage(cfg databaseConfig, state, caDir, username, bootstrap string, allowInitialize bool) (result *controllerStorage, err error) {
	markerPath := state + ".relational-installation"
	markerExists, err := privateExists(markerPath)
	if err != nil {
		return nil, err
	}
	fileExists, err := privateExists(state)
	if err != nil {
		return nil, err
	}
	// Never reinterpret a legacy installation or implicitly create a replacement.
	if _, e := os.Lstat(state + ".initialized"); !errors.Is(e, os.ErrNotExist) {
		return nil, errors.New("legacy database marker exists or is inaccessible; use a fresh development state directory")
	}
	fresh := !markerExists
	if fresh && (fileExists || !allowInitialize || bootstrap == "") {
		return nil, errors.New("fresh relational installation requires unused STATE_FILE and BOOTSTRAP_PASSWORD_FILE")
	}
	if cfg.driver == "sqlite" && !fresh && !fileExists {
		return nil, errors.New("relational SQLite database missing; restore matching backup")
	}
	if cfg.driver == "postgres" && fileExists {
		return nil, errors.New("PostgreSQL STATE_FILE must not contain a local database")
	}
	if fresh {
		for _, name := range []string{"state.json", "identity.json", "state.json.initialized", "state.json.sqlite3"} {
			p := filepath.Join(filepath.Dir(state), name)
			if p != state {
				if _, e := os.Lstat(p); !errors.Is(e, os.ErrNotExist) {
					return nil, errors.New("existing legacy state in data directory; use a fresh development state directory")
				}
			}
		}
		for _, suffix := range []string{"-wal", "-shm", "-journal"} {
			if _, e := os.Lstat(state + suffix); !errors.Is(e, os.ErrNotExist) {
				return nil, errors.New("orphaned SQLite sidecar; restore matching backup")
			}
		}
	}
	if caDir != "" {
		ca, e := privateExists(filepath.Join(caDir, "authority.json"))
		if e != nil {
			return nil, e
		}
		_, pub := os.Lstat(filepath.Join(caDir, "ca.crt"))
		if pub != nil && !errors.Is(pub, os.ErrNotExist) {
			return nil, pub
		}
		if (fresh && (ca || pub == nil)) || (!fresh && !ca) {
			return nil, errors.New("inconsistent local CA and relational installation; restore matching backup")
		}
	}
	var m installation
	if !fresh {
		b, e := core.ReadPrivateState(markerPath)
		if e != nil {
			return nil, e
		}
		if json.Unmarshal(b, &m) != nil || m.Version != 1 || m.Driver != cfg.driver || m.Instance == "" {
			return nil, errors.New("invalid relational installation marker or driver mismatch")
		}
	}
	if fresh {
		m.Version = 1
		m.Driver = cfg.driver
		m.Instance, err = core.Secret()
		if err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var dsn string
	dialect := relational.Dialect(cfg.driver)
	if dialect == relational.SQLite {
		if os.Getenv("DATABASE_DSN_FILE") != "" {
			return nil, errors.New("DATABASE_DSN_FILE is only for postgres")
		}
		// Check registration before touching fresh state.
		if !hasSQLDriver("sqlite3") {
			return nil, errors.New("relational SQLite driver unavailable; build with make controller")
		}
		if fresh {
			f, e := os.OpenFile(state, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
			if e != nil {
				return nil, e
			}
			if e = f.Close(); e != nil {
				return nil, e
			}
		}
		abs, e := filepath.Abs(state)
		if e != nil {
			return nil, e
		}
		u := url.URL{Scheme: "file", Path: abs}
		q := u.Query()
		q.Set("mode", "rw")
		q.Set("_foreign_keys", "on")
		q.Set("_busy_timeout", "5000")
		u.RawQuery = q.Encode()
		dsn = u.String()
	} else {
		if !hasSQLDriver("pgx") {
			return nil, errors.New("PostgreSQL driver unavailable; build with make controller")
		}
		b, e := core.ReadPrivateState(os.Getenv("DATABASE_DSN_FILE"))
		if e != nil {
			return nil, errors.New("DATABASE_DSN_FILE must be a private regular file")
		}
		dsn = strings.TrimSpace(string(b))
		if dsn == "" || len(dsn) > 16384 {
			return nil, errors.New("invalid database DSN file")
		}
	}
	db, err := relational.OpenRegistered(ctx, dialect, dsn)
	if err != nil {
		return nil, err
	}
	var lease *sql.Conn
	var stop chan struct{}
	var stopped chan struct{}
	var stopInbox context.CancelFunc
	var inboxDone chan struct{}
	closeAll := func() {
		if stopInbox != nil {
			stopInbox()
			<-inboxDone
		}
		if stop != nil {
			close(stop)
			<-stopped
		}
		if lease != nil {
			lease.Close()
		}
		db.Close()
	}
	defer func() {
		if result == nil {
			closeAll()
		}
	}()
	if dialect == relational.Postgres {
		lease, err = db.Conn(ctx)
		if err != nil {
			return nil, errors.New("cannot acquire PostgreSQL controller connection")
		}
		var ok bool
		if err = lease.QueryRowContext(ctx, "SELECT pg_try_advisory_lock(712913805512345671)").Scan(&ok); err != nil || !ok {
			return nil, errors.New("PostgreSQL controller already active or lock unavailable")
		}
		// Close the entire pool on exit; the session-scoped lock cannot survive it.
	}
	credentials, err := identityCipher(state, fresh)
	if err != nil {
		return nil, err
	}
	if fresh {
		n, i := &captureRepository[core.Data]{}, &captureRepository[identity.State]{}
		if _, err = core.OpenRepository(state, n); err != nil {
			return nil, err
		}
		if _, err = identity.OpenRepository(state, username, bootstrap, i); err != nil {
			return nil, err
		}
		// Publish marker first: crashes or failed bootstrap require deliberate recovery.
		if err = core.Save(markerPath, m); err != nil {
			return nil, err
		}
		if err = relational.Bootstrap(ctx, db, dialect, n.value, i.value, m.Instance, credentials); err != nil {
			return nil, fmt.Errorf("relational bootstrap failed: %w", err)
		}
	}
	if err = relational.UpgradeAutomationSchema(ctx, db, dialect, m.Instance); err != nil {
		return nil, err
	}
	if err = relational.CheckVersion(ctx, db); err != nil {
		return nil, err
	}
	owner, err := core.Secret()
	if err != nil {
		return nil, err
	}
	nr, ir, err := relational.Claim(ctx, db, dialect, m.Instance, owner, credentials)
	if err != nil {
		return nil, fmt.Errorf("installation identity or ownership check failed: %w", err)
	}
	if err = nr.EnsureAIWorkspaceSchema(ctx); err != nil {
		return nil, fmt.Errorf("initialize AI workspace tracking: %w", err)
	}
	if err = relational.CheckInvariants(ctx, db); err != nil {
		return nil, err
	}
	stopUnknown := func(error) {
		log.Fatal("database commit outcome unconfirmed; stopping controller to prevent stale state")
	}
	nr.OnUnknownCommit(stopUnknown)
	ir.OnUnknownCommit(stopUnknown)
	// Refuse an incomplete installation rather than letting OpenRepository recreate it.
	if _, err = nr.Load(); err != nil {
		return nil, fmt.Errorf("network repository unavailable: %w", err)
	}
	if _, err = ir.Load(); err != nil {
		return nil, fmt.Errorf("identity repository unavailable: %w", err)
	}
	n, err := core.OpenRepository(state, nr)
	if err != nil {
		return nil, err
	}
	i, err := identity.OpenRepository(state, "", "", ir)
	if err != nil {
		return nil, err
	}
	inbox, err := relational.OpenInbox(ctx, db, dialect, owner, credentials)
	if err != nil {
		return nil, fmt.Errorf("initialize device inbox: %w", err)
	}
	var push core.PushRepository
	var pushSender *mobilepush.Sender
	var prunePush func(context.Context) error
	if contact := os.Getenv("TUNNELBUN_PUSH_CONTACT"); contact != "" && os.Getenv("TUNNELBUN_RETENTION") != "zdr" {
		repo, private, public, e := relational.OpenPush(ctx, db, dialect, owner, credentials)
		if e != nil {
			return nil, fmt.Errorf("initialize optional mobile push: %w", e)
		}
		pushSender, e = mobilepush.New(private, public, contact)
		if e != nil {
			return nil, e
		}
		push = repo
		prunePush = repo.Prune
	}
	inboxCtx, cancelInbox := context.WithCancel(context.Background())
	stopInbox = cancelInbox
	inboxDone = make(chan struct{})
	go func() {
		defer close(inboxDone)
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			c, cancel := context.WithTimeout(inboxCtx, 10*time.Second)
			err := inbox.Prune(c)
			if err == nil && prunePush != nil {
				err = prunePush(c)
			}
			cancel()
			if err != nil && inboxCtx.Err() == nil {
				log.Print("device inbox cleanup unsuccessful")
			}
			select {
			case <-inboxCtx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	if lease != nil {
		stop, stopped = make(chan struct{}), make(chan struct{})
		go func() {
			defer close(stopped)
			ticker := time.NewTicker(2 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-stop:
					return
				case <-ticker.C:
					c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					e := lease.PingContext(c)
					cancel()
					if e != nil {
						log.Fatal("PostgreSQL controller ownership connection lost; stopping to prevent stale state")
					}
				}
			}
		}()
	}
	return &controllerStorage{n, i, func(after int64, limit int) ([]persistence.AuditRecord, error) {
		return relational.AuditHistory(db, dialect, after, limit)
	}, closeAll, func(a, b core.Data, c, d identity.State) error {
		err := nr.CommitDomains(ir, a, b, c, d)
		if errors.Is(err, relational.ErrCommitOutcomeUnknown) {
			log.Fatal("cross-domain commit outcome unconfirmed; stopping controller to prevent stale state")
		}
		return err
	}, inbox, push, pushSender}, nil
}
func hasSQLDriver(name string) bool {
	for _, v := range sql.Drivers() {
		if v == name {
			return true
		}
	}
	return false
}
