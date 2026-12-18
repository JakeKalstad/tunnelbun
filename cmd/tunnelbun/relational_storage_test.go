package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tunnelbun/internal/core"
)

func TestDatabaseSelection(t *testing.T) {
	for _, c := range []struct {
		input, want string
		valid       bool
	}{{"", "sqlite", true}, {"sqlite", "sqlite", true}, {"postgres", "postgres", true}, {"mysql", "", false}} {
		cfg, err := selectDatabase(c.input)
		if (err == nil) != c.valid || cfg.driver != c.want {
			t.Fatalf("selection %v: %v %v", c, cfg, err)
		}
	}
}
func TestRelationalStorageGuards(t *testing.T) {
	t.Setenv("DATABASE_DRIVER", "sqlite")
	t.Setenv("DATABASE_FORMAT", "")
	t.Run("legacy marker rejected", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "state.sqlite3")
		if err := os.WriteFile(p+".initialized", []byte(`{"version":2}`), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := openControllerStorage(p, "", "admin", "bootstrap", true); err == nil || !strings.Contains(err.Error(), "legacy") {
			t.Fatalf("unexpected %v", err)
		}
	})
	t.Run("missing database refused", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "state.sqlite3")
		if err := core.Save(p+".relational-installation", installation{1, "sqlite", "id"}); err != nil {
			t.Fatal(err)
		}
		if _, err := openControllerStorage(p, "", "admin", "bootstrap", true); err == nil || !strings.Contains(err.Error(), "missing") {
			t.Fatalf("unexpected %v", err)
		}
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatal("created replacement database")
		}
	})
	t.Run("administrative command cannot initialize", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "state.sqlite3")
		if _, err := openControllerStorage(p, "", "admin", "bootstrap", false); err == nil {
			t.Fatal("initialized through admin command")
		}
	})
	t.Run("removed format rejected", func(t *testing.T) {
		t.Setenv("DATABASE_FORMAT", "legacy")
		p := filepath.Join(t.TempDir(), "state.sqlite3")
		if _, err := openControllerStorage(p, "", "admin", "bootstrap", true); err == nil || !strings.Contains(err.Error(), "DATABASE_FORMAT removed") {
			t.Fatalf("unexpected %v", err)
		}
	})
	t.Run("missing driver does not touch state", func(t *testing.T) {
		if hasSQLDriver("sqlite3") {
			t.Skip("real driver registered")
		}
		p := filepath.Join(t.TempDir(), "state.sqlite3")
		if _, err := openControllerStorage(p, "", "admin", "bootstrap", true); err == nil || !strings.Contains(err.Error(), "driver unavailable") {
			t.Fatalf("unexpected %v", err)
		}
		for _, f := range []string{p, p + ".relational-installation"} {
			if _, err := os.Stat(f); !os.IsNotExist(err) {
				t.Fatal("touched state", f)
			}
		}
	})
}
