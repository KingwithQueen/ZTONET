// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package db

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestUpgradeLegacyV101Schema(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")

	// Simulate an existing v1.0.1 SQLite DB whose users table lacks admin_network_scope.
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	_, err = raw.Exec(`
		CREATE TABLE user_groups (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL UNIQUE,
			description TEXT NOT NULL DEFAULT '',
			max_networks INTEGER NOT NULL DEFAULT 10,
			is_default INTEGER NOT NULL DEFAULT 0,
			expires_at TEXT,
			created_at TEXT NOT NULL
		);
		CREATE TABLE users (
			id TEXT PRIMARY KEY,
			username TEXT NOT NULL UNIQUE,
			name TEXT NOT NULL,
			email TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL DEFAULT '',
			role TEXT NOT NULL DEFAULT 'USER' CHECK (role IN ('SUPER_ADMIN', 'ADMIN', 'USER', 'READ_ONLY')),
			is_active INTEGER NOT NULL DEFAULT 1,
			email_verified INTEGER NOT NULL DEFAULT 0,
			user_group_id INTEGER REFERENCES user_groups(id) ON DELETE SET NULL,
			expires_at TEXT,
			two_factor_enabled INTEGER NOT NULL DEFAULT 0,
			two_factor_secret TEXT NOT NULL DEFAULT '',
			two_factor_recovery_codes TEXT NOT NULL DEFAULT '[]',
			oidc_provider TEXT NOT NULL DEFAULT '',
			oidc_subject TEXT NOT NULL DEFAULT '',
			failed_login_attempts INTEGER NOT NULL DEFAULT 0,
			locked_until TEXT,
			last_login_at TEXT,
			ui_layout TEXT NOT NULL DEFAULT 'modern' CHECK (ui_layout IN ('modern', 'classic')),
			ui_theme TEXT NOT NULL DEFAULT 'system' CHECK (ui_theme IN ('light', 'dark', 'system')),
			options_json TEXT NOT NULL DEFAULT '{}',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);
		INSERT INTO users (id, username, name, email, role, created_at, updated_at)
		VALUES ('u1', 'admin', 'Admin', 'admin@example.com', 'SUPER_ADMIN', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
	`)
	if err != nil {
		t.Fatalf("seed legacy schema: %v", err)
	}
	raw.Close()

	// Opening with Store.Open must migrate seamlessly and preserve existing data.
	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open legacy db failed: %v", err)
	}
	defer store.Close()

	var scope string
	if err := store.DB.QueryRow(`SELECT admin_network_scope FROM users WHERE id = 'u1'`).Scan(&scope); err != nil {
		t.Fatalf("query migrated admin_network_scope: %v", err)
	}
	if scope != "ALL" {
		t.Fatalf("expected default admin_network_scope ALL, got %q", scope)
	}

	// Verify new tables exist.
	for _, tbl := range []string{"admin_managed_networks", "mail_templates"} {
		var name string
		if err := store.DB.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, tbl).Scan(&name); err != nil {
			t.Fatalf("expected table %s to exist: %v", tbl, err)
		}
	}
}
