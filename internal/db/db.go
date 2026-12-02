// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package db

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Store wraps the embedded SQLite database configured for high concurrency and minimal RAM.
type Store struct {
	DB   *sql.DB
	Path string
}

// Open initializes the SQLite database in WAL mode and runs schema migrations.
func Open(path string) (*Store, error) {
	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return nil, fmt.Errorf("create db parent dir: %w", err)
		}
	}

	dsn := path
	if path != ":memory:" && !strings.Contains(path, "?") {
		dsn = fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)&_pragma=cache_size(-16000)&_pragma=temp_store(MEMORY)", path)
	}

	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	// SQLite WAL works best with a single writer pool (or small pool with busy_timeout).
	// Using MaxOpenConns(1) guarantees zero SQLITE_BUSY write-lock contention and tiny RAM.
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)
	sqlDB.SetConnMaxLifetime(0)

	if err := sqlDB.Ping(); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}

	// Ensure critical PRAGMAs are active even for :memory: DSNs.
	pragmas := []string{
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA temp_store = MEMORY;",
		"PRAGMA cache_size = -16000;",
	}
	if path != ":memory:" {
		pragmas = append([]string{
			"PRAGMA journal_mode = WAL;",
			"PRAGMA synchronous = NORMAL;",
		}, pragmas...)
	}
	for _, p := range pragmas {
		if _, err := sqlDB.Exec(p); err != nil {
			sqlDB.Close()
			return nil, fmt.Errorf("exec %s: %w", p, err)
		}
	}

	s := &Store{DB: sqlDB, Path: path}
	if err := s.migrate(); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	return s, nil
}

// Close cleanly checkpoints WAL and closes SQLite.
func (s *Store) Close() error {
	if s.DB == nil {
		return nil
	}
	_, _ = s.DB.Exec("PRAGMA wal_checkpoint(TRUNCATE);")
	return s.DB.Close()
}

// VacuumInto writes a consistent point-in-time snapshot of the database to dstPath.
func (s *Store) VacuumInto(ctx context.Context, dstPath string) error {
	_ = os.Remove(dstPath)
	escaped := strings.ReplaceAll(dstPath, "'", "''")
	_, err := s.DB.ExecContext(ctx, fmt.Sprintf("VACUUM INTO '%s'", escaped))
	return err
}

func (s *Store) migrate() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, stmt := range schemaStatements {
		if _, err := tx.Exec(stmt); err != nil {
			return fmt.Errorf("schema stmt failed: %w\nSQL: %s", err, stmt)
		}
	}

	// Incremental column migrations for smooth upgrades from v1.0.0 / v1.0.1 databases.
	if err := ensureColumn(tx, "users", "admin_network_scope", "TEXT NOT NULL DEFAULT 'ALL' CHECK (admin_network_scope IN ('ALL', 'SELECTED'))"); err != nil {
		return err
	}

	// Seed default singleton rows idempotently.
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.Exec(`
		INSERT OR IGNORE INTO global_settings (
			id, site_name, enable_registration, enable_personal_networks,
			member_status_log_enabled, member_status_log_retention_days, member_status_log_sample_interval,
			member_status_log_connection_changes, activity_log_retention_days,
			smtp_port, smtp_encryption, smtp_use_auth, smtp_from_name,
			updated_at
		) VALUES (1, 'ZTONET', 0, 1, 1, 30, 15, 1, 90, '587', 'STARTTLS', 1, 'ZTONET', ?)
	`, now); err != nil {
		return err
	}

	if _, err := tx.Exec(`
		INSERT OR IGNORE INTO controller_settings (id, local_controller_url, local_controller_secret, zt_home_dir, updated_at)
		VALUES (1, 'http://127.0.0.1:9993', '', '/var/lib/zerotier-one', ?)
	`, now); err != nil {
		return err
	}

	if _, err := tx.Exec(`
		INSERT OR IGNORE INTO oidc_settings (id, enabled, provider_name, scopes, auto_register, updated_at)
		VALUES (1, 0, 'SSO 单点登录', 'openid profile email', 1, ?)
	`, now); err != nil {
		return err
	}

	if _, err := tx.Exec(`
		INSERT OR IGNORE INTO user_groups (id, name, description, max_networks, is_default, created_at)
		VALUES (1, '默认用户组', '新注册用户的默认配额组', 10, 1, ?)
	`, now); err != nil {
		return err
	}

	return tx.Commit()
}

func ensureColumn(tx *sql.Tx, table, column, definition string) error {
	rows, err := tx.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return fmt.Errorf("pragma table_info(%s): %w", table, err)
	}
	exists := false
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err == nil && strings.EqualFold(name, column) {
			exists = true
		}
	}
	rows.Close()
	if exists {
		return nil
	}
	if _, err := tx.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, definition)); err != nil {
		return fmt.Errorf("add column %s.%s: %w", table, column, err)
	}
	return nil
}

var schemaStatements = []string{
	// User groups & quotas (max_networks = 0 means unlimited personal networks)
	`CREATE TABLE IF NOT EXISTS user_groups (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL UNIQUE,
		description TEXT NOT NULL DEFAULT '',
		max_networks INTEGER NOT NULL DEFAULT 10,
		is_default INTEGER NOT NULL DEFAULT 0,
		expires_at TEXT,
		created_at TEXT NOT NULL
	);`,

	// Users with strict role hierarchy: SUPER_ADMIN (unique!) > ADMIN > USER > READ_ONLY
	`CREATE TABLE IF NOT EXISTS users (
		id TEXT PRIMARY KEY,
		username TEXT NOT NULL UNIQUE,
		name TEXT NOT NULL,
		email TEXT NOT NULL UNIQUE,
		password_hash TEXT NOT NULL DEFAULT '',
		role TEXT NOT NULL DEFAULT 'USER' CHECK (role IN ('SUPER_ADMIN', 'ADMIN', 'USER', 'READ_ONLY')),
		admin_network_scope TEXT NOT NULL DEFAULT 'ALL' CHECK (admin_network_scope IN ('ALL', 'SELECTED')),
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
	);`,

	// Enforce at the database level that AT MOST ONE SUPER_ADMIN can ever exist!
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_single_super_admin ON users(role) WHERE role = 'SUPER_ADMIN';`,
	`CREATE INDEX IF NOT EXISTS idx_users_oidc ON users(oidc_provider, oidc_subject) WHERE oidc_subject != '';`,

	// Sessions
	`CREATE TABLE IF NOT EXISTS sessions (
		token_hash TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		ip_address TEXT NOT NULL DEFAULT '',
		user_agent TEXT NOT NULL DEFAULT '',
		expires_at TEXT NOT NULL,
		created_at TEXT NOT NULL
	);`,
	`CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);`,
	`CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);`,

	// Pending 2FA login challenges
	`CREATE TABLE IF NOT EXISTS mfa_challenges (
		token_hash TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		expires_at TEXT NOT NULL,
		created_at TEXT NOT NULL
	);`,

	// API Tokens
	`CREATE TABLE IF NOT EXISTS api_tokens (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		name TEXT NOT NULL,
		token_prefix TEXT NOT NULL,
		token_hash TEXT NOT NULL UNIQUE,
		scopes_json TEXT NOT NULL DEFAULT '["PERSONAL"]',
		is_active INTEGER NOT NULL DEFAULT 1,
		last_used_at TEXT,
		expires_at TEXT,
		created_at TEXT NOT NULL
	);`,
	`CREATE INDEX IF NOT EXISTS idx_api_tokens_user ON api_tokens(user_id);`,

	// Invitations
	`CREATE TABLE IF NOT EXISTS invitations (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		token TEXT NOT NULL UNIQUE,
		email TEXT NOT NULL DEFAULT '',
		role TEXT NOT NULL DEFAULT 'USER' CHECK (role IN ('USER', 'READ_ONLY')),
		user_group_id INTEGER REFERENCES user_groups(id) ON DELETE SET NULL,
		organization_id TEXT REFERENCES organizations(id) ON DELETE CASCADE,
		org_role TEXT NOT NULL DEFAULT 'USER',
		max_uses INTEGER NOT NULL DEFAULT 1,
		used_count INTEGER NOT NULL DEFAULT 0,
		invited_by_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		expires_at TEXT NOT NULL,
		created_at TEXT NOT NULL
	);`,

	// Password reset tokens
	`CREATE TABLE IF NOT EXISTS password_resets (
		token_hash TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		expires_at TEXT NOT NULL,
		used INTEGER NOT NULL DEFAULT 0,
		created_at TEXT NOT NULL
	);`,

	// Organizations
	`CREATE TABLE IF NOT EXISTS organizations (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		description TEXT NOT NULL DEFAULT '',
		owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
		is_active INTEGER NOT NULL DEFAULT 1,
		max_networks INTEGER,
		max_members_per_network INTEGER,
		settings_json TEXT NOT NULL DEFAULT '{}',
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);`,

	`CREATE TABLE IF NOT EXISTS organization_members (
		organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		role TEXT NOT NULL DEFAULT 'USER' CHECK (role IN ('OWNER', 'ADMIN', 'USER', 'READ_ONLY')),
		joined_at TEXT NOT NULL,
		PRIMARY KEY (organization_id, user_id)
	);`,
	`CREATE INDEX IF NOT EXISTS idx_org_members_user ON organization_members(user_id);`,

	// Networks (metadata layered over ZeroTierOne controller)
	`CREATE TABLE IF NOT EXISTS networks (
		nwid TEXT PRIMARY KEY,
		name TEXT NOT NULL DEFAULT '',
		description TEXT NOT NULL DEFAULT '',
		author_id TEXT REFERENCES users(id) ON DELETE SET NULL,
		organization_id TEXT REFERENCES organizations(id) ON DELETE SET NULL,
		flow_rule_source TEXT NOT NULL DEFAULT '',
		tags_by_name_json TEXT NOT NULL DEFAULT '{}',
		capabilities_by_name_json TEXT NOT NULL DEFAULT '{}',
		auto_assign_ip INTEGER NOT NULL DEFAULT 1,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);`,
	`CREATE INDEX IF NOT EXISTS idx_networks_author ON networks(author_id);`,
	`CREATE INDEX IF NOT EXISTS idx_networks_org ON networks(organization_id);`,

	// Route notes (controller only stores target/via; ZTONET adds notes!)
	`CREATE TABLE IF NOT EXISTS network_route_notes (
		nwid TEXT NOT NULL REFERENCES networks(nwid) ON DELETE CASCADE,
		target TEXT NOT NULL,
		via TEXT NOT NULL DEFAULT '',
		notes TEXT NOT NULL DEFAULT '',
		PRIMARY KEY (nwid, target, via)
	);`,

	// Network Notations (custom colored tags for members)
	`CREATE TABLE IF NOT EXISTS network_notations (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		nwid TEXT NOT NULL REFERENCES networks(nwid) ON DELETE CASCADE,
		name TEXT NOT NULL,
		color TEXT NOT NULL DEFAULT '#D97706',
		description TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL,
		UNIQUE (nwid, name)
	);`,

	// Network Members (accurate cached state + metadata + exact last_seen_ms)
	`CREATE TABLE IF NOT EXISTS network_members (
		nwid TEXT NOT NULL REFERENCES networks(nwid) ON DELETE CASCADE,
		node_id TEXT NOT NULL,
		name TEXT NOT NULL DEFAULT '',
		description TEXT NOT NULL DEFAULT '',
		notes TEXT NOT NULL DEFAULT '',
		authorized INTEGER NOT NULL DEFAULT 0,
		deleted INTEGER NOT NULL DEFAULT 0,
		ip_assignments_json TEXT NOT NULL DEFAULT '[]',
		no_auto_assign_ips INTEGER NOT NULL DEFAULT 0,
		active_bridge INTEGER NOT NULL DEFAULT 0,
		tags_json TEXT NOT NULL DEFAULT '[]',
		capabilities_json TEXT NOT NULL DEFAULT '[]',
		revision INTEGER NOT NULL DEFAULT 0,
		v_major INTEGER NOT NULL DEFAULT -1,
		v_minor INTEGER NOT NULL DEFAULT -1,
		v_rev INTEGER NOT NULL DEFAULT -1,
		v_proto INTEGER NOT NULL DEFAULT -1,
		last_seen_ms INTEGER NOT NULL DEFAULT 0,
		last_online_at_ms INTEGER NOT NULL DEFAULT 0,
		last_offline_at_ms INTEGER NOT NULL DEFAULT 0,
		last_authorized_time_ms INTEGER NOT NULL DEFAULT 0,
		last_deauthorized_time_ms INTEGER NOT NULL DEFAULT 0,
		con_status TEXT NOT NULL DEFAULT 'OFFLINE',
		physical_address TEXT NOT NULL DEFAULT '',
		latency INTEGER NOT NULL DEFAULT -1,
		creation_time_ms INTEGER NOT NULL DEFAULT 0,
		controller_raw_json TEXT NOT NULL DEFAULT '{}',
		updated_at TEXT NOT NULL,
		PRIMARY KEY (nwid, node_id)
	);`,
	`CREATE INDEX IF NOT EXISTS idx_members_node ON network_members(node_id);`,
	`CREATE INDEX IF NOT EXISTS idx_members_status ON network_members(nwid, deleted, con_status);`,

	// Member <-> Notation link
	`CREATE TABLE IF NOT EXISTS member_notations (
		nwid TEXT NOT NULL,
		node_id TEXT NOT NULL,
		notation_id INTEGER NOT NULL REFERENCES network_notations(id) ON DELETE CASCADE,
		PRIMARY KEY (nwid, node_id, notation_id),
		FOREIGN KEY (nwid, node_id) REFERENCES network_members(nwid, node_id) ON DELETE CASCADE
	);`,

	// Device Online/Offline/Direct/Relay History Events
	`CREATE TABLE IF NOT EXISTS member_status_events (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		node_id TEXT NOT NULL,
		nwid TEXT NOT NULL DEFAULT '',
		from_status TEXT NOT NULL,
		to_status TEXT NOT NULL,
		physical_address TEXT NOT NULL DEFAULT '',
		latency INTEGER NOT NULL DEFAULT -1,
		created_at TEXT NOT NULL
	);`,
	`CREATE INDEX IF NOT EXISTS idx_status_events_node ON member_status_events(node_id, created_at DESC);`,
	`CREATE INDEX IF NOT EXISTS idx_status_events_created ON member_status_events(created_at DESC);`,

	// Webhooks
	`CREATE TABLE IF NOT EXISTS webhooks (
		id TEXT PRIMARY KEY,
		nwid TEXT REFERENCES networks(nwid) ON DELETE CASCADE,
		organization_id TEXT REFERENCES organizations(id) ON DELETE CASCADE,
		user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
		name TEXT NOT NULL,
		description TEXT NOT NULL DEFAULT '',
		url TEXT NOT NULL,
		secret TEXT NOT NULL DEFAULT '',
		event_types_json TEXT NOT NULL DEFAULT '[]',
		enabled INTEGER NOT NULL DEFAULT 1,
		last_delivery_at TEXT,
		last_status_code INTEGER NOT NULL DEFAULT 0,
		created_at TEXT NOT NULL
	);`,

	// Audit Logs
	`CREATE TABLE IF NOT EXISTS audit_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		actor_id TEXT REFERENCES users(id) ON DELETE SET NULL,
		actor_name TEXT NOT NULL DEFAULT '',
		organization_id TEXT REFERENCES organizations(id) ON DELETE SET NULL,
		nwid TEXT NOT NULL DEFAULT '',
		action TEXT NOT NULL,
		target TEXT NOT NULL DEFAULT '',
		detail_json TEXT NOT NULL DEFAULT '{}',
		ip_address TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL
	);`,
	`CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);`,
	`CREATE INDEX IF NOT EXISTS idx_audit_logs_org ON audit_logs(organization_id, created_at DESC);`,

	// Singleton Global Settings
	`CREATE TABLE IF NOT EXISTS global_settings (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		site_name TEXT NOT NULL DEFAULT 'ZTONET',
		enable_registration INTEGER NOT NULL DEFAULT 0,
		enable_personal_networks INTEGER NOT NULL DEFAULT 1,
		welcome_message_enabled INTEGER NOT NULL DEFAULT 0,
		welcome_message_title TEXT NOT NULL DEFAULT '',
		welcome_message_body TEXT NOT NULL DEFAULT '',
		member_status_log_enabled INTEGER NOT NULL DEFAULT 1,
		member_status_log_retention_days INTEGER NOT NULL DEFAULT 30,
		member_status_log_sample_interval INTEGER NOT NULL DEFAULT 15,
		member_status_log_connection_changes INTEGER NOT NULL DEFAULT 1,
		activity_log_retention_days INTEGER NOT NULL DEFAULT 90,
		smtp_host TEXT NOT NULL DEFAULT '',
		smtp_port TEXT NOT NULL DEFAULT '587',
		smtp_encryption TEXT NOT NULL DEFAULT 'STARTTLS',
		smtp_use_auth INTEGER NOT NULL DEFAULT 1,
		smtp_username TEXT NOT NULL DEFAULT '',
		smtp_password TEXT NOT NULL DEFAULT '',
		smtp_from_email TEXT NOT NULL DEFAULT '',
		smtp_from_name TEXT NOT NULL DEFAULT 'ZTONET',
		notify_new_member INTEGER NOT NULL DEFAULT 0,
		notify_user_register INTEGER NOT NULL DEFAULT 0,
		custom_planet_used INTEGER NOT NULL DEFAULT 0,
		updated_at TEXT NOT NULL
	);`,

	// Singleton Controller Settings
	`CREATE TABLE IF NOT EXISTS controller_settings (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		local_controller_url TEXT NOT NULL DEFAULT 'http://127.0.0.1:9993',
		local_controller_secret TEXT NOT NULL DEFAULT '',
		zt_home_dir TEXT NOT NULL DEFAULT '/var/lib/zerotier-one',
		updated_at TEXT NOT NULL
	);`,

	// Singleton OIDC / SSO Settings
	`CREATE TABLE IF NOT EXISTS oidc_settings (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		enabled INTEGER NOT NULL DEFAULT 0,
		provider_name TEXT NOT NULL DEFAULT 'SSO 单点登录',
		issuer_url TEXT NOT NULL DEFAULT '',
		client_id TEXT NOT NULL DEFAULT '',
		client_secret TEXT NOT NULL DEFAULT '',
		redirect_url TEXT NOT NULL DEFAULT '',
		scopes TEXT NOT NULL DEFAULT 'openid profile email',
		auto_register INTEGER NOT NULL DEFAULT 1,
		updated_at TEXT NOT NULL
	);`,

	// Custom Planet / Moon configurations
	`CREATE TABLE IF NOT EXISTS planet_configs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		world_type TEXT NOT NULL DEFAULT 'PLANET' CHECK (world_type IN ('PLANET', 'MOON')),
		world_id INTEGER NOT NULL,
		timestamp_ms INTEGER NOT NULL,
		name TEXT NOT NULL DEFAULT '自定义 Planet',
		signing_pub_hex TEXT NOT NULL DEFAULT '',
		signing_priv_enc TEXT NOT NULL DEFAULT '',
		roots_json TEXT NOT NULL DEFAULT '[]',
		binary_blob BLOB,
		is_active INTEGER NOT NULL DEFAULT 0,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);`,

	// Admin-to-Network explicit management scope (used when users.admin_network_scope = 'SELECTED')
	`CREATE TABLE IF NOT EXISTS admin_managed_networks (
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		nwid TEXT NOT NULL REFERENCES networks(nwid) ON DELETE CASCADE,
		created_at TEXT NOT NULL,
		PRIMARY KEY (user_id, nwid)
	);`,
	`CREATE INDEX IF NOT EXISTS idx_admin_managed_networks_nwid ON admin_managed_networks(nwid);`,

	// Customizable email templates (rows absent => built-in default template is used)
	`CREATE TABLE IF NOT EXISTS mail_templates (
		template_key TEXT PRIMARY KEY,
		subject TEXT NOT NULL,
		title TEXT NOT NULL,
		body_html TEXT NOT NULL,
		action_text TEXT NOT NULL DEFAULT '',
		updated_at TEXT NOT NULL
	);`,
}
