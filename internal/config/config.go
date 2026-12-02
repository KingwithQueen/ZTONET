// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config holds runtime configuration for the ZTONET server.
type Config struct {
	ListenAddr       string
	BaseURL          string
	DataDir          string
	DBPath           string
	BackupDir        string
	SecretKey        string
	ZeroTierURL      string
	ZeroTierSecret   string
	ZeroTierHome     string
	PollIntervalSec  int
	SessionTTLHours  int
	SecureCookie     bool
	TrustProxy       bool
	LogLevel         string
}

// Load reads configuration from environment variables with sensible native Linux defaults.
func Load() (*Config, error) {
	dataDir := getEnv("ZTONET_DATA_DIR", "/var/lib/ztonet")
	// Fallback to local ./data when running as non-root without access to /var/lib/ztonet.
	if os.Getenv("ZTONET_DATA_DIR") == "" {
		if err := os.MkdirAll(dataDir, 0o750); err != nil {
			dataDir = "./data"
		}
	}
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return nil, fmt.Errorf("create data dir %s: %w", dataDir, err)
	}

	dbPath := getEnv("ZTONET_DB_PATH", filepath.Join(dataDir, "ztonet.db"))
	backupDir := getEnv("ZTONET_BACKUP_DIR", filepath.Join(dataDir, "backups"))
	if err := os.MkdirAll(backupDir, 0o750); err != nil {
		return nil, fmt.Errorf("create backup dir %s: %w", backupDir, err)
	}

	secretKey := strings.TrimSpace(os.Getenv("ZTONET_SECRET_KEY"))
	if secretKey == "" {
		var err error
		secretKey, err = loadOrCreateSecretKey(filepath.Join(dataDir, "secret.key"))
		if err != nil {
			return nil, fmt.Errorf("init secret key: %w", err)
		}
	}

	ztHome := getEnv("ZTONET_ZT_HOME", "/var/lib/zerotier-one")
	ztURL := strings.TrimRight(getEnv("ZTONET_ZT_URL", "http://127.0.0.1:9993"), "/")
	ztSecret := strings.TrimSpace(os.Getenv("ZTONET_ZT_SECRET"))
	if ztSecret == "" {
		if raw, err := os.ReadFile(filepath.Join(ztHome, "authtoken.secret")); err == nil {
			ztSecret = strings.TrimSpace(string(raw))
		}
	}

	pollSec := getEnvInt("ZTONET_POLL_INTERVAL", 10)
	if pollSec < 3 {
		pollSec = 3
	} else if pollSec > 120 {
		pollSec = 120
	}

	sessionHours := getEnvInt("ZTONET_SESSION_HOURS", 168) // 7 days default
	if sessionHours < 1 {
		sessionHours = 1
	}

	cfg := &Config{
		ListenAddr:      getEnv("ZTONET_LISTEN", "0.0.0.0:3000"),
		BaseURL:         strings.TrimRight(getEnv("ZTONET_BASE_URL", ""), "/"),
		DataDir:         dataDir,
		DBPath:          dbPath,
		BackupDir:       backupDir,
		SecretKey:       secretKey,
		ZeroTierURL:     ztURL,
		ZeroTierSecret:  ztSecret,
		ZeroTierHome:    ztHome,
		PollIntervalSec: pollSec,
		SessionTTLHours: sessionHours,
		SecureCookie:    getEnvBool("ZTONET_SECURE_COOKIE", false),
		TrustProxy:      getEnvBool("ZTONET_TRUST_PROXY", true),
		LogLevel:        strings.ToLower(getEnv("ZTONET_LOG_LEVEL", "info")),
	}
	return cfg, nil
}

func loadOrCreateSecretKey(path string) (string, error) {
	if raw, err := os.ReadFile(path); err == nil {
		s := strings.TrimSpace(string(raw))
		if len(s) >= 32 {
			return s, nil
		}
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	key := hex.EncodeToString(buf)
	if err := os.WriteFile(path, []byte(key+"\n"), 0o600); err != nil {
		return "", err
	}
	return key, nil
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func getEnvBool(key string, fallback bool) bool {
	if v := strings.TrimSpace(strings.ToLower(os.Getenv(key))); v != "" {
		return v == "1" || v == "true" || v == "yes" || v == "on"
	}
	return fallback
}
