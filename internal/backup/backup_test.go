// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package backup

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/KingwithQueen/ZTONET/internal/db"
)

func TestCreateListAndExtractBackup(t *testing.T) {
	tmp := t.TempDir()
	store, err := db.Open(filepath.Join(tmp, "ztonet.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()

	bDir := filepath.Join(tmp, "backups")
	info, err := Create(context.Background(), store, bDir, "", false)
	if err != nil {
		t.Fatalf("Create backup: %v", err)
	}
	if info.Size == 0 {
		t.Fatal("expected non-empty backup archive")
	}

	list, err := List(bDir)
	if err != nil || len(list) != 1 || list[0].Filename != info.Filename {
		t.Fatalf("List unexpected: %+v err=%v", list, err)
	}

	fullPath, err := SafePath(bDir, info.Filename)
	if err != nil {
		t.Fatalf("SafePath: %v", err)
	}
	if _, err := SafePath(bDir, "../evil.tar.gz"); err == nil {
		t.Fatal("SafePath allowed path traversal")
	}

	exDir := filepath.Join(tmp, "extract")
	dbFile, _, err := ExtractArchive(fullPath, exDir)
	if err != nil {
		t.Fatalf("ExtractArchive: %v", err)
	}
	// Verify extracted SQLite snapshot opens cleanly!
	restored, err := db.Open(dbFile)
	if err != nil {
		t.Fatalf("opening extracted snapshot failed: %v", err)
	}
	restored.Close()
}
