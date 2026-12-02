// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// Package backup implements consistent online backup and restore for ZTONET's
// SQLite database and optional ZeroTierOne controller.d directory.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/KingwithQueen/ZTONET/internal/db"
)

// Info describes a stored backup archive on disk.
type Info struct {
	Filename  string `json:"filename"`
	Size      int64  `json:"size"`
	CreatedAt string `json:"createdAt"`
}

// Create produces a .tar.gz archive containing a consistent SQLite snapshot
// (via VACUUM INTO) and optionally ZeroTierOne's controller.d directory.
func Create(ctx context.Context, store *db.Store, backupDir, ztHome string, includeController bool) (*Info, error) {
	if err := os.MkdirAll(backupDir, 0o750); err != nil {
		return nil, err
	}
	stamp := time.Now().UTC().Format("20060102-150405")
	filename := fmt.Sprintf("ztonet-backup-%s.tar.gz", stamp)
	outPath := filepath.Join(backupDir, filename)

	tmpDB := filepath.Join(backupDir, fmt.Sprintf(".snap-%s.db", stamp))
	defer os.Remove(tmpDB)

	if err := store.VacuumInto(ctx, tmpDB); err != nil {
		return nil, fmt.Errorf("创建 SQLite 一致性快照失败: %w", err)
	}

	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)

	writeErr := addFileToTar(tw, tmpDB, "ztonet.db")
	if writeErr == nil && includeController && ztHome != "" {
		ctrlDir := filepath.Join(ztHome, "controller.d")
		if st, err := os.Stat(ctrlDir); err == nil && st.IsDir() {
			writeErr = addDirToTar(tw, ctrlDir, "controller.d")
		}
	}

	if err := tw.Close(); err != nil && writeErr == nil {
		writeErr = err
	}
	if err := gw.Close(); err != nil && writeErr == nil {
		writeErr = err
	}
	if err := f.Close(); err != nil && writeErr == nil {
		writeErr = err
	}
	if writeErr != nil {
		_ = os.Remove(outPath)
		return nil, writeErr
	}

	st, err := os.Stat(outPath)
	if err != nil {
		return nil, err
	}
	return &Info{
		Filename:  filename,
		Size:      st.Size(),
		CreatedAt: st.ModTime().UTC().Format(time.RFC3339),
	}, nil
}

// List returns all backup archives in backupDir sorted newest-first.
func List(backupDir string) ([]Info, error) {
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []Info{}, nil
		}
		return nil, err
	}
	out := make([]Info, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".tar.gz") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, Info{
			Filename:  e.Name(),
			Size:      info.Size(),
			CreatedAt: info.ModTime().UTC().Format(time.RFC3339),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out, nil
}

// SafePath validates filename against path traversal and resolves inside backupDir.
func SafePath(backupDir, filename string) (string, error) {
	base := filepath.Base(filename)
	if base != filename || !strings.HasSuffix(base, ".tar.gz") || strings.Contains(base, "..") {
		return "", errors.New("无效的备份文件名")
	}
	return filepath.Join(backupDir, base), nil
}

// Restore extracts ztonet.db (and optionally controller.d) from archivePath.
// It returns the temporary path of the extracted database so the caller can swap cleanly.
func ExtractArchive(archivePath, extractDir string) (dbFile string, ctrlDir string, err error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return "", "", err
	}
	defer f.Close()

	gr, err := gzip.NewReader(f)
	if err != nil {
		return "", "", fmt.Errorf("解压备份失败: %w", err)
	}
	defer gr.Close()

	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", "", fmt.Errorf("读取备份归档失败: %w", err)
		}
		clean := filepath.Clean(hdr.Name)
		if strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
			return "", "", errors.New("备份归档包含非法路径")
		}
		dst := filepath.Join(extractDir, clean)
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dst, 0o750); err != nil {
				return "", "", err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
				return "", "", err
			}
			out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				return "", "", err
			}
			if _, err := io.Copy(out, io.LimitReader(tr, 512<<20)); err != nil {
				out.Close()
				return "", "", err
			}
			out.Close()
			if clean == "ztonet.db" {
				dbFile = dst
			}
			if strings.HasPrefix(clean, "controller.d"+string(filepath.Separator)) {
				ctrlDir = filepath.Join(extractDir, "controller.d")
			}
		}
	}
	if dbFile == "" {
		return "", "", errors.New("备份包中未找到 ztonet.db")
	}
	return dbFile, ctrlDir, nil
}

func addFileToTar(tw *tar.Writer, srcPath, tarName string) error {
	f, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	hdr := &tar.Header{
		Name:    tarName,
		Size:    st.Size(),
		Mode:    0o600,
		ModTime: st.ModTime(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}

func addDirToTar(tw *tar.Writer, srcDir, prefix string) error {
	return filepath.Walk(srcDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil // skip unreadable files best-effort
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil || rel == "." {
			return nil
		}
		tarName := filepath.ToSlash(filepath.Join(prefix, rel))
		if info.IsDir() {
			return tw.WriteHeader(&tar.Header{
				Name:     tarName + "/",
				Typeflag: tar.TypeDir,
				Mode:     0o750,
				ModTime:  info.ModTime(),
			})
		}
		if info.Mode().IsRegular() {
			return addFileToTar(tw, path, tarName)
		}
		return nil
	})
}
