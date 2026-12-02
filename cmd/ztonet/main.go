// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/KingwithQueen/ZTONET/internal/api"
	"github.com/KingwithQueen/ZTONET/internal/backup"
	"github.com/KingwithQueen/ZTONET/internal/config"
	"github.com/KingwithQueen/ZTONET/internal/crypto"
	"github.com/KingwithQueen/ZTONET/internal/db"
	"github.com/KingwithQueen/ZTONET/internal/migrate"
	"github.com/KingwithQueen/ZTONET/internal/monitor"
	"github.com/KingwithQueen/ZTONET/internal/ztclient"
)

// Version is set at build time via -ldflags "-X main.Version=..."
var Version = "1.0.1-dev"

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "-v", "--version":
			fmt.Printf("ZTONET %s (GPL-3.0)\n", Version)
			return
		case "serve":
			runServe(os.Args[2:])
			return
		case "migrate-ztnet":
			runMigrateZTNET(os.Args[2:])
			return
		case "backup":
			runBackupCLI(os.Args[2:])
			return
		case "restore":
			runRestoreCLI(os.Args[2:])
			return
		case "reset-superadmin":
			runResetSuperAdmin(os.Args[2:])
			return
		case "help", "-h", "--help":
			printUsage()
			return
		}
	}
	runServe(os.Args[1:])
}

func printUsage() {
	fmt.Printf(`ZTONET %s — 高性能原生 ZeroTierOne 控制器管理平台 (GPL-3.0)

用法:
  ztonet [serve]                      启动 Web 管理平台（默认命令）
  ztonet migrate-ztnet --dsn <DSN>    从 ztnet PostgreSQL 数据库迁移数据
  ztonet backup [--include-controller] 创建数据库与控制器一致性备份
  ztonet restore --file <archive.tar.gz> 从备份归档恢复数据库
  ztonet reset-superadmin --password <新密码> 重置唯一超级管理员密码
  ztonet version                      显示版本信息

环境变量:
  ZTONET_LISTEN         监听地址（默认 0.0.0.0:3000）
  ZTONET_DATA_DIR       数据目录（默认 /var/lib/ztonet，无权限时回退 ./data）
  ZTONET_DB_PATH        SQLite 数据库路径（默认 <DATA_DIR>/ztonet.db）
  ZTONET_ZT_URL         ZeroTier 控制器地址（默认 http://127.0.0.1:9993）
  ZTONET_ZT_SECRET      ZeroTier authtoken（默认自动读取 /var/lib/zerotier-one/authtoken.secret）
  ZTONET_ZT_HOME        ZeroTier 工作目录（默认 /var/lib/zerotier-one）
  ZTONET_BASE_URL       对外访问根地址（用于邮件链接与 OIDC 回调）
  ZTONET_POLL_INTERVAL  节点状态后台轮询秒数（默认 10）
`, Version)
}

func applyPendingRestoreIfAny(dbPath string) {
	stagePath := dbPath + ".pending-restore"
	if _, err := os.Stat(stagePath); err != nil {
		return
	}
	log.Printf("[startup] 检测到待生效的恢复数据库，正在执行原子替换...")
	_ = os.Remove(dbPath + "-wal")
	_ = os.Remove(dbPath + "-shm")
	if err := os.Rename(stagePath, dbPath); err != nil {
		log.Printf("[startup] 替换恢复数据库失败: %v", err)
	} else {
		log.Printf("[startup] 数据库恢复已完成！")
	}
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listenFlag := fs.String("listen", "", "覆盖监听地址，例如 0.0.0.0:3000")
	dataFlag := fs.String("data-dir", "", "覆盖数据目录")
	_ = fs.Parse(args)

	if *dataFlag != "" {
		_ = os.Setenv("ZTONET_DATA_DIR", *dataFlag)
	}
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}
	if *listenFlag != "" {
		cfg.ListenAddr = *listenFlag
	}

	applyPendingRestoreIfAny(cfg.DBPath)

	store, err := db.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("初始化数据库失败: %v", err)
	}
	defer store.Close()

	box, err := crypto.NewBox(cfg.SecretKey)
	if err != nil {
		log.Fatalf("初始化加密模块失败: %v", err)
	}

	// Resolve ZeroTier controller URL & secret (DB setting overrides env if non-empty)
	ztURL := cfg.ZeroTierURL
	ztSecret := cfg.ZeroTierSecret
	var dbURL, dbEncSec, dbHome string
	if err := store.DB.QueryRow(`SELECT local_controller_url, local_controller_secret, zt_home_dir FROM controller_settings WHERE id = 1`).Scan(&dbURL, &dbEncSec, &dbHome); err == nil {
		if dbURL != "" && os.Getenv("ZTONET_ZT_URL") == "" {
			ztURL = dbURL
		}
		if dbEncSec != "" && os.Getenv("ZTONET_ZT_SECRET") == "" {
			if dec, derr := box.Decrypt(dbEncSec); derr == nil && dec != "" {
				ztSecret = dec
			}
		}
		if ztSecret == "" && dbHome != "" {
			if raw, rerr := os.ReadFile(filepath.Join(dbHome, "authtoken.secret")); rerr == nil {
				ztSecret = strings.TrimSpace(string(raw))
			}
		}
	}

	ztClient := ztclient.New(ztURL, ztSecret)
	mon := monitor.New(store, ztClient, time.Duration(cfg.PollIntervalSec)*time.Second)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	mon.Start(ctx)

	srv := api.NewServer(cfg, store, box, ztClient, mon, Version)
	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		log.Printf("ZTONET %s 已启动 | 监听: http://%s | 数据库: %s | 控制器: %s", Version, cfg.ListenAddr, cfg.DBPath, ztURL)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("HTTP 服务启动失败: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("收到停止信号，正在优雅退出...")
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutCancel()
	_ = httpServer.Shutdown(shutCtx)
}

func runMigrateZTNET(args []string) {
	fs := flag.NewFlagSet("migrate-ztnet", flag.ExitOnError)
	dsn := fs.String("dsn", "", "ztnet PostgreSQL 连接串")
	dryRun := fs.Bool("dry-run", false, "仅预览可迁移数量，不写入数据库")
	_ = fs.Parse(args)
	if *dsn == "" {
		log.Fatal("必须提供 --dsn 参数，例如 postgres://postgres:pass@127.0.0.1:5432/ztnet")
	}

	ctx := context.Background()
	if *dryRun {
		rep, err := migrate.Preview(ctx, *dsn)
		if err != nil {
			log.Fatalf("预览失败: %v", err)
		}
		fmt.Printf("ZTNET 数据预览:\n  用户: %d\n  用户组: %d\n  组织: %d\n  网络: %d\n  成员: %d\n  路由备注: %d\n  自定义标签: %d\n  Webhook: %d\n",
			rep.Users, rep.UserGroups, rep.Organizations, rep.Networks, rep.Members, rep.Routes, rep.Notations, rep.Webhooks)
		return
	}

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}
	store, err := db.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("打开数据库失败: %v", err)
	}
	defer store.Close()
	box, _ := crypto.NewBox(cfg.SecretKey)

	rep, err := migrate.Import(ctx, *dsn, store, box)
	if err != nil {
		log.Fatalf("迁移失败: %v", err)
	}
	fmt.Printf("迁移完成!\n  导入用户: %d\n  用户组: %d\n  组织: %d\n  网络: %d\n  成员: %d\n  路由备注: %d\n  标签: %d\n  Webhook: %d\n",
		rep.Users, rep.UserGroups, rep.Organizations, rep.Networks, rep.Members, rep.Routes, rep.Notations, rep.Webhooks)
	for _, w := range rep.Warnings {
		fmt.Printf("  [警告] %s\n", w)
	}
}

func runBackupCLI(args []string) {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	incCtrl := fs.Bool("include-controller", true, "是否同时备份 ZeroTier controller.d 目录")
	_ = fs.Parse(args)

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}
	store, err := db.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("打开数据库失败: %v", err)
	}
	defer store.Close()

	info, err := backup.Create(context.Background(), store, cfg.BackupDir, cfg.ZeroTierHome, *incCtrl)
	if err != nil {
		log.Fatalf("备份失败: %v", err)
	}
	fmt.Printf("备份成功: %s (%d 字节)\n", filepath.Join(cfg.BackupDir, info.Filename), info.Size)
}

func runRestoreCLI(args []string) {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	file := fs.String("file", "", "备份归档路径 (.tar.gz)")
	_ = fs.Parse(args)
	if *file == "" {
		log.Fatal("请通过 --file 指定备份归档路径")
	}
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}
	tmpDir, err := os.MkdirTemp("", "ztonet-restore-*")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	dbFile, _, err := backup.ExtractArchive(*file, tmpDir)
	if err != nil {
		log.Fatalf("解压备份失败: %v", err)
	}
	_ = os.Remove(cfg.DBPath + "-wal")
	_ = os.Remove(cfg.DBPath + "-shm")
	raw, err := os.ReadFile(dbFile)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(cfg.DBPath, raw, 0o600); err != nil {
		log.Fatalf("写入数据库失败: %v", err)
	}
	fmt.Printf("数据库已从 %s 成功恢复至 %s\n", *file, cfg.DBPath)
}

func runResetSuperAdmin(args []string) {
	fs := flag.NewFlagSet("reset-superadmin", flag.ExitOnError)
	newPass := fs.String("password", "", "新的超级管理员密码（至少 8 位）")
	_ = fs.Parse(args)
	if len(*newPass) < 8 {
		log.Fatal("请通过 --password 提供至少 8 位的新密码")
	}
	cfg, err := config.Load()
	if err != nil {
		log.Fatal(err)
	}
	store, err := db.Open(cfg.DBPath)
	if err != nil {
		log.Fatal(err)
	}
	defer store.Close()

	hash, err := crypto.HashPassword(*newPass)
	if err != nil {
		log.Fatal(err)
	}
	res, err := store.DB.Exec(`
		UPDATE users SET password_hash = ?, is_active = 1, two_factor_enabled = 0, failed_login_attempts = 0, locked_until = NULL, updated_at = ?
		WHERE role = 'SUPER_ADMIN'
	`, hash, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		log.Fatal(err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		log.Fatal("未找到超级管理员账号，请先通过 Web 页面完成初始化")
	}
	fmt.Println("唯一超级管理员密码已重置（同时已清除锁定与 2FA 状态）。")
}
