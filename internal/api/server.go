// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package api

import (
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/KingwithQueen/ZTONET/internal/auth"
	"github.com/KingwithQueen/ZTONET/internal/config"
	"github.com/KingwithQueen/ZTONET/internal/crypto"
	"github.com/KingwithQueen/ZTONET/internal/db"
	"github.com/KingwithQueen/ZTONET/internal/mail"
	"github.com/KingwithQueen/ZTONET/internal/monitor"
	"github.com/KingwithQueen/ZTONET/internal/web"
	"github.com/KingwithQueen/ZTONET/internal/ztclient"
)

const sessionCookieName = "ztonet_session"

type ctxKey int

const (
	ctxKeyUser ctxKey = iota
	ctxKeyTokenScopes
)

// Server wires together all ZTONET HTTP routes, auth, ZeroTier client, and SSE.
type Server struct {
	cfg     *config.Config
	store   *db.Store
	box     *crypto.Box
	zt      *ztclient.Client
	monitor *monitor.Service
	mux     *http.ServeMux
	version string

	// Simple in-memory rate limiter for login/setup/password-reset endpoints.
	rlMu      sync.Mutex
	rlBuckets map[string]*rateBucket

	// Temporary OIDC state map (state -> createdAt)
	oidcMu     sync.Mutex
	oidcStates map[string]time.Time
}

type rateBucket struct {
	count   int
	resetAt time.Time
}

// NewServer constructs and configures the complete ZTONET HTTP server.
func NewServer(cfg *config.Config, store *db.Store, box *crypto.Box, zt *ztclient.Client, mon *monitor.Service, version string) *Server {
	s := &Server{
		cfg:        cfg,
		store:      store,
		box:        box,
		zt:         zt,
		monitor:    mon,
		mux:        http.NewServeMux(),
		version:    version,
		rlBuckets:  make(map[string]*rateBucket),
		oidcStates: make(map[string]time.Time),
	}

	// Hook email notification callback into monitor for new member alerts.
	mon.SetNotifier(s.handleMonitorNotification)

	s.registerRoutes()
	return s
}

// Handler returns the root http.Handler with recovery, security headers, and gzip.
func (s *Server) Handler() http.Handler {
	return s.recoverMiddleware(s.securityHeaders(s.gzipMiddleware(s.mux)))
}

func (s *Server) registerRoutes() {
	// Health & Public bootstrap
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/public/bootstrap", s.handlePublicBootstrap)

	// Setup & Authentication
	s.mux.HandleFunc("POST /api/auth/setup", s.rateLimit(s.handleSetupSuperAdmin, 10, time.Minute))
	s.mux.HandleFunc("POST /api/auth/login", s.rateLimit(s.handleLogin, 15, time.Minute))
	s.mux.HandleFunc("POST /api/auth/login/2fa", s.rateLimit(s.handleLogin2FA, 15, time.Minute))
	s.mux.HandleFunc("POST /api/auth/register", s.rateLimit(s.handleRegister, 10, time.Minute))
	s.mux.HandleFunc("GET /api/auth/invite/{token}", s.handleValidateInvite)
	s.mux.HandleFunc("POST /api/auth/forgot-password", s.rateLimit(s.handleForgotPassword, 5, time.Minute))
	s.mux.HandleFunc("POST /api/auth/reset-password", s.rateLimit(s.handleResetPassword, 10, time.Minute))
	s.mux.HandleFunc("POST /api/auth/logout", s.handleLogout)
	s.mux.HandleFunc("GET /api/auth/oidc/login", s.handleOIDCLogin)
	s.mux.HandleFunc("GET /api/auth/oidc/callback", s.handleOIDCCallback)

	// Current User Profile, Preferences, 2FA, API Tokens
	s.mux.HandleFunc("GET /api/me", s.requireAuth(s.handleMe))
	s.mux.HandleFunc("PUT /api/me", s.requireAuth(s.handleUpdateProfile))
	s.mux.HandleFunc("PUT /api/me/password", s.requireAuth(s.handleChangePassword))
	s.mux.HandleFunc("PUT /api/me/preferences", s.requireAuth(s.handleUpdatePreferences))
	s.mux.HandleFunc("POST /api/me/2fa/setup", s.requireAuth(s.handle2FASetup))
	s.mux.HandleFunc("POST /api/me/2fa/enable", s.requireAuth(s.handle2FAEnable))
	s.mux.HandleFunc("POST /api/me/2fa/disable", s.requireAuth(s.handle2FADisable))
	s.mux.HandleFunc("GET /api/me/tokens", s.requireAuth(s.handleListAPITokens))
	s.mux.HandleFunc("POST /api/me/tokens", s.requireAuth(s.handleCreateAPIToken))
	s.mux.HandleFunc("DELETE /api/me/tokens/{id}", s.requireAuth(s.handleDeleteAPIToken))

	// Realtime SSE stream
	s.mux.HandleFunc("GET /api/events", s.requireAuth(s.handleSSE))

	// Dashboard Overview
	s.mux.HandleFunc("GET /api/dashboard", s.requireAuth(s.handleDashboard))

	// Networks
	s.mux.HandleFunc("GET /api/networks", s.requireAuth(s.handleListNetworks))
	s.mux.HandleFunc("POST /api/networks", s.requireAuth(s.handleCreateNetwork))
	s.mux.HandleFunc("GET /api/networks/{nwid}", s.requireAuth(s.handleGetNetwork))
	s.mux.HandleFunc("PUT /api/networks/{nwid}", s.requireAuth(s.handleUpdateNetwork))
	s.mux.HandleFunc("DELETE /api/networks/{nwid}", s.requireAuth(s.handleDeleteNetwork))
	s.mux.HandleFunc("POST /api/networks/{nwid}/ipv4-easy", s.requireAuth(s.handleNetworkIPv4Easy))
	s.mux.HandleFunc("PUT /api/networks/{nwid}/routes", s.requireAuth(s.handleUpdateNetworkRoutes))
	s.mux.HandleFunc("PUT /api/networks/{nwid}/dns", s.requireAuth(s.handleUpdateNetworkDNS))
	s.mux.HandleFunc("POST /api/networks/{nwid}/flow-rules/compile", s.requireAuth(s.handleCompileFlowRules))
	s.mux.HandleFunc("PUT /api/networks/{nwid}/flow-rules", s.requireAuth(s.handleSaveFlowRules))
	s.mux.HandleFunc("POST /api/networks/{nwid}/transfer", s.requireAuth(s.handleTransferNetwork))
	s.mux.HandleFunc("GET /api/networks/{nwid}/notations", s.requireAuth(s.handleListNotations))
	s.mux.HandleFunc("POST /api/networks/{nwid}/notations", s.requireAuth(s.handleCreateNotation))
	s.mux.HandleFunc("DELETE /api/networks/{nwid}/notations/{id}", s.requireAuth(s.handleDeleteNotation))
	s.mux.HandleFunc("GET /api/networks/{nwid}/webhooks", s.requireAuth(s.handleListWebhooks))
	s.mux.HandleFunc("POST /api/networks/{nwid}/webhooks", s.requireAuth(s.handleCreateWebhook))
	s.mux.HandleFunc("PUT /api/networks/{nwid}/webhooks/{id}", s.requireAuth(s.handleUpdateWebhook))
	s.mux.HandleFunc("DELETE /api/networks/{nwid}/webhooks/{id}", s.requireAuth(s.handleDeleteWebhook))

	// Members
	s.mux.HandleFunc("GET /api/networks/{nwid}/members", s.requireAuth(s.handleListMembers))
	s.mux.HandleFunc("POST /api/networks/{nwid}/members", s.requireAuth(s.handleAddMember))
	s.mux.HandleFunc("PUT /api/networks/{nwid}/members/{nodeId}", s.requireAuth(s.handleUpdateMember))
	s.mux.HandleFunc("POST /api/networks/{nwid}/members/{nodeId}/stash", s.requireAuth(s.handleStashMember))
	s.mux.HandleFunc("POST /api/networks/{nwid}/members/{nodeId}/restore", s.requireAuth(s.handleRestoreMember))
	s.mux.HandleFunc("DELETE /api/networks/{nwid}/members/{nodeId}", s.requireAuth(s.handleDeleteMemberPermanent))
	s.mux.HandleFunc("GET /api/networks/{nwid}/members/{nodeId}/events", s.requireAuth(s.handleMemberStatusEvents))

	// Organizations
	s.mux.HandleFunc("GET /api/orgs", s.requireAuth(s.handleListOrgs))
	s.mux.HandleFunc("POST /api/orgs", s.requireAuth(s.handleCreateOrg))
	s.mux.HandleFunc("GET /api/orgs/{orgId}", s.requireAuth(s.handleGetOrg))
	s.mux.HandleFunc("PUT /api/orgs/{orgId}", s.requireAuth(s.handleUpdateOrg))
	s.mux.HandleFunc("DELETE /api/orgs/{orgId}", s.requireAuth(s.handleDeleteOrg))
	s.mux.HandleFunc("POST /api/orgs/{orgId}/members", s.requireAuth(s.handleAddOrgMember))
	s.mux.HandleFunc("PUT /api/orgs/{orgId}/members/{userId}", s.requireAuth(s.handleUpdateOrgMemberRole))
	s.mux.HandleFunc("DELETE /api/orgs/{orgId}/members/{userId}", s.requireAuth(s.handleRemoveOrgMember))
	s.mux.HandleFunc("POST /api/orgs/{orgId}/invites", s.requireAuth(s.handleCreateOrgInvite))
	s.mux.HandleFunc("GET /api/orgs/{orgId}/audit-logs", s.requireAuth(s.handleOrgAuditLogs))

	// Admin & SuperAdmin Management
	s.mux.HandleFunc("GET /api/admin/users", s.requireAdmin(s.handleAdminListUsers))
	s.mux.HandleFunc("POST /api/admin/users", s.requireAdmin(s.handleAdminCreateUser))
	s.mux.HandleFunc("PUT /api/admin/users/{id}", s.requireAdmin(s.handleAdminUpdateUser))
	s.mux.HandleFunc("PUT /api/admin/users/{id}/role", s.requireAdmin(s.handleAdminChangeRole))
	s.mux.HandleFunc("PUT /api/admin/users/{id}/network-scope", s.requireSuperAdmin(s.handleAdminUpdateNetworkScope))
	s.mux.HandleFunc("DELETE /api/admin/users/{id}", s.requireAdmin(s.handleAdminDeleteUser))
	s.mux.HandleFunc("POST /api/admin/transfer-superadmin", s.requireSuperAdmin(s.handleTransferSuperAdmin))
	s.mux.HandleFunc("GET /api/admin/networks-summary", s.requireSuperAdmin(s.handleAdminNetworksSummary))

	s.mux.HandleFunc("GET /api/admin/groups", s.requireAdmin(s.handleAdminListGroups))
	s.mux.HandleFunc("POST /api/admin/groups", s.requireAdmin(s.handleAdminCreateGroup))
	s.mux.HandleFunc("PUT /api/admin/groups/{id}", s.requireAdmin(s.handleAdminUpdateGroup))
	s.mux.HandleFunc("DELETE /api/admin/groups/{id}", s.requireAdmin(s.handleAdminDeleteGroup))

	s.mux.HandleFunc("GET /api/admin/invites", s.requireAdmin(s.handleAdminListInvites))
	s.mux.HandleFunc("POST /api/admin/invites", s.requireAdmin(s.handleAdminCreateInvite))
	s.mux.HandleFunc("DELETE /api/admin/invites/{id}", s.requireAdmin(s.handleAdminDeleteInvite))

	s.mux.HandleFunc("GET /api/admin/controller", s.requireAdmin(s.handleAdminGetController))
	s.mux.HandleFunc("PUT /api/admin/controller", s.requireSuperAdmin(s.handleAdminUpdateController))
	s.mux.HandleFunc("POST /api/admin/controller/test", s.requireAdmin(s.handleAdminTestController))
	s.mux.HandleFunc("GET /api/admin/controller/unlinked", s.requireAdmin(s.handleAdminUnlinkedNetworks))
	s.mux.HandleFunc("POST /api/admin/controller/adopt", s.requireAdmin(s.handleAdminAdoptNetwork))

	s.mux.HandleFunc("GET /api/admin/settings", s.requireAdmin(s.handleAdminGetSettings))
	s.mux.HandleFunc("PUT /api/admin/settings", s.requireSuperAdmin(s.handleAdminUpdateSettings))
	s.mux.HandleFunc("PUT /api/admin/mail", s.requireAdmin(s.handleAdminUpdateMail))
	s.mux.HandleFunc("POST /api/admin/mail/test", s.requireAdmin(s.handleAdminTestMail))
	s.mux.HandleFunc("GET /api/admin/mail/templates", s.requireAdmin(s.handleAdminListMailTemplates))
	s.mux.HandleFunc("PUT /api/admin/mail/templates/{key}", s.requireAdmin(s.handleAdminUpdateMailTemplate))
	s.mux.HandleFunc("POST /api/admin/mail/templates/{key}/reset", s.requireAdmin(s.handleAdminResetMailTemplate))
	s.mux.HandleFunc("POST /api/admin/mail/templates/reset-all", s.requireAdmin(s.handleAdminResetAllMailTemplates))
	s.mux.HandleFunc("GET /api/admin/oidc", s.requireSuperAdmin(s.handleAdminGetOIDC))
	s.mux.HandleFunc("PUT /api/admin/oidc", s.requireSuperAdmin(s.handleAdminUpdateOIDC))

	// Planet & Moon (mkworld) - SuperAdmin only for build/apply
	s.mux.HandleFunc("GET /api/admin/planet", s.requireAdmin(s.handleAdminGetPlanet))
	s.mux.HandleFunc("POST /api/admin/planet/build", s.requireSuperAdmin(s.handleAdminBuildWorld))
	s.mux.HandleFunc("GET /api/admin/planet/{id}/download", s.requireAdmin(s.handleAdminDownloadWorld))
	s.mux.HandleFunc("POST /api/admin/planet/{id}/apply", s.requireSuperAdmin(s.handleAdminApplyPlanet))
	s.mux.HandleFunc("POST /api/admin/planet/reset", s.requireSuperAdmin(s.handleAdminResetPlanet))

	// Status History & Audit Logs
	s.mux.HandleFunc("GET /api/admin/status-events", s.requireAdmin(s.handleAdminStatusEvents))
	s.mux.HandleFunc("DELETE /api/admin/status-events", s.requireSuperAdmin(s.handleAdminClearStatusEvents))
	s.mux.HandleFunc("GET /api/admin/audit-logs", s.requireAdmin(s.handleAdminAuditLogs))

	// Backup & Restore
	s.mux.HandleFunc("GET /api/admin/backups", s.requireAdmin(s.handleAdminListBackups))
	s.mux.HandleFunc("POST /api/admin/backups", s.requireAdmin(s.handleAdminCreateBackup))
	s.mux.HandleFunc("GET /api/admin/backups/{filename}", s.requireAdmin(s.handleAdminDownloadBackup))
	s.mux.HandleFunc("DELETE /api/admin/backups/{filename}", s.requireSuperAdmin(s.handleAdminDeleteBackup))
	s.mux.HandleFunc("POST /api/admin/backups/restore", s.requireSuperAdmin(s.handleAdminRestoreBackup))

	// ZTNET PostgreSQL Migration (SuperAdmin only)
	s.mux.HandleFunc("POST /api/admin/migrate/ztnet/preview", s.requireSuperAdmin(s.handleAdminMigratePreview))
	s.mux.HandleFunc("POST /api/admin/migrate/ztnet/import", s.requireSuperAdmin(s.handleAdminMigrateImport))

	// Public Automation REST API (/api/v1/*)
	s.mux.HandleFunc("GET /api/v1/status", s.requireAPIToken(s.handleV1Status))
	s.mux.HandleFunc("GET /api/v1/network", s.requireAPIToken(s.handleV1ListNetworks))
	s.mux.HandleFunc("POST /api/v1/network", s.requireAPIToken(s.handleV1CreateNetwork))
	s.mux.HandleFunc("GET /api/v1/network/{nwid}", s.requireAPIToken(s.handleV1GetNetwork))
	s.mux.HandleFunc("POST /api/v1/network/{nwid}", s.requireAPIToken(s.handleV1UpdateNetwork))
	s.mux.HandleFunc("DELETE /api/v1/network/{nwid}", s.requireAPIToken(s.handleV1DeleteNetwork))
	s.mux.HandleFunc("GET /api/v1/network/{nwid}/member", s.requireAPIToken(s.handleV1ListMembers))
	s.mux.HandleFunc("GET /api/v1/network/{nwid}/member/{nodeId}", s.requireAPIToken(s.handleV1GetMember))
	s.mux.HandleFunc("POST /api/v1/network/{nwid}/member/{nodeId}", s.requireAPIToken(s.handleV1UpdateMember))
	s.mux.HandleFunc("DELETE /api/v1/network/{nwid}/member/{nodeId}", s.requireAPIToken(s.handleV1DeleteMember))
	s.mux.HandleFunc("GET /api/v1/org", s.requireAPIToken(s.handleV1ListOrgs))

	// Embedded Static SPA fallback
	s.mux.Handle("/", s.spaHandler())
}

func (s *Server) spaHandler() http.Handler {
	dist := web.DistFS()
	fileServer := http.FileServer(http.FS(dist))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeError(w, http.StatusNotFound, "接口不存在")
			return
		}
		cleanPath := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if cleanPath == "" || cleanPath == "." {
			cleanPath = "index.html"
		}
		if f, err := dist.Open(cleanPath); err == nil {
			f.Close()
			if strings.HasPrefix(cleanPath, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			fileServer.ServeHTTP(w, r)
			return
		}
		// Fallback to index.html for client-side SPA routes.
		raw, err := fs.ReadFile(dist, "index.html")
		if err != nil {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<!doctype html><html lang="zh-CN"><body><h3>ZTONET 后端运行中</h3><p>尚未构建前端静态文件，请执行 <code>make build</code>。</p></body></html>`))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(raw)
	})
}

// --- Auth Middlewares ---

func (s *Server) currentUser(r *http.Request) *auth.User {
	u, _ := r.Context().Value(ctxKeyUser).(*auth.User)
	return u
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := s.authenticateRequest(r)
		if u == nil {
			writeError(w, http.StatusUnauthorized, "未登录或登录已过期，请重新登录")
			return
		}
		ctx := context.WithValue(r.Context(), ctxKeyUser, u)
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		u := s.currentUser(r)
		if !u.IsAdminOrAbove() {
			writeError(w, http.StatusForbidden, "需要管理员或超级管理员权限")
			return
		}
		next(w, r)
	})
}

func (s *Server) requireSuperAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		u := s.currentUser(r)
		if !u.IsSuperAdmin() {
			writeError(w, http.StatusForbidden, "此操作仅限唯一超级管理员执行")
			return
		}
		next(w, r)
	})
}

func (s *Server) requireAPIToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := extractBearerOrAPIKey(r)
		if token == "" {
			writeError(w, http.StatusUnauthorized, "缺少 API Token（请使用 Authorization: Bearer 或 X-API-Key 请求头）")
			return
		}
		u, scopes, err := auth.ValidateAPIToken(r.Context(), s.store, token)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "API Token 无效或已过期")
			return
		}
		ctx := context.WithValue(r.Context(), ctxKeyUser, u)
		ctx = context.WithValue(ctx, ctxKeyTokenScopes, scopes)
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) authenticateRequest(r *http.Request) *auth.User {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		if u, err := auth.ValidateSession(r.Context(), s.store, c.Value); err == nil {
			return u
		}
	}
	if token := extractBearerOrAPIKey(r); token != "" {
		if u, _, err := auth.ValidateAPIToken(r.Context(), s.store, token); err == nil {
			return u
		}
	}
	return nil
}

func extractBearerOrAPIKey(r *http.Request) string {
	if k := strings.TrimSpace(r.Header.Get("X-API-Key")); k != "" {
		return k
	}
	if k := strings.TrimSpace(r.Header.Get("x-ztnet-auth")); k != "" {
		return k
	}
	ah := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(ah), "bearer ") {
		return strings.TrimSpace(ah[7:])
	}
	return ""
}

// --- Middlewares ---

func (s *Server) recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[panic] %s %s: %v", r.Method, r.URL.Path, rec)
				writeError(w, http.StatusInternalServerError, "服务器内部错误")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		next.ServeHTTP(w, r)
	})
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gz *gzip.Writer
}

func (g *gzipResponseWriter) Write(b []byte) (int, error) {
	return g.gz.Write(b)
}

func (g *gzipResponseWriter) Flush() {
	_ = g.gz.Flush()
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *Server) gzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/events" || !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") || strings.Contains(r.URL.Path, "/download") || strings.HasPrefix(r.URL.Path, "/api/admin/backups/") {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Add("Vary", "Accept-Encoding")
		gz := gzip.NewWriter(w)
		defer gz.Close()
		next.ServeHTTP(&gzipResponseWriter{ResponseWriter: w, gz: gz}, r)
	})
}

func (s *Server) rateLimit(next http.HandlerFunc, limit int, window time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := clientIP(r, s.cfg.TrustProxy) + ":" + r.URL.Path
		now := time.Now()
		s.rlMu.Lock()
		b, ok := s.rlBuckets[key]
		if !ok || now.After(b.resetAt) {
			b = &rateBucket{count: 0, resetAt: now.Add(window)}
			s.rlBuckets[key] = b
		}
		b.count++
		exceeded := b.count > limit
		s.rlMu.Unlock()
		if exceeded {
			writeError(w, http.StatusTooManyRequests, "请求过于频繁，请稍后再试")
			return
		}
		next(w, r)
	}
}

// --- SSE Streaming ---

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "不支持实时流推送")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch := s.monitor.Subscribe()
	defer s.monitor.Unsubscribe(ch)

	// Send initial controller health immediately.
	if b, err := json.Marshal(monitor.EventMessage{Type: "health", Payload: s.monitor.Health()}); err == nil {
		fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
	}

	heartbeat := time.NewTicker(25 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-heartbeat.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		case msg, ok := <-ch:
			if !ok {
				return
			}
			if b, err := json.Marshal(msg); err == nil {
				fmt.Fprintf(w, "data: %s\n\n", b)
				flusher.Flush()
			}
		}
	}
}

// --- Helpers ---

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"version":    s.version,
		"controller": s.monitor.Health(),
	})
}

func (s *Server) handlePublicBootstrap(w http.ResponseWriter, r *http.Request) {
	var userCount int
	_ = s.store.DB.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&userCount)

	var siteName, welcomeTitle, welcomeBody string
	var enableReg, welcomeOn int
	_ = s.store.DB.QueryRow(`
		SELECT site_name, enable_registration, welcome_message_enabled, welcome_message_title, welcome_message_body
		FROM global_settings WHERE id = 1
	`).Scan(&siteName, &enableReg, &welcomeOn, &welcomeTitle, &welcomeBody)

	var oidcEnabled int
	var oidcName string
	_ = s.store.DB.QueryRow(`SELECT enabled, provider_name FROM oidc_settings WHERE id = 1`).Scan(&oidcEnabled, &oidcName)

	writeJSON(w, http.StatusOK, map[string]any{
		"needsSetup":            userCount == 0,
		"siteName":              siteName,
		"enableRegistration":    enableReg == 1,
		"welcomeMessageEnabled": welcomeOn == 1,
		"welcomeMessageTitle":   welcomeTitle,
		"welcomeMessageBody":    welcomeBody,
		"oidcEnabled":           oidcEnabled == 1,
		"oidcProviderName":      oidcName,
		"version":               s.version,
	})
}

func (s *Server) logAudit(r *http.Request, actor *auth.User, orgID, nwid, action, target string, detail map[string]any) {
	var actorID any
	actorName := "系统"
	if actor != nil {
		actorID = actor.ID
		actorName = actor.Name
	}
	var orgArg any
	if orgID != "" {
		orgArg = orgID
	}
	detJSON := "{}"
	if detail != nil {
		if b, err := json.Marshal(detail); err == nil {
			detJSON = string(b)
		}
	}
	ip := ""
	if r != nil {
		ip = clientIP(r, s.cfg.TrustProxy)
	}
	_, _ = s.store.DB.Exec(`
		INSERT INTO audit_logs (actor_id, actor_name, organization_id, nwid, action, target, detail_json, ip_address, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, actorID, actorName, orgArg, nwid, action, target, detJSON, ip, time.Now().UTC().Format(time.RFC3339Nano))
}

func (s *Server) loadMailConfig() (mail.Config, string, bool) {
	var cfg mail.Config
	var siteName, encPass string
	var useAuth, notifyNew int
	err := s.store.DB.QueryRow(`
		SELECT site_name, smtp_host, smtp_port, smtp_encryption, smtp_use_auth,
		       smtp_username, smtp_password, smtp_from_email, smtp_from_name, notify_new_member
		FROM global_settings WHERE id = 1
	`).Scan(&siteName, &cfg.Host, &cfg.Port, &cfg.Encryption, &useAuth,
		&cfg.Username, &encPass, &cfg.FromEmail, &cfg.FromName, &notifyNew)
	if err != nil {
		return cfg, "ZTONET", false
	}
	cfg.UseAuth = useAuth == 1
	if dec, err := s.box.Decrypt(encPass); err == nil {
		cfg.Password = dec
	}
	return cfg, siteName, notifyNew == 1
}

func (s *Server) loadMailTemplateContent(key string) (mail.TemplateContent, bool) {
	def, ok := mail.DefaultTemplate(key)
	if !ok {
		return mail.TemplateContent{}, false
	}
	content := mail.TemplateContent{
		Subject:    def.Subject,
		Title:      def.Title,
		BodyHTML:   def.BodyHTML,
		ActionText: def.ActionText,
	}
	var subj, title, body, act string
	if err := s.store.DB.QueryRow(`
		SELECT subject, title, body_html, action_text FROM mail_templates WHERE template_key = ?
	`, key).Scan(&subj, &title, &body, &act); err == nil {
		content.Subject = subj
		content.Title = title
		content.BodyHTML = body
		content.ActionText = act
	}
	return content, true
}

func (s *Server) renderMailTemplate(key, siteName string, vars map[string]string, actionURL string) (string, string) {
	content, ok := s.loadMailTemplateContent(key)
	if !ok {
		return fmt.Sprintf("[%s] 系统通知", siteName), mail.RenderTemplate(siteName, "系统通知", "", "", actionURL)
	}
	return mail.RenderEmailTemplate(content, siteName, vars, actionURL)
}

func (s *Server) handleMonitorNotification(eventType, nwid, nodeID string, detail map[string]any) {
	if eventType != "MEMBER_JOINED" {
		return
	}
	mcfg, siteName, notifyNew := s.loadMailConfig()
	if !notifyNew || mcfg.Host == "" {
		return
	}
	// Notify network author (or SuperAdmin if unassigned).
	var netName string
	var email sql.NullString
	_ = s.store.DB.QueryRow(`
		SELECT n.name, COALESCE(u.email, (SELECT email FROM users WHERE role = 'SUPER_ADMIN' LIMIT 1))
		FROM networks n
		LEFT JOIN users u ON u.id = n.author_id
		WHERE n.nwid = ?
	`, nwid).Scan(&netName, &email)
	if !email.Valid || email.String == "" {
		return
	}
	authLabel := "未授权"
	if v, ok := detail["authorized"].(bool); ok && v {
		authLabel = "已授权"
	}
	physAddr := fmt.Sprintf("%v", detail["physicalAddress"])
	if physAddr == "<nil>" || physAddr == "" {
		physAddr = "-"
	}
	subj, html := s.renderMailTemplate(mail.TplNewMemberJoined, siteName, map[string]string{
		"siteName":        siteName,
		"networkName":     netName,
		"nwid":            nwid,
		"nodeId":          nodeID,
		"physicalAddress": physAddr,
		"authorized":      authLabel,
	}, s.cfg.BaseURL)
	if err := mail.SendHTML(mcfg, email.String, subj, html); err != nil {
		log.Printf("[mail] 发送新设备通知失败: %v", err)
	}
}

func (s *Server) requestOrigin(r *http.Request) string {
	if s.cfg.BaseURL != "" {
		return s.cfg.BaseURL
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	secure := s.cfg.SecureCookie || r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
		MaxAge:   s.cfg.SessionTTLHours * 3600,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<20))
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	return nil
}

func clientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			if p := strings.TrimSpace(strings.Split(xff, ",")[0]); p != "" {
				return p
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
