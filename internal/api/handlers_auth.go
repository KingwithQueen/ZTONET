// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/KingwithQueen/ZTONET/internal/auth"
	"github.com/KingwithQueen/ZTONET/internal/crypto"
	"github.com/KingwithQueen/ZTONET/internal/mail"
)

// handleSetupSuperAdmin initializes the single unique SUPER_ADMIN account when no users exist.
func (s *Server) handleSetupSuperAdmin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Name     string `json:"name"`
		Email    string `json:"email"`
		Password string `json:"password"`
		SiteName string `json:"siteName"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	req.Name = strings.TrimSpace(req.Name)
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	if req.Username == "" || req.Email == "" || len(req.Password) < 8 {
		writeError(w, http.StatusBadRequest, "请填写用户名、邮箱且密码不少于 8 位")
		return
	}
	if req.Name == "" {
		req.Name = req.Username
	}

	var count int
	if err := s.store.DB.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&count); err != nil || count > 0 {
		writeError(w, http.StatusConflict, "系统已完成初始化，超级管理员已存在")
		return
	}

	hash, err := crypto.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	uid, _ := crypto.RandomHex(12)
	now := time.Now().UTC().Format(time.RFC3339Nano)

	_, err = s.store.DB.Exec(`
		INSERT INTO users (id, username, name, email, password_hash, role, is_active, email_verified, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, 1, 1, ?, ?)
	`, uid, req.Username, req.Name, req.Email, hash, auth.RoleSuperAdmin, now, now)
	if err != nil {
		writeError(w, http.StatusConflict, "初始化失败（超级管理员已存在或用户名/邮箱冲突）")
		return
	}

	if strings.TrimSpace(req.SiteName) != "" {
		_, _ = s.store.DB.Exec(`UPDATE global_settings SET site_name = ?, updated_at = ? WHERE id = 1`, strings.TrimSpace(req.SiteName), now)
	}

	tok, err := auth.CreateSession(r.Context(), s.store, uid, clientIP(r, s.cfg.TrustProxy), r.UserAgent(), time.Duration(s.cfg.SessionTTLHours)*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "创建会话失败")
		return
	}
	s.setSessionCookie(w, r, tok)
	u, _ := auth.GetUserByID(r.Context(), s.store, uid)
	s.logAudit(r, u, "", "", "SYSTEM_SETUP", req.Username, map[string]any{"role": auth.RoleSuperAdmin})

	writeJSON(w, http.StatusCreated, map[string]any{"user": u})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Identifier string `json:"identifier"` // username or email
		Password   string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	ident := strings.TrimSpace(req.Identifier)
	if ident == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "请输入用户名/邮箱与密码")
		return
	}

	var uid, pwHash string
	var activeInt, tfaInt, failed int
	var lockedUntil sql.NullString
	err := s.store.DB.QueryRow(`
		SELECT id, password_hash, is_active, two_factor_enabled, failed_login_attempts, locked_until
		FROM users
		WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?)
	`, ident, ident).Scan(&uid, &pwHash, &activeInt, &tfaInt, &failed, &lockedUntil)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}
	if activeInt != 1 {
		writeError(w, http.StatusForbidden, "账号已被停用，请联系管理员")
		return
	}
	if lockedUntil.Valid && lockedUntil.String != "" {
		if t, perr := time.Parse(time.RFC3339, lockedUntil.String); perr == nil && time.Now().UTC().Before(t) {
			writeError(w, http.StatusTooManyRequests, "密码错误次数过多，账号已临时锁定，请稍后重试")
			return
		}
	}

	if !crypto.VerifyPassword(req.Password, pwHash) {
		failed++
		var lockVal any
		if failed >= 5 {
			lockVal = time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339)
		}
		_, _ = s.store.DB.Exec(`UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE id = ?`, failed, lockVal, uid)
		writeError(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}

	// If 2FA is enabled, return a short-lived challenge token instead of issuing a session yet.
	if tfaInt == 1 {
		chTok, _ := crypto.RandomBase64URL(24)
		now := time.Now().UTC()
		_, _ = s.store.DB.Exec(`INSERT INTO mfa_challenges (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)`,
			crypto.SHA256Hex(chTok), uid, now.Add(5*time.Minute).Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
		writeJSON(w, http.StatusOK, map[string]any{
			"requires2FA": true,
			"challenge":   chTok,
		})
		return
	}

	tok, err := auth.CreateSession(r.Context(), s.store, uid, clientIP(r, s.cfg.TrustProxy), r.UserAgent(), time.Duration(s.cfg.SessionTTLHours)*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "创建会话失败")
		return
	}
	s.setSessionCookie(w, r, tok)
	u, _ := auth.GetUserByID(r.Context(), s.store, uid)
	s.logAudit(r, u, "", "", "USER_LOGIN", u.Username, nil)
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Server) handleLogin2FA(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenge string `json:"challenge"`
		Code      string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数错误")
		return
	}
	chHash := crypto.SHA256Hex(req.Challenge)
	var uid, expStr string
	if err := s.store.DB.QueryRow(`SELECT user_id, expires_at FROM mfa_challenges WHERE token_hash = ?`, chHash).Scan(&uid, &expStr); err != nil {
		writeError(w, http.StatusUnauthorized, "二次验证会话无效或已过期，请重新登录")
		return
	}
	exp, err := time.Parse(time.RFC3339Nano, expStr)
	if err != nil || time.Now().UTC().After(exp) {
		_, _ = s.store.DB.Exec(`DELETE FROM mfa_challenges WHERE token_hash = ?`, chHash)
		writeError(w, http.StatusUnauthorized, "二次验证已超时，请重新登录")
		return
	}

	var encSecret, recJSON string
	if err := s.store.DB.QueryRow(`SELECT two_factor_secret, two_factor_recovery_codes FROM users WHERE id = ?`, uid).Scan(&encSecret, &recJSON); err != nil {
		writeError(w, http.StatusUnauthorized, "验证失败")
		return
	}
	secret, err := s.box.Decrypt(encSecret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "密钥解析失败")
		return
	}

	verified := crypto.VerifyTOTP(secret, req.Code, time.Now().UTC())
	if !verified {
		// Try single-use recovery codes
		var codes []string
		_ = json.Unmarshal([]byte(recJSON), &codes)
		codeClean := strings.ToUpper(strings.TrimSpace(req.Code))
		for i, h := range codes {
			if crypto.VerifyPassword(codeClean, h) {
				verified = true
				codes = append(codes[:i], codes[i+1:]...)
				b, _ := json.Marshal(codes)
				_, _ = s.store.DB.Exec(`UPDATE users SET two_factor_recovery_codes = ? WHERE id = ?`, string(b), uid)
				break
			}
		}
	}
	if !verified {
		writeError(w, http.StatusUnauthorized, "验证码或恢复码无效")
		return
	}

	_, _ = s.store.DB.Exec(`DELETE FROM mfa_challenges WHERE token_hash = ?`, chHash)
	tok, err := auth.CreateSession(r.Context(), s.store, uid, clientIP(r, s.cfg.TrustProxy), r.UserAgent(), time.Duration(s.cfg.SessionTTLHours)*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "创建会话失败")
		return
	}
	s.setSessionCookie(w, r, tok)
	u, _ := auth.GetUserByID(r.Context(), s.store, uid)
	s.logAudit(r, u, "", "", "USER_LOGIN_2FA", u.Username, nil)
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		_, _ = s.store.DB.Exec(`DELETE FROM sessions WHERE token_hash = ?`, crypto.SHA256Hex(c.Value))
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleValidateInvite(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimSpace(r.PathValue("token"))
	var email, role, orgRole, expStr string
	var maxUses, used int
	var orgID sql.NullString
	err := s.store.DB.QueryRow(`
		SELECT email, role, organization_id, org_role, max_uses, used_count, expires_at
		FROM invitations WHERE token = ?
	`, tok).Scan(&email, &role, &orgID, &orgRole, &maxUses, &used, &expStr)
	if err != nil {
		writeError(w, http.StatusNotFound, "邀请链接无效")
		return
	}
	exp, err := time.Parse(time.RFC3339, expStr)
	if err != nil || time.Now().UTC().After(exp) || used >= maxUses {
		writeError(w, http.StatusGone, "邀请链接已过期或已用完")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"valid":          true,
		"email":          email,
		"role":           role,
		"organizationId": orgID.String,
		"expiresAt":      expStr,
	})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username    string `json:"username"`
		Name        string `json:"name"`
		Email       string `json:"email"`
		Password    string `json:"password"`
		InviteToken string `json:"inviteToken"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	req.Name = strings.TrimSpace(req.Name)
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	if req.Username == "" || req.Email == "" || len(req.Password) < 6 {
		writeError(w, http.StatusBadRequest, "请填写用户名、邮箱及至少 6 位密码")
		return
	}
	if req.Name == "" {
		req.Name = req.Username
	}

	var enableReg int
	_ = s.store.DB.QueryRow(`SELECT enable_registration FROM global_settings WHERE id = 1`).Scan(&enableReg)

	role := auth.RoleUser
	var grpID sql.NullInt64
	var orgID sql.NullString
	orgRole := auth.OrgRoleUser
	var inviteID int64

	if req.InviteToken != "" {
		var invEmail, invRole, invOrgRole, expStr string
		var maxUses, used int
		err := s.store.DB.QueryRow(`
			SELECT id, email, role, user_group_id, organization_id, org_role, max_uses, used_count, expires_at
			FROM invitations WHERE token = ?
		`, req.InviteToken).Scan(&inviteID, &invEmail, &invRole, &grpID, &orgID, &invOrgRole, &maxUses, &used, &expStr)
		if err != nil {
			writeError(w, http.StatusBadRequest, "邀请码无效")
			return
		}
		exp, perr := time.Parse(time.RFC3339, expStr)
		if perr != nil || time.Now().UTC().After(exp) || used >= maxUses {
			writeError(w, http.StatusBadRequest, "邀请码已过期或达到使用上限")
			return
		}
		if invEmail != "" && !strings.EqualFold(invEmail, req.Email) {
			writeError(w, http.StatusBadRequest, "该邀请码仅限指定邮箱使用")
			return
		}
		// Never allow invite to grant ADMIN or SUPER_ADMIN!
		if invRole == auth.RoleReadOnly {
			role = auth.RoleReadOnly
		}
		if invOrgRole != "" {
			orgRole = invOrgRole
		}
	} else if enableReg != 1 {
		writeError(w, http.StatusForbidden, "当前系统已关闭公开注册，请联系管理员获取邀请链接")
		return
	}
	if !grpID.Valid {
		// Assign default user group when none was specified by an invitation.
		_ = s.store.DB.QueryRow(`SELECT id FROM user_groups WHERE is_default = 1 LIMIT 1`).Scan(&grpID)
	}

	hash, err := crypto.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	uid, _ := crypto.RandomHex(12)
	now := time.Now().UTC().Format(time.RFC3339Nano)

	var grpArg any
	if grpID.Valid {
		grpArg = grpID.Int64
	}
	_, err = s.store.DB.Exec(`
		INSERT INTO users (id, username, name, email, password_hash, role, is_active, user_group_id, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
	`, uid, req.Username, req.Name, req.Email, hash, role, grpArg, now, now)
	if err != nil {
		writeError(w, http.StatusConflict, "用户名或邮箱已被占用")
		return
	}

	if inviteID > 0 {
		_, _ = s.store.DB.Exec(`UPDATE invitations SET used_count = used_count + 1 WHERE id = ?`, inviteID)
		if orgID.Valid && orgID.String != "" {
			_, _ = s.store.DB.Exec(`INSERT OR IGNORE INTO organization_members (organization_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)`,
				orgID.String, uid, orgRole, now)
		}
	}

	tok, err := auth.CreateSession(r.Context(), s.store, uid, clientIP(r, s.cfg.TrustProxy), r.UserAgent(), time.Duration(s.cfg.SessionTTLHours)*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "创建会话失败")
		return
	}
	s.setSessionCookie(w, r, tok)
	u, _ := auth.GetUserByID(r.Context(), s.store, uid)
	s.logAudit(r, u, orgID.String, "", "USER_REGISTER", u.Username, nil)
	writeJSON(w, http.StatusCreated, map[string]any{"user": u})
}

func (s *Server) handleForgotPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数错误")
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	mcfg, siteName, _ := s.loadMailConfig()
	if mcfg.Host == "" {
		writeError(w, http.StatusServiceUnavailable, "系统未配置 SMTP 邮件服务，请联系管理员重置密码")
		return
	}

	var uid, name string
	if err := s.store.DB.QueryRow(`SELECT id, name FROM users WHERE LOWER(email) = ? AND is_active = 1`, email).Scan(&uid, &name); err == nil {
		rawTok, _ := crypto.RandomBase64URL(24)
		now := time.Now().UTC()
		_, _ = s.store.DB.Exec(`INSERT INTO password_resets (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)`,
			crypto.SHA256Hex(rawTok), uid, now.Add(30*time.Minute).Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))

		resetURL := fmt.Sprintf("%s/reset-password?token=%s", s.requestOrigin(r), url.QueryEscape(rawTok))
		subj, html := s.renderMailTemplate(mail.TplPasswordReset, siteName, map[string]string{
			"siteName":      siteName,
			"userName":      name,
			"expireMinutes": "30",
		}, resetURL)
		go func() {
			_ = mail.SendHTML(mcfg, email, subj, html)
		}()
	}
	// Always return 200 to prevent email enumeration.
	writeJSON(w, http.StatusOK, map[string]any{"message": "若该邮箱已注册，密码重置邮件已发送，请查收邮箱"})
}

func (s *Server) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token       string `json:"token"`
		NewPassword string `json:"newPassword"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数错误")
		return
	}
	if len(req.NewPassword) < 6 {
		writeError(w, http.StatusBadRequest, "新密码长度不能少于 6 位")
		return
	}
	th := crypto.SHA256Hex(req.Token)
	var uid, expStr string
	var used int
	if err := s.store.DB.QueryRow(`SELECT user_id, expires_at, used FROM password_resets WHERE token_hash = ?`, th).Scan(&uid, &expStr, &used); err != nil {
		writeError(w, http.StatusBadRequest, "重置链接无效")
		return
	}
	exp, err := time.Parse(time.RFC3339Nano, expStr)
	if err != nil || used == 1 || time.Now().UTC().After(exp) {
		writeError(w, http.StatusBadRequest, "重置链接已失效或已使用")
		return
	}
	hash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, _ = s.store.DB.Exec(`UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?`, hash, now, uid)
	_, _ = s.store.DB.Exec(`UPDATE password_resets SET used = 1 WHERE token_hash = ?`, th)
	_, _ = s.store.DB.Exec(`DELETE FROM sessions WHERE user_id = ?`, uid)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "密码已重置，请使用新密码登录"})
}

// --- OIDC / SSO ---

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	var enabled int
	var issuer, clientID, redirectURL, scopes string
	if err := s.store.DB.QueryRow(`SELECT enabled, issuer_url, client_id, redirect_url, scopes FROM oidc_settings WHERE id = 1`).Scan(&enabled, &issuer, &clientID, &redirectURL, &scopes); err != nil || enabled != 1 {
		writeError(w, http.StatusBadRequest, "未启用 OIDC 单点登录")
		return
	}
	disc, err := auth.DiscoverOIDC(r.Context(), issuer)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	state, _ := crypto.RandomBase64URL(16)
	s.oidcMu.Lock()
	s.oidcStates[state] = time.Now().Add(10 * time.Minute)
	s.oidcMu.Unlock()

	if redirectURL == "" {
		redirectURL = s.requestOrigin(r) + "/api/auth/oidc/callback"
	}
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURL)
	q.Set("scope", scopes)
	q.Set("state", state)
	http.Redirect(w, r, disc.AuthorizationEndpoint+"?"+q.Encode(), http.StatusFound)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	s.oidcMu.Lock()
	exp, ok := s.oidcStates[state]
	delete(s.oidcStates, state)
	s.oidcMu.Unlock()
	if !ok || time.Now().After(exp) || code == "" {
		http.Redirect(w, r, "/login?error="+url.QueryEscape("SSO 状态校验失败或已过期"), http.StatusFound)
		return
	}

	var enabled, autoReg int
	var providerName, issuer, clientID, encSecret, redirectURL string
	if err := s.store.DB.QueryRow(`
		SELECT enabled, auto_register, provider_name, issuer_url, client_id, client_secret, redirect_url
		FROM oidc_settings WHERE id = 1
	`).Scan(&enabled, &autoReg, &providerName, &issuer, &clientID, &encSecret, &redirectURL); err != nil || enabled != 1 {
		http.Redirect(w, r, "/login?error="+url.QueryEscape("OIDC 未启用"), http.StatusFound)
		return
	}
	clientSecret, _ := s.box.Decrypt(encSecret)
	disc, err := auth.DiscoverOIDC(r.Context(), issuer)
	if err != nil {
		http.Redirect(w, r, "/login?error="+url.QueryEscape(err.Error()), http.StatusFound)
		return
	}
	if redirectURL == "" {
		redirectURL = s.requestOrigin(r) + "/api/auth/oidc/callback"
	}
	ui, err := auth.ExchangeOIDCCode(r.Context(), disc, clientID, clientSecret, redirectURL, code)
	if err != nil {
		http.Redirect(w, r, "/login?error="+url.QueryEscape(err.Error()), http.StatusFound)
		return
	}

	// Match existing user by (oidc_subject) or email
	var uid string
	var active int
	err = s.store.DB.QueryRow(`SELECT id, is_active FROM users WHERE oidc_subject = ? AND oidc_subject != ''`, ui.Subject).Scan(&uid, &active)
	if err != nil && ui.Email != "" {
		err = s.store.DB.QueryRow(`SELECT id, is_active FROM users WHERE LOWER(email) = LOWER(?)`, ui.Email).Scan(&uid, &active)
		if err == nil {
			_, _ = s.store.DB.Exec(`UPDATE users SET oidc_provider = ?, oidc_subject = ? WHERE id = ?`, providerName, ui.Subject, uid)
		}
	}
	if err != nil {
		if autoReg != 1 {
			http.Redirect(w, r, "/login?error="+url.QueryEscape("账号未注册且系统禁止 SSO 自动注册"), http.StatusFound)
			return
		}
		uid, _ = crypto.RandomHex(12)
		uname := ui.PreferredUsername
		if uname == "" {
			uname = strings.Split(ui.Email, "@")[0]
		}
		if uname == "" {
			uname = "sso_" + uid[:8]
		}
		name := ui.Name
		if name == "" {
			name = uname
		}
		email := strings.ToLower(strings.TrimSpace(ui.Email))
		if email == "" {
			email = uname + "@sso.local"
		}
		var grpID sql.NullInt64
		_ = s.store.DB.QueryRow(`SELECT id FROM user_groups WHERE is_default = 1 LIMIT 1`).Scan(&grpID)
		var grpArg any
		if grpID.Valid {
			grpArg = grpID.Int64
		}
		now := time.Now().UTC().Format(time.RFC3339Nano)
		if _, err := s.store.DB.Exec(`
			INSERT INTO users (id, username, name, email, role, is_active, email_verified, user_group_id, oidc_provider, oidc_subject, created_at, updated_at)
			VALUES (?, ?, ?, ?, 'USER', 1, 1, ?, ?, ?, ?, ?)
		`, uid, uname, name, email, grpArg, providerName, ui.Subject, now, now); err != nil {
			// Handle username collision cleanly
			uname = uname + "_" + uid[:4]
			_, err = s.store.DB.Exec(`
				INSERT INTO users (id, username, name, email, role, is_active, email_verified, user_group_id, oidc_provider, oidc_subject, created_at, updated_at)
				VALUES (?, ?, ?, ?, 'USER', 1, 1, ?, ?, ?, ?, ?)
			`, uid, uname, name, email, grpArg, providerName, ui.Subject, now, now)
			if err != nil {
				http.Redirect(w, r, "/login?error="+url.QueryEscape("SSO 创建账号失败"), http.StatusFound)
				return
			}
		}
		active = 1
	}
	if active != 1 {
		http.Redirect(w, r, "/login?error="+url.QueryEscape("该账号已被停用"), http.StatusFound)
		return
	}

	tok, err := auth.CreateSession(r.Context(), s.store, uid, clientIP(r, s.cfg.TrustProxy), r.UserAgent(), time.Duration(s.cfg.SessionTTLHours)*time.Hour)
	if err != nil {
		http.Redirect(w, r, "/login?error="+url.QueryEscape("创建会话失败"), http.StatusFound)
		return
	}
	s.setSessionCookie(w, r, tok)
	http.Redirect(w, r, "/", http.StatusFound)
}

// --- Profile, Preferences, 2FA, API Tokens ---

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	var opts map[string]any
	_ = json.Unmarshal([]byte(u.OptionsJSON), &opts)
	if opts == nil {
		opts = map[string]any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":    u,
		"options": opts,
	})
}

func (s *Server) handleUpdateProfile(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	var req struct {
		Name  string `json:"name"`
		Email string `json:"email"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	name := strings.TrimSpace(req.Name)
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if name == "" || email == "" {
		writeError(w, http.StatusBadRequest, "显示名称和邮箱不能为空")
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := s.store.DB.Exec(`UPDATE users SET name = ?, email = ?, updated_at = ? WHERE id = ?`, name, email, now, u.ID); err != nil {
		writeError(w, http.StatusConflict, "邮箱已被其他账号占用")
		return
	}
	updated, _ := auth.GetUserByID(r.Context(), s.store, u.ID)
	writeJSON(w, http.StatusOK, map[string]any{"user": updated})
}

func (s *Server) handleUpdatePreferences(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	var req struct {
		UILayout string         `json:"uiLayout"` // modern | classic
		UITheme  string         `json:"uiTheme"`  // light | dark | system
		Options  map[string]any `json:"options"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	layout := u.UILayout
	if req.UILayout == "modern" || req.UILayout == "classic" {
		layout = req.UILayout
	}
	theme := u.UITheme
	if req.UITheme == "light" || req.UITheme == "dark" || req.UITheme == "system" {
		theme = req.UITheme
	}
	optsJSON := u.OptionsJSON
	if req.Options != nil {
		if b, err := json.Marshal(req.Options); err == nil {
			optsJSON = string(b)
		}
	}
	_, err := s.store.DB.Exec(`UPDATE users SET ui_layout = ?, ui_theme = ?, options_json = ?, updated_at = ? WHERE id = ?`,
		layout, theme, optsJSON, time.Now().UTC().Format(time.RFC3339Nano), u.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "保存偏好设置失败")
		return
	}
	updated, _ := auth.GetUserByID(r.Context(), s.store, u.ID)
	writeJSON(w, http.StatusOK, map[string]any{"user": updated})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	var req struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	var oldHash string
	_ = s.store.DB.QueryRow(`SELECT password_hash FROM users WHERE id = ?`, u.ID).Scan(&oldHash)
	if oldHash != "" && !crypto.VerifyPassword(req.CurrentPassword, oldHash) {
		writeError(w, http.StatusUnauthorized, "当前密码不正确")
		return
	}
	newHash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	_, _ = s.store.DB.Exec(`UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?`,
		newHash, time.Now().UTC().Format(time.RFC3339Nano), u.ID)
	s.logAudit(r, u, "", "", "PASSWORD_CHANGED", u.Username, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handle2FASetup(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	secret, err := crypto.GenerateTOTPSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成 2FA 密钥失败")
		return
	}
	encSecret, err := s.box.Encrypt(secret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "加密密钥失败")
		return
	}
	// Store pending secret without enabling yet.
	_, _ = s.store.DB.Exec(`UPDATE users SET two_factor_secret = ? WHERE id = ? AND two_factor_enabled = 0`, encSecret, u.ID)

	var siteName string
	_ = s.store.DB.QueryRow(`SELECT site_name FROM global_settings WHERE id = 1`).Scan(&siteName)
	if siteName == "" {
		siteName = "ZTONET"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":     secret,
		"otpauthUrl": crypto.TOTPAuthURL(siteName, u.Email, secret),
	})
}

func (s *Server) handle2FAEnable(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	var encSecret string
	_ = s.store.DB.QueryRow(`SELECT two_factor_secret FROM users WHERE id = ?`, u.ID).Scan(&encSecret)
	secret, err := s.box.Decrypt(encSecret)
	if err != nil || secret == "" {
		writeError(w, http.StatusBadRequest, "请先生成二次验证密钥")
		return
	}
	if !crypto.VerifyTOTP(secret, req.Code, time.Now().UTC()) {
		writeError(w, http.StatusBadRequest, "动态验证码不正确，请确认手机时间已同步")
		return
	}
	plainCodes, hashedCodes, err := crypto.GenerateRecoveryCodes(8)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成恢复码失败")
		return
	}
	b, _ := json.Marshal(hashedCodes)
	_, _ = s.store.DB.Exec(`UPDATE users SET two_factor_enabled = 1, two_factor_recovery_codes = ?, updated_at = ? WHERE id = ?`,
		string(b), time.Now().UTC().Format(time.RFC3339Nano), u.ID)
	s.logAudit(r, u, "", "", "2FA_ENABLED", u.Username, nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"recoveryCodes": plainCodes,
	})
}

func (s *Server) handle2FADisable(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	var pwHash, encSecret string
	_ = s.store.DB.QueryRow(`SELECT password_hash, two_factor_secret FROM users WHERE id = ?`, u.ID).Scan(&pwHash, &encSecret)
	if pwHash != "" && !crypto.VerifyPassword(req.Password, pwHash) {
		writeError(w, http.StatusUnauthorized, "登录密码不正确")
		return
	}
	if req.Code != "" {
		if sec, err := s.box.Decrypt(encSecret); err == nil && !crypto.VerifyTOTP(sec, req.Code, time.Now().UTC()) {
			writeError(w, http.StatusBadRequest, "2FA 验证码不正确")
			return
		}
	}
	_, _ = s.store.DB.Exec(`UPDATE users SET two_factor_enabled = 0, two_factor_secret = '', two_factor_recovery_codes = '[]', updated_at = ? WHERE id = ?`,
		time.Now().UTC().Format(time.RFC3339Nano), u.ID)
	s.logAudit(r, u, "", "", "2FA_DISABLED", u.Username, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListAPITokens(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	rows, err := s.store.DB.Query(`
		SELECT id, name, token_prefix, scopes_json, is_active, last_used_at, expires_at, created_at
		FROM api_tokens WHERE user_id = ? ORDER BY created_at DESC
	`, u.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询 API Token 失败")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, name, prefix, scopesJSON, createdAt string
		var active int
		var lastUsed, exp sql.NullString
		if rows.Scan(&id, &name, &prefix, &scopesJSON, &active, &lastUsed, &exp, &createdAt) == nil {
			var scopes []string
			_ = json.Unmarshal([]byte(scopesJSON), &scopes)
			out = append(out, map[string]any{
				"id":          id,
				"name":        name,
				"tokenPrefix": prefix,
				"scopes":      scopes,
				"isActive":    active == 1,
				"lastUsedAt":  lastUsed.String,
				"expiresAt":   exp.String,
				"createdAt":   createdAt,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": out})
}

func (s *Server) handleCreateAPIToken(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	var req struct {
		Name        string   `json:"name"`
		Scopes      []string `json:"scopes"`
		ExpiresDays int      `json:"expiresDays"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "请输入 Token 名称")
		return
	}
	if len(req.Scopes) == 0 {
		req.Scopes = []string{"PERSONAL"}
	}
	raw, err := crypto.RandomBase64URL(30)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成 Token 失败")
		return
	}
	fullToken := "zto_" + raw
	id, _ := crypto.RandomHex(10)
	scopesBytes, _ := json.Marshal(req.Scopes)
	var expArg any
	if req.ExpiresDays > 0 {
		expArg = time.Now().UTC().AddDate(0, 0, req.ExpiresDays).Format(time.RFC3339)
	}
	_, err = s.store.DB.Exec(`
		INSERT INTO api_tokens (id, user_id, name, token_prefix, token_hash, scopes_json, is_active, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
	`, id, u.ID, name, fullToken[:12]+"...", crypto.SHA256Hex(fullToken), string(scopesBytes), expArg, time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "保存 Token 失败")
		return
	}
	s.logAudit(r, u, "", "", "API_TOKEN_CREATED", name, nil)
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":    id,
		"name":  name,
		"token": fullToken, // Only returned once at creation!
	})
}

func (s *Server) handleDeleteAPIToken(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	id := r.PathValue("id")
	res, err := s.store.DB.Exec(`DELETE FROM api_tokens WHERE id = ? AND user_id = ?`, id, u.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "删除失败")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeError(w, http.StatusNotFound, "Token 不存在")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
