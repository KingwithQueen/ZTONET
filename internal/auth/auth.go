// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// Package auth implements ZTONET's strict RBAC hierarchy (unique SUPER_ADMIN >
// ADMIN > USER > READ_ONLY), organization permissions, session/API-token auth,
// and pure-Go OIDC/SSO Authorization Code flow.
package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/KingwithQueen/ZTONET/internal/crypto"
	"github.com/KingwithQueen/ZTONET/internal/db"
)

const (
	RoleSuperAdmin = "SUPER_ADMIN"
	RoleAdmin      = "ADMIN"
	RoleUser       = "USER"
	RoleReadOnly   = "READ_ONLY"

	OrgRoleOwner    = "OWNER"
	OrgRoleAdmin    = "ADMIN"
	OrgRoleUser     = "USER"
	OrgRoleReadOnly = "READ_ONLY"
)

const (
	AdminScopeAll      = "ALL"
	AdminScopeSelected = "SELECTED"
)

// User represents an authenticated ZTONET account.
type User struct {
	ID                string  `json:"id"`
	Username          string  `json:"username"`
	Name              string  `json:"name"`
	Email             string  `json:"email"`
	Role              string  `json:"role"`
	AdminNetworkScope string  `json:"adminNetworkScope"`
	IsActive          bool    `json:"isActive"`
	EmailVerified     bool    `json:"emailVerified"`
	UserGroupID       *int64  `json:"userGroupId"`
	ExpiresAt         *string `json:"expiresAt"`
	TwoFactorEnabled  bool    `json:"twoFactorEnabled"`
	OIDCProvider      string  `json:"oidcProvider,omitempty"`
	LastLoginAt       *string `json:"lastLoginAt"`
	UILayout          string  `json:"uiLayout"`
	UITheme           string  `json:"uiTheme"`
	OptionsJSON       string  `json:"-"`
	CreatedAt         string  `json:"createdAt"`
}

func (u *User) IsSuperAdmin() bool { return u != nil && u.Role == RoleSuperAdmin }
func (u *User) IsAdminOrAbove() bool {
	return u != nil && (u.Role == RoleSuperAdmin || u.Role == RoleAdmin)
}
func (u *User) IsReadOnly() bool { return u != nil && u.Role == RoleReadOnly }

// HasGlobalNetworkScope returns true for SUPER_ADMIN and ADMIN accounts with ALL network scope.
func (u *User) HasGlobalNetworkScope() bool {
	if u == nil {
		return false
	}
	if u.Role == RoleSuperAdmin {
		return true
	}
	return u.Role == RoleAdmin && u.AdminNetworkScope != AdminScopeSelected
}

// IsScopedAdmin returns true for ADMIN accounts restricted to designated virtual networks.
func (u *User) IsScopedAdmin() bool {
	return u != nil && u.Role == RoleAdmin && u.AdminNetworkScope == AdminScopeSelected
}

// CanManageTargetUser enforces the unique SuperAdmin hierarchy:
//   - SUPER_ADMIN can manage ADMIN, USER, READ_ONLY (never delete self).
//   - ADMIN can ONLY manage USER and READ_ONLY (never SUPER_ADMIN or other ADMINs).
//   - USER / READ_ONLY cannot manage other users.
func CanManageTargetUser(actor *User, targetRole string, isSelf bool) bool {
	if actor == nil || isSelf {
		return false
	}
	if actor.IsSuperAdmin() {
		return targetRole != RoleSuperAdmin
	}
	if actor.Role == RoleAdmin {
		return targetRole == RoleUser || targetRole == RoleReadOnly
	}
	return false
}

// CanChangeRoleTo enforces that ONLY SUPER_ADMIN can assign or revoke ADMIN role.
// SUPER_ADMIN transfer has its own dedicated atomic endpoint.
func CanChangeRoleTo(actor *User, currentTargetRole, newRole string) bool {
	if actor == nil {
		return false
	}
	if newRole == RoleSuperAdmin || currentTargetRole == RoleSuperAdmin {
		return false
	}
	if actor.IsSuperAdmin() {
		return newRole == RoleAdmin || newRole == RoleUser || newRole == RoleReadOnly
	}
	// Regular ADMIN may only switch between USER and READ_ONLY for non-admin accounts.
	if actor.Role == RoleAdmin {
		return (currentTargetRole == RoleUser || currentTargetRole == RoleReadOnly) &&
			(newRole == RoleUser || newRole == RoleReadOnly)
	}
	return false
}

// NetworkAccess describes a user's resolved permission level on a specific network.
type NetworkAccess struct {
	CanRead  bool
	CanWrite bool
	CanAdmin bool
	OrgID    string
	AuthorID string
}

// CheckNetworkAccess verifies whether actor can read, modify, or administer nwid.
func CheckNetworkAccess(ctx context.Context, store *db.Store, actor *User, nwid string) (*NetworkAccess, error) {
	if actor == nil {
		return &NetworkAccess{}, nil
	}
	var authorID, orgID sql.NullString
	err := store.DB.QueryRowContext(ctx, `SELECT author_id, organization_id FROM networks WHERE nwid = ?`, nwid).Scan(&authorID, &orgID)
	if err != nil {
		return nil, err
	}
	acc := &NetworkAccess{
		AuthorID: authorID.String,
		OrgID:    orgID.String,
	}

	// SuperAdmin and global-scope Admin have full platform oversight.
	if actor.HasGlobalNetworkScope() {
		acc.CanRead = true
		acc.CanWrite = true
		acc.CanAdmin = true
		return acc, nil
	}

	// Scoped Admin has full admin rights on explicitly assigned virtual networks.
	if actor.IsScopedAdmin() {
		var assigned int
		if err := store.DB.QueryRowContext(ctx,
			`SELECT 1 FROM admin_managed_networks WHERE user_id = ? AND nwid = ?`,
			actor.ID, nwid,
		).Scan(&assigned); err == nil && assigned == 1 {
			acc.CanRead = true
			acc.CanWrite = true
			acc.CanAdmin = true
			return acc, nil
		}
	}

	// Organization network
	if orgID.Valid && orgID.String != "" {
		var orgRole string
		err := store.DB.QueryRowContext(ctx,
			`SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?`,
			orgID.String, actor.ID,
		).Scan(&orgRole)
		if err != nil {
			return acc, nil
		}
		acc.CanRead = true
		if actor.IsReadOnly() {
			return acc, nil
		}
		switch orgRole {
		case OrgRoleOwner, OrgRoleAdmin:
			acc.CanWrite = true
			acc.CanAdmin = true
		case OrgRoleUser:
			acc.CanWrite = true
		}
		return acc, nil
	}

	// Personal network
	if authorID.Valid && authorID.String == actor.ID {
		acc.CanRead = true
		if !actor.IsReadOnly() {
			acc.CanWrite = true
			acc.CanAdmin = true
		}
	}
	return acc, nil
}

// GetUserByID fetches a user record by ID.
func GetUserByID(ctx context.Context, store *db.Store, id string) (*User, error) {
	return scanUser(store.DB.QueryRowContext(ctx, `
		SELECT id, username, name, email, role, admin_network_scope, is_active, email_verified,
		       user_group_id, expires_at, two_factor_enabled, oidc_provider,
		       last_login_at, ui_layout, ui_theme, options_json, created_at
		FROM users WHERE id = ?
	`, id))
}

func scanUser(row *sql.Row) (*User, error) {
	var u User
	var activeInt, verifiedInt, tfaInt int
	var grpID sql.NullInt64
	var exp, lastLogin sql.NullString
	err := row.Scan(
		&u.ID, &u.Username, &u.Name, &u.Email, &u.Role, &u.AdminNetworkScope,
		&activeInt, &verifiedInt, &grpID, &exp, &tfaInt,
		&u.OIDCProvider, &lastLogin, &u.UILayout, &u.UITheme, &u.OptionsJSON, &u.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	if u.AdminNetworkScope != AdminScopeSelected {
		u.AdminNetworkScope = AdminScopeAll
	}
	u.IsActive = activeInt == 1
	u.EmailVerified = verifiedInt == 1
	u.TwoFactorEnabled = tfaInt == 1
	if grpID.Valid {
		v := grpID.Int64
		u.UserGroupID = &v
	}
	if exp.Valid && exp.String != "" {
		v := exp.String
		u.ExpiresAt = &v
	}
	if lastLogin.Valid && lastLogin.String != "" {
		v := lastLogin.String
		u.LastLoginAt = &v
	}
	return &u, nil
}

// CreateSession issues a new opaque random session token stored as SHA-256 hash.
func CreateSession(ctx context.Context, store *db.Store, userID, ip, ua string, ttl time.Duration) (string, error) {
	rawToken, err := crypto.RandomBase64URL(32)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)
	_, err = store.DB.ExecContext(ctx, `
		INSERT INTO sessions (token_hash, user_id, ip_address, user_agent, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, crypto.SHA256Hex(rawToken), userID, ip, ua, exp.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	if err != nil {
		return "", err
	}
	_, _ = store.DB.ExecContext(ctx, `UPDATE users SET last_login_at = ?, failed_login_attempts = 0, locked_until = NULL WHERE id = ?`,
		now.Format(time.RFC3339), userID)
	return rawToken, nil
}

// ValidateSession looks up an active user from an opaque session token.
func ValidateSession(ctx context.Context, store *db.Store, rawToken string) (*User, error) {
	if rawToken == "" {
		return nil, errors.New("empty token")
	}
	var userID, expStr string
	err := store.DB.QueryRowContext(ctx, `SELECT user_id, expires_at FROM sessions WHERE token_hash = ?`,
		crypto.SHA256Hex(rawToken)).Scan(&userID, &expStr)
	if err != nil {
		return nil, err
	}
	exp, err := time.Parse(time.RFC3339Nano, expStr)
	if err != nil || time.Now().UTC().After(exp) {
		_, _ = store.DB.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, crypto.SHA256Hex(rawToken))
		return nil, errors.New("session expired")
	}
	u, err := GetUserByID(ctx, store, userID)
	if err != nil || !u.IsActive {
		return nil, errors.New("user inactive")
	}
	return u, nil
}

// ValidateAPIToken authenticates an API token from Bearer / X-API-Key headers.
func ValidateAPIToken(ctx context.Context, store *db.Store, rawToken string) (*User, []string, error) {
	if rawToken == "" {
		return nil, nil, errors.New("missing token")
	}
	var id, userID, scopesJSON string
	var active int
	var expStr sql.NullString
	err := store.DB.QueryRowContext(ctx, `
		SELECT id, user_id, scopes_json, is_active, expires_at
		FROM api_tokens WHERE token_hash = ?
	`, crypto.SHA256Hex(rawToken)).Scan(&id, &userID, &scopesJSON, &active, &expStr)
	if err != nil || active != 1 {
		return nil, nil, errors.New("invalid api token")
	}
	if expStr.Valid && expStr.String != "" {
		if exp, perr := time.Parse(time.RFC3339, expStr.String); perr == nil && time.Now().UTC().After(exp) {
			return nil, nil, errors.New("api token expired")
		}
	}
	u, err := GetUserByID(ctx, store, userID)
	if err != nil || !u.IsActive {
		return nil, nil, errors.New("user inactive")
	}
	var scopes []string
	_ = json.Unmarshal([]byte(scopesJSON), &scopes)
	_, _ = store.DB.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, time.Now().UTC().Format(time.RFC3339), id)
	return u, scopes, nil
}

// OIDCDiscovery holds standard OpenID Connect provider endpoints.
type OIDCDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
}

// OIDCUserInfo holds user attributes fetched from the OIDC provider.
type OIDCUserInfo struct {
	Subject           string `json:"sub"`
	Email             string `json:"email"`
	Name              string `json:"name"`
	PreferredUsername string `json:"preferred_username"`
}

// DiscoverOIDC fetches <issuer>/.well-known/openid-configuration.
func DiscoverOIDC(ctx context.Context, issuerURL string) (*OIDCDiscovery, error) {
	issuer := strings.TrimRight(strings.TrimSpace(issuerURL), "/")
	if issuer == "" {
		return nil, errors.New("未配置 OIDC Issuer URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("获取 OIDC 元数据失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("OIDC 发现端点返回 HTTP %d", resp.StatusCode)
	}
	var doc OIDCDiscovery
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return nil, err
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" {
		return nil, errors.New("OIDC 发现文档缺少必要端点")
	}
	return &doc, nil
}

// ExchangeOIDCCode exchanges an authorization code for an access token and fetches UserInfo.
func ExchangeOIDCCode(ctx context.Context, disc *OIDCDiscovery, clientID, clientSecret, redirectURI, code string) (*OIDCUserInfo, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, disc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("OIDC Token 交换失败: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("OIDC Token 接口返回 HTTP %d: %s", resp.StatusCode, string(body))
	}
	var tokenResp struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil || tokenResp.AccessToken == "" {
		return nil, errors.New("OIDC 响应中缺少 access_token")
	}

	if disc.UserinfoEndpoint == "" {
		return nil, errors.New("OIDC 提供商未配置 userinfo_endpoint")
	}
	uiReq, err := http.NewRequestWithContext(ctx, http.MethodGet, disc.UserinfoEndpoint, nil)
	if err != nil {
		return nil, err
	}
	uiReq.Header.Set("Authorization", "Bearer "+tokenResp.AccessToken)
	uiReq.Header.Set("Accept", "application/json")

	uiResp, err := client.Do(uiReq)
	if err != nil {
		return nil, fmt.Errorf("获取 OIDC 用户信息失败: %w", err)
	}
	defer uiResp.Body.Close()
	if uiResp.StatusCode >= 400 {
		return nil, fmt.Errorf("OIDC UserInfo 返回 HTTP %d", uiResp.StatusCode)
	}
	var ui OIDCUserInfo
	if err := json.NewDecoder(io.LimitReader(uiResp.Body, 1<<20)).Decode(&ui); err != nil {
		return nil, err
	}
	if ui.Subject == "" {
		return nil, errors.New("OIDC UserInfo 缺少 sub 标识")
	}
	return &ui, nil
}
