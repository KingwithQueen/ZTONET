// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package api

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/KingwithQueen/ZTONET/internal/auth"
	"github.com/KingwithQueen/ZTONET/internal/backup"
	"github.com/KingwithQueen/ZTONET/internal/crypto"
	"github.com/KingwithQueen/ZTONET/internal/mail"
	"github.com/KingwithQueen/ZTONET/internal/migrate"
	"github.com/KingwithQueen/ZTONET/internal/world"
)

// --- Users & Strict SuperAdmin / Admin Hierarchy ---

func (s *Server) handleAdminListUsers(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.DB.Query(`
		SELECT u.id, u.username, u.name, u.email, u.role, u.is_active, u.two_factor_enabled,
		       u.user_group_id, COALESCE(g.name, ''), u.expires_at, u.last_login_at, u.created_at,
		       (SELECT COUNT(*) FROM networks n WHERE n.author_id = u.id AND n.organization_id IS NULL) AS net_count
		FROM users u
		LEFT JOIN user_groups g ON g.id = u.user_group_id
		ORDER BY CASE u.role WHEN 'SUPER_ADMIN' THEN 0 WHEN 'ADMIN' THEN 1 WHEN 'USER' THEN 2 ELSE 3 END, u.created_at ASC
	`)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询用户列表失败")
		return
	}
	defer rows.Close()

	users := []map[string]any{}
	for rows.Next() {
		var id, uname, name, email, role, grpName, createdAt string
		var active, tfa, netCnt int
		var grpID sql.NullInt64
		var exp, lastLogin sql.NullString
		if rows.Scan(&id, &uname, &name, &email, &role, &active, &tfa, &grpID, &grpName, &exp, &lastLogin, &createdAt, &netCnt) == nil {
			users = append(users, map[string]any{
				"id":               id,
				"username":         uname,
				"name":             name,
				"email":            email,
				"role":             role,
				"isActive":         active == 1,
				"twoFactorEnabled": tfa == 1,
				"userGroupId":      nullIntPtr(grpID),
				"userGroupName":    grpName,
				"expiresAt":        exp.String,
				"lastLoginAt":      lastLogin.String,
				"createdAt":        createdAt,
				"networkCount":     netCnt,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	var req struct {
		Username    string `json:"username"`
		Name        string `json:"name"`
		Email       string `json:"email"`
		Password    string `json:"password"`
		Role        string `json:"role"`
		UserGroupID *int64 `json:"userGroupId"`
		ExpiresAt   string `json:"expiresAt"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数格式错误")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		req.Name = req.Username
	}
	if req.Username == "" || req.Email == "" || len(req.Password) < 6 {
		writeError(w, http.StatusBadRequest, "请填写用户名、邮箱及至少 6 位密码")
		return
	}

	role := req.Role
	if role == "" {
		role = auth.RoleUser
	}
	if role == auth.RoleSuperAdmin {
		writeError(w, http.StatusForbidden, "系统仅允许存在唯一超级管理员，不能直接创建")
		return
	}
	if role == auth.RoleAdmin && !actor.IsSuperAdmin() {
		writeError(w, http.StatusForbidden, "只有超级管理员可以创建管理员账号")
		return
	}
	if role != auth.RoleAdmin && role != auth.RoleUser && role != auth.RoleReadOnly {
		writeError(w, http.StatusBadRequest, "无效的用户角色")
		return
	}

	hash, err := crypto.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	uid, _ := crypto.RandomHex(12)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	var expArg any
	if strings.TrimSpace(req.ExpiresAt) != "" {
		expArg = strings.TrimSpace(req.ExpiresAt)
	}
	_, err = s.store.DB.Exec(`
		INSERT INTO users (id, username, name, email, password_hash, role, is_active, email_verified, user_group_id, expires_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, 1, 1, ?, ?, ?, ?)
	`, uid, req.Username, req.Name, req.Email, hash, role, req.UserGroupID, expArg, now, now)
	if err != nil {
		writeError(w, http.StatusConflict, "用户名或邮箱已存在")
		return
	}
	s.logAudit(r, actor, "", "", "ADMIN_CREATE_USER", req.Username, map[string]any{"role": role})
	writeJSON(w, http.StatusCreated, map[string]any{"id": uid})
}

func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	targetID := r.PathValue("id")
	target, err := auth.GetUserByID(r.Context(), s.store, targetID)
	if err != nil {
		writeError(w, http.StatusNotFound, "用户不存在")
		return
	}
	if !auth.CanManageTargetUser(actor, target.Role, actor.ID == target.ID) {
		writeError(w, http.StatusForbidden, "权限不足：您无权修改该用户的账号信息")
		return
	}

	var req struct {
		Name        *string `json:"name"`
		Email       *string `json:"email"`
		IsActive    *bool   `json:"isActive"`
		UserGroupID *int64  `json:"userGroupId"`
		ExpiresAt   *string `json:"expiresAt"`
		NewPassword *string `json:"newPassword"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if req.Name != nil {
		_, _ = s.store.DB.Exec(`UPDATE users SET name = ?, updated_at = ? WHERE id = ?`, strings.TrimSpace(*req.Name), now, targetID)
	}
	if req.Email != nil {
		if _, err := s.store.DB.Exec(`UPDATE users SET email = ?, updated_at = ? WHERE id = ?`, strings.ToLower(strings.TrimSpace(*req.Email)), now, targetID); err != nil {
			writeError(w, http.StatusConflict, "邮箱已被占用")
			return
		}
	}
	if req.IsActive != nil {
		_, _ = s.store.DB.Exec(`UPDATE users SET is_active = ?, updated_at = ? WHERE id = ?`, boolToIntLocal(*req.IsActive), now, targetID)
		if !*req.IsActive {
			_, _ = s.store.DB.Exec(`DELETE FROM sessions WHERE user_id = ?`, targetID)
		}
	}
	if req.UserGroupID != nil {
		var v any
		if *req.UserGroupID > 0 {
			v = *req.UserGroupID
		}
		_, _ = s.store.DB.Exec(`UPDATE users SET user_group_id = ?, updated_at = ? WHERE id = ?`, v, now, targetID)
	}
	if req.ExpiresAt != nil {
		var v any
		if strings.TrimSpace(*req.ExpiresAt) != "" {
			v = strings.TrimSpace(*req.ExpiresAt)
		}
		_, _ = s.store.DB.Exec(`UPDATE users SET expires_at = ?, updated_at = ? WHERE id = ?`, v, now, targetID)
	}
	if req.NewPassword != nil && *req.NewPassword != "" {
		hash, err := crypto.HashPassword(*req.NewPassword)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		_, _ = s.store.DB.Exec(`UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?`, hash, now, targetID)
		_, _ = s.store.DB.Exec(`DELETE FROM sessions WHERE user_id = ?`, targetID)
	}
	s.logAudit(r, actor, "", "", "ADMIN_UPDATE_USER", target.Username, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleAdminChangeRole strictly enforces that ONLY SUPER_ADMIN can promote to ADMIN or revoke ADMIN.
func (s *Server) handleAdminChangeRole(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	targetID := r.PathValue("id")
	if actor.ID == targetID {
		writeError(w, http.StatusBadRequest, "不能修改自己的角色")
		return
	}
	target, err := auth.GetUserByID(r.Context(), s.store, targetID)
	if err != nil {
		writeError(w, http.StatusNotFound, "用户不存在")
		return
	}
	var req struct {
		Role string `json:"role"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	if !auth.CanChangeRoleTo(actor, target.Role, req.Role) {
		writeError(w, http.StatusForbidden, "权限不足：只有唯一超级管理员可以指定或撤销管理员权限")
		return
	}

	_, err = s.store.DB.Exec(`UPDATE users SET role = ?, updated_at = ? WHERE id = ?`, req.Role, time.Now().UTC().Format(time.RFC3339Nano), targetID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "修改角色失败")
		return
	}
	s.logAudit(r, actor, "", "", "USER_ROLE_CHANGED", target.Username, map[string]any{
		"from": target.Role, "to": req.Role,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	targetID := r.PathValue("id")
	target, err := auth.GetUserByID(r.Context(), s.store, targetID)
	if err != nil {
		writeError(w, http.StatusNotFound, "用户不存在")
		return
	}
	if !auth.CanManageTargetUser(actor, target.Role, actor.ID == target.ID) {
		writeError(w, http.StatusForbidden, "权限不足：无权删除超级管理员或其他同级管理员")
		return
	}
	// Reassign any owned organizations to actor before deletion to satisfy FK
	_, _ = s.store.DB.Exec(`UPDATE organizations SET owner_id = ? WHERE owner_id = ?`, actor.ID, targetID)
	_, err = s.store.DB.Exec(`DELETE FROM users WHERE id = ?`, targetID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "删除用户失败")
		return
	}
	s.logAudit(r, actor, "", "", "ADMIN_DELETE_USER", target.Username, map[string]any{"role": target.Role})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleTransferSuperAdmin atomically transfers the unique SUPER_ADMIN role to another active user.
func (s *Server) handleTransferSuperAdmin(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	var req struct {
		TargetUserID string `json:"targetUserId"`
		Password     string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	if req.TargetUserID == "" || req.TargetUserID == actor.ID {
		writeError(w, http.StatusBadRequest, "请选择其他有效用户作为新的超级管理员")
		return
	}
	var pwHash string
	_ = s.store.DB.QueryRow(`SELECT password_hash FROM users WHERE id = ?`, actor.ID).Scan(&pwHash)
	if pwHash != "" && !crypto.VerifyPassword(req.Password, pwHash) {
		writeError(w, http.StatusUnauthorized, "当前超级管理员密码校验失败")
		return
	}
	target, err := auth.GetUserByID(r.Context(), s.store, req.TargetUserID)
	if err != nil || !target.IsActive {
		writeError(w, http.StatusBadRequest, "目标用户不存在或已被停用")
		return
	}

	tx, err := s.store.DB.Begin()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "数据库事务失败")
		return
	}
	defer tx.Rollback()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	// Step 1: demote current SUPER_ADMIN to ADMIN (frees unique partial index slot)
	if _, err := tx.Exec(`UPDATE users SET role = 'ADMIN', updated_at = ? WHERE id = ? AND role = 'SUPER_ADMIN'`, now, actor.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "转让失败")
		return
	}
	// Step 2: promote target to SUPER_ADMIN
	if _, err := tx.Exec(`UPDATE users SET role = 'SUPER_ADMIN', updated_at = ? WHERE id = ?`, now, target.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "转让失败")
		return
	}
	if err := tx.Commit(); err != nil {
		writeError(w, http.StatusInternalServerError, "提交事务失败")
		return
	}
	s.logAudit(r, actor, "", "", "SUPER_ADMIN_TRANSFERRED", target.Username, map[string]any{"from": actor.Username, "to": target.Username})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- User Groups & Invites ---

func (s *Server) handleAdminListGroups(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.DB.Query(`
		SELECT g.id, g.name, g.description, g.max_networks, g.is_default, g.expires_at,
		       (SELECT COUNT(*) FROM users u WHERE u.user_group_id = g.id)
		FROM user_groups g ORDER BY g.id ASC
	`)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询用户组失败")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id int64
		var name, desc string
		var maxNets, isDef, userCnt int
		var exp sql.NullString
		if rows.Scan(&id, &name, &desc, &maxNets, &isDef, &exp, &userCnt) == nil {
			out = append(out, map[string]any{
				"id":          id,
				"name":        name,
				"description": desc,
				"maxNetworks": maxNets,
				"isDefault":   isDef == 1,
				"expiresAt":   exp.String,
				"userCount":   userCnt,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": out})
}

func (s *Server) handleAdminCreateGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		MaxNetworks int    `json:"maxNetworks"`
		IsDefault   bool   `json:"isDefault"`
		ExpiresAt   string `json:"expiresAt"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "用户组名称不能为空")
		return
	}
	if req.IsDefault {
		_, _ = s.store.DB.Exec(`UPDATE user_groups SET is_default = 0`)
	}
	var expArg any
	if strings.TrimSpace(req.ExpiresAt) != "" {
		expArg = strings.TrimSpace(req.ExpiresAt)
	}
	res, err := s.store.DB.Exec(`
		INSERT INTO user_groups (name, description, max_networks, is_default, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, strings.TrimSpace(req.Name), strings.TrimSpace(req.Description), req.MaxNetworks, boolToIntLocal(req.IsDefault), expArg, time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		writeError(w, http.StatusConflict, "同名用户组已存在")
		return
	}
	id, _ := res.LastInsertId()
	writeJSON(w, http.StatusCreated, map[string]any{"id": id})
}

func (s *Server) handleAdminDeleteGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, _ = s.store.DB.Exec(`DELETE FROM user_groups WHERE id = ?`, id)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminListInvites(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.DB.Query(`
		SELECT i.id, i.token, i.email, i.role, i.max_uses, i.used_count, i.expires_at, i.created_at, COALESCE(u.name,'')
		FROM invitations i
		LEFT JOIN users u ON u.id = i.invited_by_id
		WHERE i.organization_id IS NULL
		ORDER BY i.id DESC LIMIT 100
	`)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询邀请失败")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id int64
		var tok, email, role, exp, cr, by string
		var maxU, used int
		if rows.Scan(&id, &tok, &email, &role, &maxU, &used, &exp, &cr, &by) == nil {
			out = append(out, map[string]any{
				"id":        id,
				"token":     tok,
				"email":     email,
				"role":      role,
				"maxUses":   maxU,
				"usedCount": used,
				"expiresAt": exp,
				"createdAt": cr,
				"invitedBy": by,
				"url":       fmt.Sprintf("%s/register?invite=%s", s.requestOrigin(r), tok),
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"invites": out})
}

func (s *Server) handleAdminCreateInvite(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	var req struct {
		Email       string `json:"email"`
		Role        string `json:"role"` // USER or READ_ONLY
		UserGroupID *int64 `json:"userGroupId"`
		MaxUses     int    `json:"maxUses"`
		ExpiresDays int    `json:"expiresDays"`
		SendMail    bool   `json:"sendMail"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	role := auth.RoleUser
	if req.Role == auth.RoleReadOnly {
		role = auth.RoleReadOnly
	}
	if req.MaxUses <= 0 {
		req.MaxUses = 1
	}
	if req.ExpiresDays <= 0 {
		req.ExpiresDays = 7
	}
	tok, _ := crypto.RandomBase64URL(20)
	exp := time.Now().UTC().AddDate(0, 0, req.ExpiresDays).Format(time.RFC3339)
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.store.DB.Exec(`
		INSERT INTO invitations (token, email, role, user_group_id, max_uses, invited_by_id, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, tok, strings.ToLower(strings.TrimSpace(req.Email)), role, req.UserGroupID, req.MaxUses, actor.ID, exp, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "创建邀请失败")
		return
	}
	inviteURL := fmt.Sprintf("%s/register?invite=%s", s.requestOrigin(r), tok)
	if req.SendMail && strings.TrimSpace(req.Email) != "" {
		mcfg, siteName, _ := s.loadMailConfig()
		if mcfg.Host != "" {
			html := mail.RenderTemplate(siteName, "账号注册邀请",
				fmt.Sprintf("<p>%s 邀请您注册 %s 管理平台，请点击下方按钮完成账号创建。</p>", actor.Name, siteName),
				"立即注册", inviteURL)
			go func() {
				_ = mail.SendHTML(mcfg, strings.TrimSpace(req.Email), fmt.Sprintf("[%s] 邀请您注册账号", siteName), html)
			}()
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{"token": tok, "url": inviteURL, "expiresAt": exp})
}

func (s *Server) handleAdminDeleteInvite(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, _ = s.store.DB.Exec(`DELETE FROM invitations WHERE id = ?`, id)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Controller Config & Unlinked Network Adoption ---

func (s *Server) handleAdminGetController(w http.ResponseWriter, r *http.Request) {
	var urlStr, encSecret, ztHome string
	_ = s.store.DB.QueryRow(`SELECT local_controller_url, local_controller_secret, zt_home_dir FROM controller_settings WHERE id = 1`).Scan(&urlStr, &encSecret, &ztHome)
	if urlStr == "" {
		urlStr, _ = s.zt.Config()
	}
	if ztHome == "" {
		ztHome = s.cfg.ZeroTierHome
	}
	_, activeSecret := s.zt.Config()

	writeJSON(w, http.StatusOK, map[string]any{
		"localControllerUrl": urlStr,
		"hasSecret":          encSecret != "" || activeSecret != "",
		"ztHomeDir":          ztHome,
		"health":             s.monitor.Health(),
	})
}

func (s *Server) handleAdminUpdateController(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	var req struct {
		LocalControllerURL    string `json:"localControllerUrl"`
		LocalControllerSecret string `json:"localControllerSecret"`
		ZTHomeDir             string `json:"ztHomeDir"`
		AutoReadSecret        bool   `json:"autoReadSecret"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	urlStr := strings.TrimRight(strings.TrimSpace(req.LocalControllerURL), "/")
	if urlStr == "" {
		urlStr = "http://127.0.0.1:9993"
	}
	ztHome := strings.TrimSpace(req.ZTHomeDir)
	if ztHome == "" {
		ztHome = "/var/lib/zerotier-one"
	}

	plainSecret := strings.TrimSpace(req.LocalControllerSecret)
	if req.AutoReadSecret {
		raw, err := os.ReadFile(filepath.Join(ztHome, "authtoken.secret"))
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("读取 %s/authtoken.secret 失败: %v", ztHome, err))
			return
		}
		plainSecret = strings.TrimSpace(string(raw))
	}

	var curEnc string
	_ = s.store.DB.QueryRow(`SELECT local_controller_secret FROM controller_settings WHERE id = 1`).Scan(&curEnc)
	encSecret := curEnc
	if plainSecret != "" {
		var err error
		encSecret, err = s.box.Encrypt(plainSecret)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "加密控制器密钥失败")
			return
		}
	} else if curEnc != "" {
		plainSecret, _ = s.box.Decrypt(curEnc)
	} else {
		_, plainSecret = s.zt.Config()
	}

	_, _ = s.store.DB.Exec(`
		UPDATE controller_settings SET local_controller_url = ?, local_controller_secret = ?, zt_home_dir = ?, updated_at = ?
		WHERE id = 1
	`, urlStr, encSecret, ztHome, time.Now().UTC().Format(time.RFC3339Nano))

	s.zt.Configure(urlStr, plainSecret)
	s.monitor.SyncOnce(r.Context())
	s.logAudit(r, actor, "", "", "CONTROLLER_CONFIG_UPDATED", urlStr, nil)

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"health": s.monitor.Health(),
	})
}

func (s *Server) handleAdminTestController(w http.ResponseWriter, r *http.Request) {
	s.monitor.SyncOnce(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"health": s.monitor.Health()})
}

func (s *Server) handleAdminUnlinkedNetworks(w http.ResponseWriter, r *http.Request) {
	ids, err := s.zt.ListNetworkIDs(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, "读取控制器网络失败："+err.Error())
		return
	}
	known := map[string]bool{}
	rows, _ := s.store.DB.Query(`SELECT nwid FROM networks`)
	if rows != nil {
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				known[id] = true
			}
		}
		rows.Close()
	}

	unlinked := []map[string]any{}
	for _, id := range ids {
		if known[id] {
			continue
		}
		name := ""
		private := true
		if cn, err := s.zt.GetNetwork(r.Context(), id); err == nil && cn != nil {
			name = cn.Name
			private = cn.Private
		}
		unlinked = append(unlinked, map[string]any{
			"nwid":    id,
			"name":    name,
			"private": private,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"networks": unlinked})
}

func (s *Server) handleAdminAdoptNetwork(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	var req struct {
		NWID           string `json:"nwid"`
		AuthorID       string `json:"authorId"`
		OrganizationID string `json:"organizationId"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	cn, err := s.zt.GetNetwork(r.Context(), req.NWID)
	if err != nil {
		writeError(w, http.StatusNotFound, "控制器中不存在该网络")
		return
	}
	author := req.AuthorID
	if author == "" {
		author = actor.ID
	}
	var orgArg any
	if req.OrganizationID != "" {
		orgArg = req.OrganizationID
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.store.DB.Exec(`
		INSERT OR IGNORE INTO networks (nwid, name, description, author_id, organization_id, flow_rule_source, created_at, updated_at)
		VALUES (?, ?, '', ?, ?, ?, ?, ?)
	`, req.NWID, firstNonEmpty(cn.Name, "接管网络-"+req.NWID[len(req.NWID)-4:]), author, orgArg, cn.RulesSource, now, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "接管网络失败")
		return
	}
	s.monitor.ReconcileNetworkSync(r.Context(), req.NWID)
	s.logAudit(r, actor, req.OrganizationID, req.NWID, "NETWORK_ADOPTED", req.NWID, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Global Settings, SMTP, OIDC ---

func (s *Server) handleAdminGetSettings(w http.ResponseWriter, r *http.Request) {
	var siteName, welcomeTitle, welcomeBody string
	var smtpHost, smtpPort, smtpEnc, smtpUser, smtpPass, smtpFromEmail, smtpFromName string
	var enableReg, enablePers, welcomeOn, logOn, logConn, smtpAuth, notifyNew, notifyReg, customPlanet int
	var logRetDays, logInterval, auditRetDays int

	err := s.store.DB.QueryRow(`
		SELECT site_name, enable_registration, enable_personal_networks,
		       welcome_message_enabled, welcome_message_title, welcome_message_body,
		       member_status_log_enabled, member_status_log_retention_days,
		       member_status_log_sample_interval, member_status_log_connection_changes,
		       activity_log_retention_days,
		       smtp_host, smtp_port, smtp_encryption, smtp_use_auth,
		       smtp_username, smtp_password, smtp_from_email, smtp_from_name,
		       notify_new_member, notify_user_register, custom_planet_used
		FROM global_settings WHERE id = 1
	`).Scan(&siteName, &enableReg, &enablePers,
		&welcomeOn, &welcomeTitle, &welcomeBody,
		&logOn, &logRetDays, &logInterval, &logConn, &auditRetDays,
		&smtpHost, &smtpPort, &smtpEnc, &smtpAuth,
		&smtpUser, &smtpPass, &smtpFromEmail, &smtpFromName,
		&notifyNew, &notifyReg, &customPlanet)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取全局设置失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"siteName":                         siteName,
		"enableRegistration":               enableReg == 1,
		"enablePersonalNetworks":           enablePers == 1,
		"welcomeMessageEnabled":            welcomeOn == 1,
		"welcomeMessageTitle":              welcomeTitle,
		"welcomeMessageBody":               welcomeBody,
		"memberStatusLogEnabled":           logOn == 1,
		"memberStatusLogRetentionDays":     logRetDays,
		"memberStatusLogSampleInterval":    logInterval,
		"memberStatusLogConnectionChanges": logConn == 1,
		"activityLogRetentionDays":         auditRetDays,
		"smtpHost":                         smtpHost,
		"smtpPort":                         smtpPort,
		"smtpEncryption":                   smtpEnc,
		"smtpUseAuth":                      smtpAuth == 1,
		"smtpUsername":                     smtpUser,
		"hasSmtpPassword":                  smtpPass != "",
		"smtpFromEmail":                    smtpFromEmail,
		"smtpFromName":                     smtpFromName,
		"notifyNewMember":                  notifyNew == 1,
		"notifyUserRegister":               notifyReg == 1,
		"customPlanetUsed":                 customPlanet == 1,
	})
}

func (s *Server) handleAdminUpdateSettings(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	var req struct {
		SiteName                         string `json:"siteName"`
		EnableRegistration               bool   `json:"enableRegistration"`
		EnablePersonalNetworks           bool   `json:"enablePersonalNetworks"`
		WelcomeMessageEnabled            bool   `json:"welcomeMessageEnabled"`
		WelcomeMessageTitle              string `json:"welcomeMessageTitle"`
		WelcomeMessageBody               string `json:"welcomeMessageBody"`
		MemberStatusLogEnabled           bool   `json:"memberStatusLogEnabled"`
		MemberStatusLogRetentionDays     int    `json:"memberStatusLogRetentionDays"`
		MemberStatusLogSampleInterval    int    `json:"memberStatusLogSampleInterval"`
		MemberStatusLogConnectionChanges bool   `json:"memberStatusLogConnectionChanges"`
		ActivityLogRetentionDays         int    `json:"activityLogRetentionDays"`
		NotifyNewMember                  bool   `json:"notifyNewMember"`
		NotifyUserRegister               bool   `json:"notifyUserRegister"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	req.SiteName = strings.TrimSpace(req.SiteName)
	if req.SiteName == "" {
		req.SiteName = "ZTONET"
	}
	if req.MemberStatusLogSampleInterval < 5 {
		req.MemberStatusLogSampleInterval = 5
	} else if req.MemberStatusLogSampleInterval > 120 {
		req.MemberStatusLogSampleInterval = 120
	}
	if req.MemberStatusLogRetentionDays < 1 {
		req.MemberStatusLogRetentionDays = 30
	}
	if req.ActivityLogRetentionDays < 1 {
		req.ActivityLogRetentionDays = 90
	}

	_, err := s.store.DB.Exec(`
		UPDATE global_settings SET
			site_name = ?, enable_registration = ?, enable_personal_networks = ?,
			welcome_message_enabled = ?, welcome_message_title = ?, welcome_message_body = ?,
			member_status_log_enabled = ?, member_status_log_retention_days = ?,
			member_status_log_sample_interval = ?, member_status_log_connection_changes = ?,
			activity_log_retention_days = ?, notify_new_member = ?, notify_user_register = ?,
			updated_at = ?
		WHERE id = 1
	`, req.SiteName, boolToIntLocal(req.EnableRegistration), boolToIntLocal(req.EnablePersonalNetworks),
		boolToIntLocal(req.WelcomeMessageEnabled), req.WelcomeMessageTitle, req.WelcomeMessageBody,
		boolToIntLocal(req.MemberStatusLogEnabled), req.MemberStatusLogRetentionDays,
		req.MemberStatusLogSampleInterval, boolToIntLocal(req.MemberStatusLogConnectionChanges),
		req.ActivityLogRetentionDays, boolToIntLocal(req.NotifyNewMember), boolToIntLocal(req.NotifyUserRegister),
		time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "保存全局设置失败")
		return
	}
	s.monitor.TriggerSync()
	s.logAudit(r, actor, "", "", "GLOBAL_SETTINGS_UPDATED", req.SiteName, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "siteName": req.SiteName})
}

func (s *Server) handleAdminUpdateMail(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	var req mail.Config
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	encPass := ""
	if req.Password != "" {
		var err error
		encPass, err = s.box.Encrypt(req.Password)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "加密 SMTP 密码失败")
			return
		}
	}
	_, err := s.store.DB.Exec(`
		UPDATE global_settings SET
			smtp_host = ?, smtp_port = ?, smtp_encryption = ?, smtp_use_auth = ?,
			smtp_username = ?, smtp_password = CASE WHEN ? != '' THEN ? ELSE smtp_password END,
			smtp_from_email = ?, smtp_from_name = ?, updated_at = ?
		WHERE id = 1
	`, strings.TrimSpace(req.Host), strings.TrimSpace(req.Port), strings.ToUpper(strings.TrimSpace(req.Encryption)),
		boolToIntLocal(req.UseAuth), strings.TrimSpace(req.Username), encPass, encPass,
		strings.TrimSpace(req.FromEmail), strings.TrimSpace(req.FromName), time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "保存邮件配置失败")
		return
	}
	s.logAudit(r, actor, "", "", "SMTP_UPDATED", req.Host, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminTestMail(w http.ResponseWriter, r *http.Request) {
	var req struct {
		To string `json:"to"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.To) == "" {
		writeError(w, http.StatusBadRequest, "请输入测试收件人邮箱")
		return
	}
	mcfg, siteName, _ := s.loadMailConfig()
	html := mail.RenderTemplate(siteName, "SMTP 邮件配置测试",
		"<p>恭喜！这是一封来自 ZTONET 控制平台的测试邮件，说明您的 SMTP 服务已配置成功。</p>", "", "")
	if err := mail.SendHTML(mcfg, strings.TrimSpace(req.To), fmt.Sprintf("[%s] SMTP 测试邮件", siteName), html); err != nil {
		writeError(w, http.StatusBadGateway, "发送测试邮件失败："+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "测试邮件已成功发送"})
}

func (s *Server) handleAdminGetOIDC(w http.ResponseWriter, r *http.Request) {
	var enabled, autoReg int
	var name, issuer, cid, encSec, redir, scopes string
	_ = s.store.DB.QueryRow(`
		SELECT enabled, provider_name, issuer_url, client_id, client_secret, redirect_url, scopes, auto_register
		FROM oidc_settings WHERE id = 1
	`).Scan(&enabled, &name, &issuer, &cid, &encSec, &redir, &scopes, &autoReg)
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":         enabled == 1,
		"providerName":    name,
		"issuerUrl":       issuer,
		"clientId":        cid,
		"hasClientSecret": encSec != "",
		"redirectUrl":     redir,
		"defaultCallback": s.requestOrigin(r) + "/api/auth/oidc/callback",
		"scopes":          scopes,
		"autoRegister":    autoReg == 1,
	})
}

func (s *Server) handleAdminUpdateOIDC(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	var req struct {
		Enabled      bool   `json:"enabled"`
		ProviderName string `json:"providerName"`
		IssuerURL    string `json:"issuerUrl"`
		ClientID     string `json:"clientId"`
		ClientSecret string `json:"clientSecret"`
		RedirectURL  string `json:"redirectUrl"`
		Scopes       string `json:"scopes"`
		AutoRegister bool   `json:"autoRegister"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	encSec := ""
	if strings.TrimSpace(req.ClientSecret) != "" {
		var err error
		encSec, err = s.box.Encrypt(strings.TrimSpace(req.ClientSecret))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "加密密钥失败")
			return
		}
	}
	if strings.TrimSpace(req.Scopes) == "" {
		req.Scopes = "openid profile email"
	}
	_, err := s.store.DB.Exec(`
		UPDATE oidc_settings SET
			enabled = ?, provider_name = ?, issuer_url = ?, client_id = ?,
			client_secret = CASE WHEN ? != '' THEN ? ELSE client_secret END,
			redirect_url = ?, scopes = ?, auto_register = ?, updated_at = ?
		WHERE id = 1
	`, boolToIntLocal(req.Enabled), strings.TrimSpace(req.ProviderName), strings.TrimSpace(req.IssuerURL),
		strings.TrimSpace(req.ClientID), encSec, encSec, strings.TrimSpace(req.RedirectURL),
		strings.TrimSpace(req.Scopes), boolToIntLocal(req.AutoRegister), time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "保存 OIDC 设置失败")
		return
	}
	s.logAudit(r, actor, "", "", "OIDC_SETTINGS_UPDATED", req.ProviderName, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Custom Planet & Moon (pure-Go mkworld!) ---

func (s *Server) currentZTHome() string {
	var h string
	_ = s.store.DB.QueryRow(`SELECT zt_home_dir FROM controller_settings WHERE id = 1`).Scan(&h)
	if h == "" {
		return s.cfg.ZeroTierHome
	}
	return h
}

func (s *Server) handleAdminGetPlanet(w http.ResponseWriter, r *http.Request) {
	ztHome := s.currentZTHome()
	localIdent := ""
	if raw, err := os.ReadFile(filepath.Join(ztHome, "identity.public")); err == nil {
		localIdent = strings.TrimSpace(string(raw))
	} else if st, err := s.zt.Status(r.Context()); err == nil && st != nil {
		localIdent = st.PublicIdentity
	}

	// Inspect currently installed local planet file if readable
	var activePlanet *world.World
	if raw, err := os.ReadFile(filepath.Join(ztHome, "planet")); err == nil {
		if pw, err := world.Parse(raw); err == nil {
			activePlanet = pw
		}
	}
	hasBackup := false
	if _, err := os.Stat(filepath.Join(ztHome, "planet.ztonet.bak")); err == nil {
		hasBackup = true
	}

	rows, _ := s.store.DB.Query(`
		SELECT id, world_type, world_id, timestamp_ms, name, roots_json, is_active, created_at
		FROM planet_configs ORDER BY id DESC LIMIT 30
	`)
	configs := []map[string]any{}
	if rows != nil {
		for rows.Next() {
			var id, worldID, ts int64
			var wtype, name, rootsJSON, created string
			var isAct int
			if rows.Scan(&id, &wtype, &worldID, &ts, &name, &rootsJSON, &isAct, &created) == nil {
				var roots []world.RootConfig
				_ = json.Unmarshal([]byte(rootsJSON), &roots)
				configs = append(configs, map[string]any{
					"id":          id,
					"worldType":   wtype,
					"worldId":     worldID,
					"worldIdHex":  fmt.Sprintf("%016x", uint64(worldID)),
					"timestampMs": ts,
					"name":        name,
					"roots":       roots,
					"isActive":    isAct == 1,
					"createdAt":   created,
				})
			}
		}
		rows.Close()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"localIdentity": localIdent,
		"ztHomeDir":     ztHome,
		"activePlanet":  activePlanet,
		"hasBackup":     hasBackup,
		"configs":       configs,
	})
}

func (s *Server) handleAdminBuildWorld(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	var req struct {
		WorldType   string             `json:"worldType"` // PLANET | MOON
		Name        string             `json:"name"`
		WorldID     uint64             `json:"worldId"`
		TimestampMs uint64             `json:"timestampMs"`
		Roots       []world.RootConfig `json:"roots"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	wt := world.TypePlanet
	wtStr := "PLANET"
	if strings.EqualFold(req.WorldType, "MOON") {
		wt = world.TypeMoon
		wtStr = "MOON"
	}
	if len(req.Roots) == 0 {
		writeError(w, http.StatusBadRequest, "请至少配置一个根服务器节点")
		return
	}
	worldID := req.WorldID
	if worldID == 0 {
		if wt == world.TypePlanet {
			worldID = world.WorldIDEarth
		} else {
			nid, err := world.ParseNodeIDFromIdentity(req.Roots[0].Identity)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			worldID, err = world.MoonIDFromNodeID(nid)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
	}
	ts := req.TimestampMs
	if ts == 0 {
		ts = uint64(time.Now().UnixMilli())
	}

	kpPrev, err := world.GenerateSigningKeyPair()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成签名密钥失败")
		return
	}
	kpNext, err := world.GenerateSigningKeyPair()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成下一代签名密钥失败")
		return
	}

	blob, _, err := world.BuildAndSign(wt, worldID, ts, req.Roots, kpPrev, kpNext.Public)
	if err != nil {
		writeError(w, http.StatusBadRequest, "构建 World 二进制失败："+err.Error())
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		if wt == world.TypeMoon {
			name = fmt.Sprintf("Moon-%010x", worldID)
		} else {
			name = fmt.Sprintf("Planet-%s", time.Now().Format("20060102-1504"))
		}
	}
	rootsBytes, _ := json.Marshal(req.Roots)
	encPriv, _ := s.box.Encrypt(hex.EncodeToString(kpNext.Private[:]))
	now := time.Now().UTC().Format(time.RFC3339Nano)

	res, err := s.store.DB.Exec(`
		INSERT INTO planet_configs (world_type, world_id, timestamp_ms, name, signing_pub_hex, signing_priv_enc, roots_json, binary_blob, is_active, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
	`, wtStr, int64(worldID), int64(ts), name, hex.EncodeToString(kpNext.Public[:]), encPriv, string(rootsBytes), blob, now, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "保存配置失败")
		return
	}
	id, _ := res.LastInsertId()
	s.logAudit(r, actor, "", "", "WORLD_BUILT", name, map[string]any{"type": wtStr, "worldId": worldID})
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":         id,
		"worldType":  wtStr,
		"worldId":    worldID,
		"worldIdHex": fmt.Sprintf("%016x", worldID),
		"size":       len(blob),
	})
}

func (s *Server) handleAdminDownloadWorld(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var wtype string
	var worldID int64
	var blob []byte
	if err := s.store.DB.QueryRow(`SELECT world_type, world_id, binary_blob FROM planet_configs WHERE id = ?`, id).Scan(&wtype, &worldID, &blob); err != nil {
		writeError(w, http.StatusNotFound, "文件不存在")
		return
	}
	filename := "planet"
	if wtype == "MOON" {
		filename = fmt.Sprintf("%016x.moon", uint64(worldID))
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(blob)
}

func (s *Server) handleAdminApplyPlanet(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	id := r.PathValue("id")
	var wtype, name string
	var worldID int64
	var blob []byte
	if err := s.store.DB.QueryRow(`SELECT world_type, world_id, name, binary_blob FROM planet_configs WHERE id = ?`, id).Scan(&wtype, &worldID, &name, &blob); err != nil {
		writeError(w, http.StatusNotFound, "配置不存在")
		return
	}
	ztHome := s.currentZTHome()
	if wtype == "MOON" {
		moonsDir := filepath.Join(ztHome, "moons.d")
		if err := os.MkdirAll(moonsDir, 0o755); err != nil {
			writeError(w, http.StatusForbidden, "无法写入 moons.d 目录（请检查权限）："+err.Error())
			return
		}
		target := filepath.Join(moonsDir, fmt.Sprintf("%016x.moon", uint64(worldID)))
		if err := os.WriteFile(target, blob, 0o644); err != nil {
			writeError(w, http.StatusForbidden, "写入 Moon 文件失败："+err.Error())
			return
		}
	} else {
		planetPath := filepath.Join(ztHome, "planet")
		bakPath := filepath.Join(ztHome, "planet.ztonet.bak")
		if _, err := os.Stat(bakPath); os.IsNotExist(err) {
			if orig, err := os.ReadFile(planetPath); err == nil {
				_ = os.WriteFile(bakPath, orig, 0o600)
			}
		}
		if err := os.WriteFile(planetPath, blob, 0o644); err != nil {
			writeError(w, http.StatusForbidden, fmt.Sprintf("写入 %s 失败（请确保 ZTONET 对 ZeroTier 目录有写权限，或直接下载后手动部署）：%v", planetPath, err))
			return
		}
		_, _ = s.store.DB.Exec(`UPDATE planet_configs SET is_active = 0 WHERE world_type = 'PLANET'`)
		_, _ = s.store.DB.Exec(`UPDATE planet_configs SET is_active = 1 WHERE id = ?`, id)
		_, _ = s.store.DB.Exec(`UPDATE global_settings SET custom_planet_used = 1 WHERE id = 1`)
	}
	s.logAudit(r, actor, "", "", "WORLD_APPLIED", name, map[string]any{"type": wtype})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "已写入本地 ZeroTier 目录，请重启 zerotier-one 服务使其生效",
	})
}

func (s *Server) handleAdminResetPlanet(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	ztHome := s.currentZTHome()
	bakPath := filepath.Join(ztHome, "planet.ztonet.bak")
	planetPath := filepath.Join(ztHome, "planet")
	orig, err := os.ReadFile(bakPath)
	if err != nil {
		writeError(w, http.StatusNotFound, "未找到原始 planet 备份文件")
		return
	}
	if err := os.WriteFile(planetPath, orig, 0o644); err != nil {
		writeError(w, http.StatusForbidden, "恢复原始 planet 失败："+err.Error())
		return
	}
	_, _ = s.store.DB.Exec(`UPDATE planet_configs SET is_active = 0 WHERE world_type = 'PLANET'`)
	_, _ = s.store.DB.Exec(`UPDATE global_settings SET custom_planet_used = 0 WHERE id = 1`)
	s.logAudit(r, actor, "", "", "PLANET_RESET", planetPath, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "已恢复原始 planet 文件，请重启 zerotier-one 服务"})
}

// --- Status Events & Audit Logs ---

func (s *Server) handleAdminStatusEvents(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	nwidFilter := strings.TrimSpace(r.URL.Query().Get("nwid"))
	nodeFilter := strings.TrimSpace(r.URL.Query().Get("nodeId"))

	where := "1=1"
	args := []any{}
	if nwidFilter != "" {
		where += " AND e.nwid = ?"
		args = append(args, nwidFilter)
	}
	if nodeFilter != "" {
		where += " AND e.node_id LIKE ?"
		args = append(args, "%"+nodeFilter+"%")
	}
	args = append(args, limit)

	rows, err := s.store.DB.Query(`
		SELECT e.id, e.nwid, COALESCE(n.name,''), e.node_id, COALESCE(m.name,''),
		       e.from_status, e.to_status, e.physical_address, e.latency, e.created_at
		FROM member_status_events e
		LEFT JOIN networks n ON n.nwid = e.nwid
		LEFT JOIN network_members m ON m.nwid = e.nwid AND m.node_id = e.node_id
		WHERE `+where+`
		ORDER BY e.id DESC LIMIT ?
	`, args...)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询状态日志失败")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id int64
		var nwid, netName, nodeID, memName, fromS, toS, phys, cr string
		var lat int
		if rows.Scan(&id, &nwid, &netName, &nodeID, &memName, &fromS, &toS, &phys, &lat, &cr) == nil {
			out = append(out, map[string]any{
				"id": id, "nwid": nwid, "networkName": netName, "nodeId": nodeID, "memberName": memName,
				"fromStatus": fromS, "toStatus": toS, "physicalAddress": phys, "latency": lat, "createdAt": cr,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": out})
}

func (s *Server) handleAdminClearStatusEvents(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	_, _ = s.store.DB.Exec(`DELETE FROM member_status_events`)
	s.logAudit(r, actor, "", "", "STATUS_EVENTS_CLEARED", "all", nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminAuditLogs(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	actionFilter := strings.TrimSpace(r.URL.Query().Get("action"))
	where := "1=1"
	args := []any{}
	if actionFilter != "" {
		where += " AND action LIKE ?"
		args = append(args, "%"+actionFilter+"%")
	}
	args = append(args, limit)
	rows, err := s.store.DB.Query(`
		SELECT id, actor_name, COALESCE(organization_id,''), nwid, action, target, detail_json, ip_address, created_at
		FROM audit_logs WHERE `+where+` ORDER BY id DESC LIMIT ?
	`, args...)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询审计日志失败")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id int64
		var actorName, orgID, nwid, action, target, detail, ip, cr string
		if rows.Scan(&id, &actorName, &orgID, &nwid, &action, &target, &detail, &ip, &cr) == nil {
			out = append(out, map[string]any{
				"id": id, "actorName": actorName, "organizationId": orgID, "nwid": nwid,
				"action": action, "target": target, "detail": detail, "ipAddress": ip, "createdAt": cr,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": out})
}

// --- Backup & Restore ---

func (s *Server) handleAdminListBackups(w http.ResponseWriter, r *http.Request) {
	list, err := backup.List(s.cfg.BackupDir)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取备份列表失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"backups": list})
}

func (s *Server) handleAdminCreateBackup(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	var req struct {
		IncludeController bool `json:"includeController"`
	}
	_ = decodeJSON(r, &req)
	info, err := backup.Create(r.Context(), s.store, s.cfg.BackupDir, s.currentZTHome(), req.IncludeController)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "创建备份失败："+err.Error())
		return
	}
	s.logAudit(r, actor, "", "", "BACKUP_CREATED", info.Filename, map[string]any{"size": info.Size})
	writeJSON(w, http.StatusCreated, map[string]any{"backup": info})
}

func (s *Server) handleAdminDownloadBackup(w http.ResponseWriter, r *http.Request) {
	full, err := backup.SafePath(s.cfg.BackupDir, r.PathValue("filename"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	f, err := os.Open(full)
	if err != nil {
		writeError(w, http.StatusNotFound, "备份文件不存在")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filepath.Base(full)))
	_, _ = io.Copy(w, f)
}

func (s *Server) handleAdminDeleteBackup(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	full, err := backup.SafePath(s.cfg.BackupDir, r.PathValue("filename"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = os.Remove(full)
	s.logAudit(r, actor, "", "", "BACKUP_DELETED", filepath.Base(full), nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminRestoreBackup(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	var archivePath string
	var cleanupTmp string

	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		if err := r.ParseMultipartForm(256 << 20); err != nil {
			writeError(w, http.StatusBadRequest, "解析上传文件失败")
			return
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			writeError(w, http.StatusBadRequest, "请上传 .tar.gz 备份文件")
			return
		}
		defer file.Close()
		tmpF, err := os.CreateTemp(s.cfg.BackupDir, "upload-*.tar.gz")
		if err != nil {
			writeError(w, http.StatusInternalServerError, "创建临时文件失败")
			return
		}
		_, _ = io.Copy(tmpF, file)
		tmpF.Close()
		archivePath = tmpF.Name()
		cleanupTmp = archivePath
	} else {
		var req struct {
			Filename string `json:"filename"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "参数错误")
			return
		}
		var err error
		archivePath, err = backup.SafePath(s.cfg.BackupDir, req.Filename)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if cleanupTmp != "" {
		defer os.Remove(cleanupTmp)
	}

	// Create automatic safety snapshot before restoring
	_, _ = backup.Create(r.Context(), s.store, s.cfg.BackupDir, "", false)

	extractDir, err := os.MkdirTemp(s.cfg.BackupDir, "restore-*")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "创建解压目录失败")
		return
	}
	defer os.RemoveAll(extractDir)

	dbFile, _, err := backup.ExtractArchive(archivePath, extractDir)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Stage restored database next to active DB and instruct atomic swap on restart,
	// or perform SQLite ATTACH table copy if preferred; here we stage .restore file cleanly
	// AND support CLI `ztonet restore` for full offline swap.
	stagePath := s.store.Path + ".pending-restore"
	src, err := os.Open(dbFile)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取备份数据库失败")
		return
	}
	dst, err := os.OpenFile(stagePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		src.Close()
		writeError(w, http.StatusInternalServerError, "暂存恢复文件失败")
		return
	}
	_, copyErr := io.Copy(dst, src)
	src.Close()
	dst.Close()
	if copyErr != nil {
		writeError(w, http.StatusInternalServerError, "写入恢复文件失败")
		return
	}

	s.logAudit(r, actor, "", "", "BACKUP_RESTORE_STAGED", filepath.Base(archivePath), nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "恢复数据已校验并就绪（已自动创建恢复前安全快照）。请重启 ZTONET 服务以原子生效。",
	})
}

// --- ZTNET PostgreSQL Migration ---

func (s *Server) handleAdminMigratePreview(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DSN string `json:"dsn"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.DSN) == "" {
		writeError(w, http.StatusBadRequest, "请输入 ztnet 的 PostgreSQL 连接串（例如 postgres://user:pass@127.0.0.1:5432/ztnet）")
		return
	}
	rep, err := migrate.Preview(r.Context(), strings.TrimSpace(req.DSN))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"preview": rep})
}

func (s *Server) handleAdminMigrateImport(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	var req struct {
		DSN string `json:"dsn"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.DSN) == "" {
		writeError(w, http.StatusBadRequest, "请输入 PostgreSQL 连接串")
		return
	}
	rep, err := migrate.Import(r.Context(), strings.TrimSpace(req.DSN), s.store, s.box)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	s.monitor.TriggerSync()
	s.logAudit(r, actor, "", "", "ZTNET_MIGRATED", "postgresql", map[string]any{
		"users": rep.Users, "networks": rep.Networks, "members": rep.Members,
	})
	writeJSON(w, http.StatusOK, map[string]any{"report": rep})
}
