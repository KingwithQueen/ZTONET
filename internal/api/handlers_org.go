// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package api

import (
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/KingwithQueen/ZTONET/internal/auth"
	"github.com/KingwithQueen/ZTONET/internal/crypto"
	"github.com/KingwithQueen/ZTONET/internal/mail"
)

func (s *Server) handleListOrgs(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	var rows *sql.Rows
	var err error
	if u.HasGlobalNetworkScope() {
		rows, err = s.store.DB.Query(`
			SELECT o.id, o.name, o.description, o.owner_id, COALESCE(u.name,''), o.is_active,
			       o.max_networks, o.max_members_per_network, o.created_at,
			       COALESCE((SELECT om.role FROM organization_members om WHERE om.organization_id = o.id AND om.user_id = ?), 'ADMIN'),
			       (SELECT COUNT(*) FROM organization_members om WHERE om.organization_id = o.id),
			       (SELECT COUNT(*) FROM networks n WHERE n.organization_id = o.id)
			FROM organizations o
			LEFT JOIN users u ON u.id = o.owner_id
			ORDER BY o.created_at DESC
		`, u.ID)
	} else {
		rows, err = s.store.DB.Query(`
			SELECT o.id, o.name, o.description, o.owner_id, COALESCE(u.name,''), o.is_active,
			       o.max_networks, o.max_members_per_network, o.created_at,
			       om.role,
			       (SELECT COUNT(*) FROM organization_members om2 WHERE om2.organization_id = o.id),
			       (SELECT COUNT(*) FROM networks n WHERE n.organization_id = o.id)
			FROM organizations o
			JOIN organization_members om ON om.organization_id = o.id AND om.user_id = ?
			LEFT JOIN users u ON u.id = o.owner_id
			WHERE o.is_active = 1
			ORDER BY o.created_at DESC
		`, u.ID)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询组织列表失败")
		return
	}
	defer rows.Close()

	list := []map[string]any{}
	for rows.Next() {
		var id, name, desc, ownerID, ownerName, createdAt, myRole string
		var active, memCnt, netCnt int
		var maxNets, maxMems sql.NullInt64
		if rows.Scan(&id, &name, &desc, &ownerID, &ownerName, &active, &maxNets, &maxMems, &createdAt, &myRole, &memCnt, &netCnt) == nil {
			item := map[string]any{
				"id":           id,
				"name":         name,
				"description":  desc,
				"ownerId":      ownerID,
				"ownerName":    ownerName,
				"isActive":     active == 1,
				"myRole":       myRole,
				"memberCount":  memCnt,
				"networkCount": netCnt,
				"createdAt":    createdAt,
			}
			if maxNets.Valid {
				item["maxNetworks"] = maxNets.Int64
			}
			if maxMems.Valid {
				item["maxMembersPerNetwork"] = maxMems.Int64
			}
			list = append(list, item)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"organizations": list})
}

func (s *Server) handleCreateOrg(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	if u.IsReadOnly() {
		writeError(w, http.StatusForbidden, "只读账号无权创建组织")
		return
	}
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "组织名称不能为空")
		return
	}
	id, _ := crypto.RandomHex(10)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.store.DB.Exec(`
		INSERT INTO organizations (id, name, description, owner_id, is_active, created_at, updated_at)
		VALUES (?, ?, ?, ?, 1, ?, ?)
	`, id, name, strings.TrimSpace(req.Description), u.ID, now, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "创建组织失败")
		return
	}
	_, _ = s.store.DB.Exec(`INSERT INTO organization_members (organization_id, user_id, role, joined_at) VALUES (?, ?, 'OWNER', ?)`,
		id, u.ID, now)
	s.logAudit(r, u, id, "", "ORG_CREATED", name, nil)
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "name": name})
}

func (s *Server) checkOrgRole(u *auth.User, orgID string) (string, bool) {
	if u.HasGlobalNetworkScope() {
		return auth.OrgRoleOwner, true
	}
	var role string
	if err := s.store.DB.QueryRow(`SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?`, orgID, u.ID).Scan(&role); err != nil {
		return "", false
	}
	return role, true
}

func (s *Server) handleGetOrg(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	orgID := r.PathValue("orgId")
	myRole, ok := s.checkOrgRole(u, orgID)
	if !ok {
		writeError(w, http.StatusForbidden, "无权访问该组织")
		return
	}

	var name, desc, ownerID, createdAt string
	var active int
	var maxNets, maxMems sql.NullInt64
	err := s.store.DB.QueryRow(`
		SELECT name, description, owner_id, is_active, max_networks, max_members_per_network, created_at
		FROM organizations WHERE id = ?
	`, orgID).Scan(&name, &desc, &ownerID, &active, &maxNets, &maxMems, &createdAt)
	if err != nil {
		writeError(w, http.StatusNotFound, "组织不存在")
		return
	}

	// Members
	mRows, err := s.store.DB.Query(`
		SELECT om.user_id, u.username, u.name, u.email, om.role, om.joined_at
		FROM organization_members om
		JOIN users u ON u.id = om.user_id
		WHERE om.organization_id = ?
		ORDER BY CASE om.role WHEN 'OWNER' THEN 0 WHEN 'ADMIN' THEN 1 WHEN 'USER' THEN 2 ELSE 3 END, om.joined_at ASC
	`, orgID)
	members := []map[string]any{}
	if err == nil {
		for mRows.Next() {
			var uid, uname, uName, email, role, joined string
			if mRows.Scan(&uid, &uname, &uName, &email, &role, &joined) == nil {
				members = append(members, map[string]any{
					"userId":   uid,
					"username": uname,
					"name":     uName,
					"email":    email,
					"role":     role,
					"joinedAt": joined,
				})
			}
		}
		mRows.Close()
	}

	// Pending Invitations
	iRows, err := s.store.DB.Query(`
		SELECT id, token, email, org_role, max_uses, used_count, expires_at, created_at
		FROM invitations WHERE organization_id = ? ORDER BY id DESC
	`, orgID)
	invites := []map[string]any{}
	if err == nil {
		for iRows.Next() {
			var id int64
			var tok, email, role, exp, cr string
			var maxU, used int
			if iRows.Scan(&id, &tok, &email, &role, &maxU, &used, &exp, &cr) == nil {
				invites = append(invites, map[string]any{
					"id":        id,
					"token":     tok,
					"email":     email,
					"orgRole":   role,
					"maxUses":   maxU,
					"usedCount": used,
					"expiresAt": exp,
					"createdAt": cr,
					"url":       fmt.Sprintf("%s/register?invite=%s", s.requestOrigin(r), tok),
				})
			}
		}
		iRows.Close()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"organization": map[string]any{
			"id":                   orgID,
			"name":                 name,
			"description":          desc,
			"ownerId":              ownerID,
			"isActive":             active == 1,
			"myRole":               myRole,
			"maxNetworks":          nullIntPtr(maxNets),
			"maxMembersPerNetwork": nullIntPtr(maxMems),
			"createdAt":            createdAt,
		},
		"members": members,
		"invites": invites,
	})
}

func (s *Server) handleUpdateOrg(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	orgID := r.PathValue("orgId")
	myRole, ok := s.checkOrgRole(u, orgID)
	if !ok || (myRole != auth.OrgRoleOwner && myRole != auth.OrgRoleAdmin) {
		writeError(w, http.StatusForbidden, "仅组织所有者或管理员可修改组织设置")
		return
	}
	var req struct {
		Name                 *string `json:"name"`
		Description          *string `json:"description"`
		MaxNetworks          *int64  `json:"maxNetworks"`
		MaxMembersPerNetwork *int64  `json:"maxMembersPerNetwork"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		_, _ = s.store.DB.Exec(`UPDATE organizations SET name = ?, updated_at = ? WHERE id = ?`, strings.TrimSpace(*req.Name), now, orgID)
	}
	if req.Description != nil {
		_, _ = s.store.DB.Exec(`UPDATE organizations SET description = ?, updated_at = ? WHERE id = ?`, strings.TrimSpace(*req.Description), now, orgID)
	}
	if u.HasGlobalNetworkScope() {
		if req.MaxNetworks != nil {
			var v any
			if *req.MaxNetworks > 0 {
				v = *req.MaxNetworks
			}
			_, _ = s.store.DB.Exec(`UPDATE organizations SET max_networks = ?, updated_at = ? WHERE id = ?`, v, now, orgID)
		}
		if req.MaxMembersPerNetwork != nil {
			var v any
			if *req.MaxMembersPerNetwork > 0 {
				v = *req.MaxMembersPerNetwork
			}
			_, _ = s.store.DB.Exec(`UPDATE organizations SET max_members_per_network = ?, updated_at = ? WHERE id = ?`, v, now, orgID)
		}
	}
	s.logAudit(r, u, orgID, "", "ORG_UPDATED", orgID, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDeleteOrg(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	orgID := r.PathValue("orgId")
	myRole, ok := s.checkOrgRole(u, orgID)
	if !ok || myRole != auth.OrgRoleOwner {
		writeError(w, http.StatusForbidden, "仅组织所有者或系统管理员可解散组织")
		return
	}
	var netCnt int
	_ = s.store.DB.QueryRow(`SELECT COUNT(*) FROM networks WHERE organization_id = ?`, orgID).Scan(&netCnt)
	if netCnt > 0 {
		writeError(w, http.StatusConflict, "组织下仍有网络，请先转移或删除组织内网络")
		return
	}
	_, _ = s.store.DB.Exec(`DELETE FROM organizations WHERE id = ?`, orgID)
	s.logAudit(r, u, orgID, "", "ORG_DELETED", orgID, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAddOrgMember(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	orgID := r.PathValue("orgId")
	myRole, ok := s.checkOrgRole(u, orgID)
	if !ok || (myRole != auth.OrgRoleOwner && myRole != auth.OrgRoleAdmin) {
		writeError(w, http.StatusForbidden, "仅组织管理员可添加成员")
		return
	}
	var req struct {
		Identifier string `json:"identifier"` // email or username
		Role       string `json:"role"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	role := req.Role
	if role != auth.OrgRoleAdmin && role != auth.OrgRoleUser && role != auth.OrgRoleReadOnly {
		role = auth.OrgRoleUser
	}
	var targetUID string
	err := s.store.DB.QueryRow(`SELECT id FROM users WHERE LOWER(email) = LOWER(?) OR LOWER(username) = LOWER(?)`,
		strings.TrimSpace(req.Identifier), strings.TrimSpace(req.Identifier)).Scan(&targetUID)
	if err != nil {
		writeError(w, http.StatusNotFound, "未找到该用户（请确认用户名或邮箱，或使用邀请链接）")
		return
	}
	_, err = s.store.DB.Exec(`
		INSERT INTO organization_members (organization_id, user_id, role, joined_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(organization_id, user_id) DO UPDATE SET role = CASE WHEN organization_members.role = 'OWNER' THEN 'OWNER' ELSE excluded.role END
	`, orgID, targetUID, role, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "添加组织成员失败")
		return
	}
	s.logAudit(r, u, orgID, "", "ORG_MEMBER_ADDED", req.Identifier, map[string]any{"role": role})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleUpdateOrgMemberRole(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	orgID := r.PathValue("orgId")
	targetUID := r.PathValue("userId")
	myRole, ok := s.checkOrgRole(u, orgID)
	if !ok || (myRole != auth.OrgRoleOwner && myRole != auth.OrgRoleAdmin) {
		writeError(w, http.StatusForbidden, "无权修改组织成员角色")
		return
	}
	var curRole string
	if err := s.store.DB.QueryRow(`SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?`, orgID, targetUID).Scan(&curRole); err != nil {
		writeError(w, http.StatusNotFound, "成员不在该组织中")
		return
	}
	if curRole == auth.OrgRoleOwner {
		writeError(w, http.StatusForbidden, "无法修改组织所有者的角色")
		return
	}
	var req struct {
		Role string `json:"role"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	if req.Role != auth.OrgRoleAdmin && req.Role != auth.OrgRoleUser && req.Role != auth.OrgRoleReadOnly {
		writeError(w, http.StatusBadRequest, "无效的组织角色")
		return
	}
	_, _ = s.store.DB.Exec(`UPDATE organization_members SET role = ? WHERE organization_id = ? AND user_id = ?`, req.Role, orgID, targetUID)
	s.logAudit(r, u, orgID, "", "ORG_MEMBER_ROLE_CHANGED", targetUID, map[string]any{"role": req.Role})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleRemoveOrgMember(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	orgID := r.PathValue("orgId")
	targetUID := r.PathValue("userId")
	myRole, ok := s.checkOrgRole(u, orgID)
	if !ok || (myRole != auth.OrgRoleOwner && myRole != auth.OrgRoleAdmin && targetUID != u.ID) {
		writeError(w, http.StatusForbidden, "无权移除成员")
		return
	}
	var curRole string
	if err := s.store.DB.QueryRow(`SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?`, orgID, targetUID).Scan(&curRole); err == nil && curRole == auth.OrgRoleOwner {
		writeError(w, http.StatusForbidden, "无法移除组织所有者")
		return
	}
	_, _ = s.store.DB.Exec(`DELETE FROM organization_members WHERE organization_id = ? AND user_id = ?`, orgID, targetUID)
	s.logAudit(r, u, orgID, "", "ORG_MEMBER_REMOVED", targetUID, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleCreateOrgInvite(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	orgID := r.PathValue("orgId")
	myRole, ok := s.checkOrgRole(u, orgID)
	if !ok || (myRole != auth.OrgRoleOwner && myRole != auth.OrgRoleAdmin) {
		writeError(w, http.StatusForbidden, "仅组织管理员可创建邀请")
		return
	}
	var req struct {
		Email       string `json:"email"`
		OrgRole     string `json:"orgRole"`
		MaxUses     int    `json:"maxUses"`
		ExpiresDays int    `json:"expiresDays"`
		SendMail    bool   `json:"sendMail"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	if req.OrgRole != auth.OrgRoleAdmin && req.OrgRole != auth.OrgRoleUser && req.OrgRole != auth.OrgRoleReadOnly {
		req.OrgRole = auth.OrgRoleUser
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
		INSERT INTO invitations (token, email, role, organization_id, org_role, max_uses, invited_by_id, expires_at, created_at)
		VALUES (?, ?, 'USER', ?, ?, ?, ?, ?, ?)
	`, tok, strings.ToLower(strings.TrimSpace(req.Email)), orgID, req.OrgRole, req.MaxUses, u.ID, exp, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "创建邀请失败")
		return
	}
	inviteURL := fmt.Sprintf("%s/register?invite=%s", s.requestOrigin(r), tok)
	if req.SendMail && strings.TrimSpace(req.Email) != "" {
		mcfg, siteName, _ := s.loadMailConfig()
		if mcfg.Host != "" {
			var orgName string
			_ = s.store.DB.QueryRow(`SELECT name FROM organizations WHERE id = ?`, orgID).Scan(&orgName)
			subj, html := s.renderMailTemplate(mail.TplInviteOrg, siteName, map[string]string{
				"siteName":    siteName,
				"inviterName": u.Name,
				"orgName":     orgName,
				"expiresDays": fmt.Sprintf("%d", req.ExpiresDays),
			}, inviteURL)
			go func() {
				_ = mail.SendHTML(mcfg, strings.TrimSpace(req.Email), subj, html)
			}()
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{"token": tok, "url": inviteURL, "expiresAt": exp})
}

func (s *Server) handleOrgAuditLogs(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	orgID := r.PathValue("orgId")
	if _, ok := s.checkOrgRole(u, orgID); !ok {
		writeError(w, http.StatusForbidden, "无权访问组织审计日志")
		return
	}
	rows, err := s.store.DB.Query(`
		SELECT id, actor_name, nwid, action, target, detail_json, ip_address, created_at
		FROM audit_logs WHERE organization_id = ? ORDER BY id DESC LIMIT 100
	`, orgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询审计日志失败")
		return
	}
	defer rows.Close()
	logs := []map[string]any{}
	for rows.Next() {
		var id int64
		var actor, nwid, action, target, detail, ip, created string
		if rows.Scan(&id, &actor, &nwid, &action, &target, &detail, &ip, &created) == nil {
			logs = append(logs, map[string]any{
				"id": id, "actorName": actor, "nwid": nwid, "action": action,
				"target": target, "detail": detail, "ipAddress": ip, "createdAt": created,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

func nullIntPtr(n sql.NullInt64) any {
	if n.Valid {
		return n.Int64
	}
	return nil
}
