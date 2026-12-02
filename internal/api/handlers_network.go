// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package api

import (
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/KingwithQueen/ZTONET/internal/auth"
	"github.com/KingwithQueen/ZTONET/internal/crypto"
	"github.com/KingwithQueen/ZTONET/internal/rulecompiler"
	"github.com/KingwithQueen/ZTONET/internal/ztclient"
)

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)

	// Accessible networks filter
	netQuery, netArgs := accessibleNetworksSQL(u)
	rows, err := s.store.DB.Query(`
		SELECT n.nwid, n.name, n.description, n.organization_id,
		       COALESCE(o.name, '') AS org_name,
		       (SELECT COUNT(*) FROM network_members m WHERE m.nwid = n.nwid AND m.deleted = 0) AS total_members,
		       (SELECT COUNT(*) FROM network_members m WHERE m.nwid = n.nwid AND m.deleted = 0 AND m.authorized = 1) AS auth_members,
		       (SELECT COUNT(*) FROM network_members m WHERE m.nwid = n.nwid AND m.deleted = 0 AND m.con_status != 'OFFLINE') AS online_members,
		       (SELECT COUNT(*) FROM network_members m WHERE m.nwid = n.nwid AND m.deleted = 0 AND m.authorized = 0) AS pending_members
		FROM networks n
		LEFT JOIN organizations o ON o.id = n.organization_id
		WHERE `+netQuery+`
		ORDER BY n.created_at DESC
	`, netArgs...)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "加载概览数据失败")
		return
	}
	defer rows.Close()

	var totalNets, totalMembers, onlineMembers, pendingMembers, directCount, relayCount int
	var networks []map[string]any
	var nwids []string
	for rows.Next() {
		var nwid, name, desc, orgName string
		var orgID sql.NullString
		var tot, authCnt, onCnt, pendCnt int
		if rows.Scan(&nwid, &name, &desc, &orgID, &orgName, &tot, &authCnt, &onCnt, &pendCnt) == nil {
			totalNets++
			totalMembers += tot
			onlineMembers += onCnt
			pendingMembers += pendCnt
			nwids = append(nwids, nwid)
			networks = append(networks, map[string]any{
				"nwid":            nwid,
				"name":            name,
				"description":     desc,
				"organizationId":  orgID.String,
				"orgName":         orgName,
				"totalMembers":    tot,
				"authorizedCount": authCnt,
				"onlineCount":     onCnt,
				"pendingCount":    pendCnt,
			})
		}
	}
	if networks == nil {
		networks = []map[string]any{}
	}

	// Count direct vs relay across accessible networks
	if len(nwids) > 0 {
		ph, args := sqlInClause(nwids)
		_ = s.store.DB.QueryRow(`SELECT COUNT(*) FROM network_members WHERE nwid IN (`+ph+`) AND deleted = 0 AND con_status IN ('DIRECT_LAN','DIRECT_WAN','CONTROLLER')`, args...).Scan(&directCount)
		_ = s.store.DB.QueryRow(`SELECT COUNT(*) FROM network_members WHERE nwid IN (`+ph+`) AND deleted = 0 AND con_status = 'RELAY'`, args...).Scan(&relayCount)
	}

	// Pending authorization devices (quick action list like New ZeroTier Central!)
	pendingList := []map[string]any{}
	if len(nwids) > 0 {
		ph, args := sqlInClause(nwids)
		pRows, err := s.store.DB.Query(`
			SELECT m.nwid, n.name, m.node_id, m.name, m.physical_address, m.con_status, m.creation_time_ms
			FROM network_members m
			JOIN networks n ON n.nwid = m.nwid
			WHERE m.nwid IN (`+ph+`) AND m.deleted = 0 AND m.authorized = 0
			ORDER BY m.creation_time_ms DESC LIMIT 15
		`, args...)
		if err == nil {
			for pRows.Next() {
				var nwid, netName, nodeID, memName, phys, st string
				var crMs int64
				if pRows.Scan(&nwid, &netName, &nodeID, &memName, &phys, &st, &crMs) == nil {
					pendingList = append(pendingList, map[string]any{
						"nwid":            nwid,
						"networkName":     netName,
						"nodeId":          nodeID,
						"name":            memName,
						"physicalAddress": phys,
						"conStatus":       st,
						"creationTimeMs":  crMs,
					})
				}
			}
			pRows.Close()
		}
	}

	// Recent status events
	recentEvents := []map[string]any{}
	if len(nwids) > 0 {
		ph, args := sqlInClause(nwids)
		eRows, err := s.store.DB.Query(`
			SELECT e.id, e.nwid, COALESCE(n.name,''), e.node_id, COALESCE(m.name,''), e.from_status, e.to_status, e.physical_address, e.latency, e.created_at
			FROM member_status_events e
			LEFT JOIN networks n ON n.nwid = e.nwid
			LEFT JOIN network_members m ON m.nwid = e.nwid AND m.node_id = e.node_id
			WHERE e.nwid IN (`+ph+`)
			ORDER BY e.id DESC LIMIT 20
		`, args...)
		if err == nil {
			for eRows.Next() {
				var id int64
				var nwid, netName, nodeID, memName, fromS, toS, phys, createdAt string
				var lat int
				if eRows.Scan(&id, &nwid, &netName, &nodeID, &memName, &fromS, &toS, &phys, &lat, &createdAt) == nil {
					recentEvents = append(recentEvents, map[string]any{
						"id":              id,
						"nwid":            nwid,
						"networkName":     netName,
						"nodeId":          nodeID,
						"memberName":      memName,
						"fromStatus":      fromS,
						"toStatus":        toS,
						"physicalAddress": phys,
						"latency":         lat,
						"createdAt":       createdAt,
					})
				}
			}
			eRows.Close()
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"controller": s.monitor.Health(),
		"stats": map[string]any{
			"totalNetworks":  totalNets,
			"totalMembers":   totalMembers,
			"onlineMembers":  onlineMembers,
			"offlineMembers": totalMembers - onlineMembers,
			"directMembers":  directCount,
			"relayMembers":   relayCount,
			"pendingMembers": pendingMembers,
		},
		"networks":       networks,
		"pendingDevices": pendingList,
		"recentEvents":   recentEvents,
	})
}

func (s *Server) handleListNetworks(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	orgFilter := strings.TrimSpace(r.URL.Query().Get("orgId"))
	scope := strings.TrimSpace(r.URL.Query().Get("scope")) // personal | org | all

	whereClause, args := accessibleNetworksSQL(u)
	if orgFilter != "" {
		whereClause = "(" + whereClause + ") AND n.organization_id = ?"
		args = append(args, orgFilter)
	} else if scope == "personal" {
		whereClause = "(" + whereClause + ") AND n.organization_id IS NULL"
	}

	rows, err := s.store.DB.Query(`
		SELECT n.nwid, n.name, n.description, n.author_id, n.organization_id,
		       COALESCE(u.name, '') AS author_name,
		       COALESCE(o.name, '') AS org_name,
		       n.created_at,
		       (SELECT COUNT(*) FROM network_members m WHERE m.nwid = n.nwid AND m.deleted = 0) AS total_members,
		       (SELECT COUNT(*) FROM network_members m WHERE m.nwid = n.nwid AND m.deleted = 0 AND m.authorized = 1) AS auth_members,
		       (SELECT COUNT(*) FROM network_members m WHERE m.nwid = n.nwid AND m.deleted = 0 AND m.con_status != 'OFFLINE') AS online_members,
		       (SELECT COUNT(*) FROM network_members m WHERE m.nwid = n.nwid AND m.deleted = 0 AND m.authorized = 0) AS pending_members
		FROM networks n
		LEFT JOIN users u ON u.id = n.author_id
		LEFT JOIN organizations o ON o.id = n.organization_id
		WHERE `+whereClause+`
		ORDER BY n.created_at DESC
	`, args...)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询网络列表失败")
		return
	}
	defer rows.Close()

	list := []map[string]any{}
	for rows.Next() {
		var nwid, name, desc, authorName, orgName, createdAt string
		var authorID, orgID sql.NullString
		var tot, authCnt, onCnt, pendCnt int
		if rows.Scan(&nwid, &name, &desc, &authorID, &orgID, &authorName, &orgName, &createdAt, &tot, &authCnt, &onCnt, &pendCnt) == nil {
			item := map[string]any{
				"nwid":            nwid,
				"name":            name,
				"description":     desc,
				"authorId":        authorID.String,
				"authorName":      authorName,
				"organizationId":  orgID.String,
				"orgName":         orgName,
				"createdAt":       createdAt,
				"totalMembers":    tot,
				"authorizedCount": authCnt,
				"onlineCount":     onCnt,
				"pendingCount":    pendCnt,
				"private":         true,
				"cidr":            "",
			}
			// Best-effort quick controller info for private/cidr badge
			if ctrlNet, err := s.zt.GetNetwork(r.Context(), nwid); err == nil && ctrlNet != nil {
				item["private"] = ctrlNet.Private
				if len(ctrlNet.Routes) > 0 {
					item["cidr"] = ctrlNet.Routes[0].Target
				}
			}
			list = append(list, item)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"networks": list})
}

func (s *Server) handleCreateNetwork(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	if u.IsReadOnly() {
		writeError(w, http.StatusForbidden, "只读账号无权创建网络")
		return
	}
	var req struct {
		Name           string `json:"name"`
		Description    string `json:"description"`
		OrganizationID string `json:"organizationId"`
		CIDR           string `json:"cidr"`
		Private        *bool  `json:"private"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数格式错误")
		return
	}

	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		req.Name = fmt.Sprintf("新建网络-%s", time.Now().Format("0102-1504"))
	}

	// Quota & permission checks
	if req.OrganizationID != "" {
		if !u.HasGlobalNetworkScope() {
			var orgRole string
			err := s.store.DB.QueryRow(`SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?`, req.OrganizationID, u.ID).Scan(&orgRole)
			if err != nil || orgRole == auth.OrgRoleReadOnly {
				writeError(w, http.StatusForbidden, "您无权在该组织中创建网络")
				return
			}
		}
		var maxNets sql.NullInt64
		if err := s.store.DB.QueryRow(`SELECT max_networks FROM organizations WHERE id = ?`, req.OrganizationID).Scan(&maxNets); err == nil && maxNets.Valid && maxNets.Int64 > 0 {
			var cur int64
			_ = s.store.DB.QueryRow(`SELECT COUNT(*) FROM networks WHERE organization_id = ?`, req.OrganizationID).Scan(&cur)
			if cur >= maxNets.Int64 {
				writeError(w, http.StatusForbidden, fmt.Sprintf("组织网络数已达上限（%d）", maxNets.Int64))
				return
			}
		}
	} else {
		var allowPersonal int
		_ = s.store.DB.QueryRow(`SELECT enable_personal_networks FROM global_settings WHERE id = 1`).Scan(&allowPersonal)
		if allowPersonal != 1 && !u.IsAdminOrAbove() {
			writeError(w, http.StatusForbidden, "系统已禁用个人网络创建，请在组织中创建网络")
			return
		}
		if !u.IsAdminOrAbove() && u.UserGroupID != nil {
			var maxNets int
			if err := s.store.DB.QueryRow(`SELECT max_networks FROM user_groups WHERE id = ?`, *u.UserGroupID).Scan(&maxNets); err == nil && maxNets > 0 {
				var cur int
				_ = s.store.DB.QueryRow(`SELECT COUNT(*) FROM networks WHERE author_id = ? AND organization_id IS NULL`, u.ID).Scan(&cur)
				if cur >= maxNets {
					writeError(w, http.StatusForbidden, fmt.Sprintf("您的个人网络数量已达配额上限（%d）", maxNets))
					return
				}
			}
		}
	}

	// Default CIDR: auto-generate random RFC1918 10.x.y.0/24 if empty.
	cidr := strings.TrimSpace(req.CIDR)
	if cidr == "" {
		bHex, _ := crypto.RandomHex(2)
		var b0, b1 byte = 147, 20
		if len(bHex) == 4 {
			fmt.Sscanf(bHex, "%02x%02x", &b0, &b1)
		}
		cidr = fmt.Sprintf("10.%d.%d.0/24", int(b0)%200+10, int(b1)%240+1)
	}
	poolStart, poolEnd, normCIDR, err := computeCIDRPool(cidr)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	isPrivate := true
	if req.Private != nil {
		isPrivate = *req.Private
	}

	compiled, _ := rulecompiler.Compile(rulecompiler.DefaultRuleSource)
	status, err := s.zt.Status(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, "无法连接 ZeroTier 控制器："+err.Error())
		return
	}

	payload := map[string]any{
		"name":            req.Name,
		"private":         isPrivate,
		"enableBroadcast": true,
		"multicastLimit":  32,
		"mtu":             2800,
		"v4AssignMode":    map[string]bool{"zt": true},
		"v6AssignMode":    map[string]bool{"zt": false, "rfc4193": false, "6plane": false},
		"routes":          []map[string]any{{"target": normCIDR, "via": nil}},
		"ipAssignmentPools": []map[string]string{
			{"ipRangeStart": poolStart, "ipRangeEnd": poolEnd},
		},
		"rules":       compiled.Rules,
		"rulesSource": rulecompiler.DefaultRuleSource,
	}

	ctrlNet, err := s.zt.CreateNetwork(r.Context(), status.Address, payload)
	if err != nil {
		writeError(w, http.StatusBadGateway, "在 ZeroTier 控制器创建网络失败："+err.Error())
		return
	}
	nwid := ctrlNet.ID
	if nwid == "" {
		nwid = ctrlNet.NWID
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	var orgArg any
	if req.OrganizationID != "" {
		orgArg = req.OrganizationID
	}
	_, err = s.store.DB.Exec(`
		INSERT INTO networks (nwid, name, description, author_id, organization_id, flow_rule_source, auto_assign_ip, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
	`, nwid, req.Name, strings.TrimSpace(req.Description), u.ID, orgArg, rulecompiler.DefaultRuleSource, now, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "保存网络元数据失败")
		return
	}

	s.logAudit(r, u, req.OrganizationID, nwid, "NETWORK_CREATED", req.Name, map[string]any{"nwid": nwid, "cidr": normCIDR})
	s.monitor.TriggerSync()

	writeJSON(w, http.StatusCreated, map[string]any{
		"nwid":    nwid,
		"network": ctrlNet,
	})
}

func (s *Server) handleGetNetwork(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanRead {
		writeError(w, http.StatusForbidden, "网络不存在或无权访问")
		return
	}

	var dbName, dbDesc, flowSrc, tagsJSON, capsJSON, createdAt string
	var authorID, orgID sql.NullString
	var autoIP int
	err = s.store.DB.QueryRow(`
		SELECT name, description, author_id, organization_id, flow_rule_source,
		       tags_by_name_json, capabilities_by_name_json, auto_assign_ip, created_at
		FROM networks WHERE nwid = ?
	`, nwid).Scan(&dbName, &dbDesc, &authorID, &orgID, &flowSrc, &tagsJSON, &capsJSON, &autoIP, &createdAt)
	if err != nil {
		writeError(w, http.StatusNotFound, "网络不存在")
		return
	}

	ctrlNet, err := s.zt.GetNetwork(r.Context(), nwid)
	if err != nil {
		writeError(w, http.StatusBadGateway, "读取 ZeroTier 控制器网络配置失败："+err.Error())
		return
	}

	// Merge route notes from SQLite
	noteMap := map[string]string{}
	rRows, err := s.store.DB.Query(`SELECT target, via, notes FROM network_route_notes WHERE nwid = ?`, nwid)
	if err == nil {
		for rRows.Next() {
			var tgt, via, notes string
			if rRows.Scan(&tgt, &via, &notes) == nil {
				noteMap[tgt+"|"+via] = notes
			}
		}
		rRows.Close()
	}

	routesOut := make([]map[string]any, 0, len(ctrlNet.Routes))
	for _, rt := range ctrlNet.Routes {
		viaStr := ""
		if rt.Via != nil {
			viaStr = *rt.Via
		}
		routesOut = append(routesOut, map[string]any{
			"target": rt.Target,
			"via":    rt.Via,
			"notes":  noteMap[rt.Target+"|"+viaStr],
		})
	}

	// Notations
	notations := s.queryNotations(nwid)

	if flowSrc == "" {
		if ctrlNet.RulesSource != "" {
			flowSrc = ctrlNet.RulesSource
		} else {
			flowSrc = rulecompiler.DefaultRuleSource
		}
	}

	var tagsByName, capsByName map[string]any
	_ = json.Unmarshal([]byte(tagsJSON), &tagsByName)
	_ = json.Unmarshal([]byte(capsJSON), &capsByName)
	if tagsByName == nil {
		tagsByName = map[string]any{}
	}
	if capsByName == nil {
		capsByName = map[string]any{}
	}

	var orgName string
	if orgID.Valid && orgID.String != "" {
		_ = s.store.DB.QueryRow(`SELECT name FROM organizations WHERE id = ?`, orgID.String).Scan(&orgName)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"nwid":               nwid,
		"name":               firstNonEmpty(dbName, ctrlNet.Name),
		"description":        dbDesc,
		"authorId":           authorID.String,
		"organizationId":     orgID.String,
		"orgName":            orgName,
		"createdAt":          createdAt,
		"private":            ctrlNet.Private,
		"enableBroadcast":    ctrlNet.EnableBroadcast,
		"multicastLimit":     ctrlNet.MulticastLimit,
		"mtu":                ctrlNet.MTU,
		"revision":           ctrlNet.Revision,
		"v4AssignMode":       ctrlNet.V4AssignMode,
		"v6AssignMode":       ctrlNet.V6AssignMode,
		"ipAssignmentPools":  nonNilPools(ctrlNet.IPAssignmentPools),
		"routes":             routesOut,
		"dns":                ctrlNet.ParseDNS(),
		"flowRuleSource":     flowSrc,
		"rules":              ctrlNet.Rules,
		"tagsByName":         tagsByName,
		"capabilitiesByName": capsByName,
		"notations":          notations,
		"permissions": map[string]bool{
			"canRead":  acc.CanRead,
			"canWrite": acc.CanWrite,
			"canAdmin": acc.CanAdmin,
		},
	})
}

func (s *Server) handleUpdateNetwork(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanWrite {
		writeError(w, http.StatusForbidden, "无权修改该网络配置")
		return
	}

	var req struct {
		Name              *string                `json:"name"`
		Description       *string                `json:"description"`
		Private           *bool                  `json:"private"`
		EnableBroadcast   *bool                  `json:"enableBroadcast"`
		MulticastLimit    *int                   `json:"multicastLimit"`
		MTU               *int                   `json:"mtu"`
		V4AssignMode      *ztclient.V4AssignMode `json:"v4AssignMode"`
		V6AssignMode      *ztclient.V6AssignMode `json:"v6AssignMode"`
		IPAssignmentPools []ztclient.IPPool      `json:"ipAssignmentPools"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数格式错误")
		return
	}

	ctrlPatch := map[string]any{}
	if req.Name != nil {
		ctrlPatch["name"] = strings.TrimSpace(*req.Name)
	}
	if req.Private != nil {
		ctrlPatch["private"] = *req.Private
	}
	if req.EnableBroadcast != nil {
		ctrlPatch["enableBroadcast"] = *req.EnableBroadcast
	}
	if req.MulticastLimit != nil {
		if *req.MulticastLimit < 0 || *req.MulticastLimit > 4096 {
			writeError(w, http.StatusBadRequest, "多播上限应在 0-4096 之间")
			return
		}
		ctrlPatch["multicastLimit"] = *req.MulticastLimit
	}
	if req.MTU != nil {
		if *req.MTU < 1280 || *req.MTU > 10000 {
			writeError(w, http.StatusBadRequest, "MTU 应在 1280-10000 之间")
			return
		}
		ctrlPatch["mtu"] = *req.MTU
	}
	if req.V4AssignMode != nil {
		ctrlPatch["v4AssignMode"] = *req.V4AssignMode
	}
	if req.V6AssignMode != nil {
		ctrlPatch["v6AssignMode"] = *req.V6AssignMode
	}
	if req.IPAssignmentPools != nil {
		for _, p := range req.IPAssignmentPools {
			if net.ParseIP(p.IPRangeStart) == nil || net.ParseIP(p.IPRangeEnd) == nil {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("无效的地址池 IP：%s - %s", p.IPRangeStart, p.IPRangeEnd))
				return
			}
		}
		ctrlPatch["ipAssignmentPools"] = req.IPAssignmentPools
	}

	if len(ctrlPatch) > 0 {
		if _, err := s.zt.UpdateNetwork(r.Context(), nwid, ctrlPatch); err != nil {
			writeError(w, http.StatusBadGateway, "同步控制器失败："+err.Error())
			return
		}
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	if req.Name != nil {
		_, _ = s.store.DB.Exec(`UPDATE networks SET name = ?, updated_at = ? WHERE nwid = ?`, strings.TrimSpace(*req.Name), now, nwid)
	}
	if req.Description != nil {
		_, _ = s.store.DB.Exec(`UPDATE networks SET description = ?, updated_at = ? WHERE nwid = ?`, strings.TrimSpace(*req.Description), now, nwid)
	}

	s.logAudit(r, u, acc.OrgID, nwid, "NETWORK_UPDATED", nwid, ctrlPatch)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleNetworkIPv4Easy(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanWrite {
		writeError(w, http.StatusForbidden, "无权修改该网络配置")
		return
	}
	var req struct {
		CIDR string `json:"cidr"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数格式错误")
		return
	}
	startIP, endIP, normCIDR, err := computeCIDRPool(req.CIDR)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Preserve non-LAN routes (routes with via != nil), replace primary LAN route
	curNet, err := s.zt.GetNetwork(r.Context(), nwid)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	routes := []map[string]any{{"target": normCIDR, "via": nil}}
	for _, rt := range curNet.Routes {
		if rt.Via != nil && *rt.Via != "" {
			routes = append(routes, map[string]any{"target": rt.Target, "via": *rt.Via})
		}
	}

	patch := map[string]any{
		"v4AssignMode": map[string]bool{"zt": true},
		"routes":       routes,
		"ipAssignmentPools": []map[string]string{
			{"ipRangeStart": startIP, "ipRangeEnd": endIP},
		},
	}
	if _, err := s.zt.UpdateNetwork(r.Context(), nwid, patch); err != nil {
		writeError(w, http.StatusBadGateway, "更新 IPv4 网段失败："+err.Error())
		return
	}
	s.logAudit(r, u, acc.OrgID, nwid, "NETWORK_IPV4_EASY", nwid, map[string]any{"cidr": normCIDR})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"cidr":         normCIDR,
		"ipRangeStart": startIP,
		"ipRangeEnd":   endIP,
	})
}

func (s *Server) handleUpdateNetworkRoutes(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanWrite {
		writeError(w, http.StatusForbidden, "无权修改路由")
		return
	}
	var req struct {
		Routes []struct {
			Target string  `json:"target"`
			Via    *string `json:"via"`
			Notes  string  `json:"notes"`
		} `json:"routes"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "路由参数错误")
		return
	}

	ctrlRoutes := make([]map[string]any, 0, len(req.Routes))
	for _, rt := range req.Routes {
		tgt := strings.TrimSpace(rt.Target)
		if _, _, err := net.ParseCIDR(tgt); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("目标网段 CIDR 无效: %q", tgt))
			return
		}
		var viaVal any
		if rt.Via != nil && strings.TrimSpace(*rt.Via) != "" {
			v := strings.TrimSpace(*rt.Via)
			if net.ParseIP(v) == nil {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("网关 IP 无效: %q", v))
				return
			}
			viaVal = v
		}
		ctrlRoutes = append(ctrlRoutes, map[string]any{"target": tgt, "via": viaVal})
	}

	if _, err := s.zt.UpdateNetwork(r.Context(), nwid, map[string]any{"routes": ctrlRoutes}); err != nil {
		writeError(w, http.StatusBadGateway, "更新控制器路由失败："+err.Error())
		return
	}

	// Replace route notes cleanly
	_, _ = s.store.DB.Exec(`DELETE FROM network_route_notes WHERE nwid = ?`, nwid)
	for _, rt := range req.Routes {
		viaStr := ""
		if rt.Via != nil {
			viaStr = strings.TrimSpace(*rt.Via)
		}
		if strings.TrimSpace(rt.Notes) != "" {
			_, _ = s.store.DB.Exec(`INSERT OR REPLACE INTO network_route_notes (nwid, target, via, notes) VALUES (?, ?, ?, ?)`,
				nwid, strings.TrimSpace(rt.Target), viaStr, strings.TrimSpace(rt.Notes))
		}
	}

	s.logAudit(r, u, acc.OrgID, nwid, "NETWORK_ROUTES_UPDATED", nwid, map[string]any{"count": len(ctrlRoutes)})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleUpdateNetworkDNS(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanWrite {
		writeError(w, http.StatusForbidden, "无权修改 DNS 配置")
		return
	}
	var req ztclient.DNSConfig
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "DNS 参数错误")
		return
	}
	req.Domain = strings.TrimSpace(req.Domain)
	cleanServers := make([]string, 0, len(req.Servers))
	for _, srv := range req.Servers {
		srv = strings.TrimSpace(srv)
		if srv == "" {
			continue
		}
		if net.ParseIP(srv) == nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("DNS 服务器 IP 无效: %q", srv))
			return
		}
		cleanServers = append(cleanServers, srv)
	}
	var dnsPayload any = map[string]any{
		"domain":  req.Domain,
		"servers": cleanServers,
	}
	if req.Domain == "" && len(cleanServers) == 0 {
		dnsPayload = map[string]any{"domain": "", "servers": []string{}}
	}
	if _, err := s.zt.UpdateNetwork(r.Context(), nwid, map[string]any{"dns": dnsPayload}); err != nil {
		writeError(w, http.StatusBadGateway, "更新 DNS 失败："+err.Error())
		return
	}
	s.logAudit(r, u, acc.OrgID, nwid, "NETWORK_DNS_UPDATED", nwid, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleCompileFlowRules(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Source string `json:"source"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	res, cerr := rulecompiler.Compile(req.Source)
	if cerr != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":    false,
			"error": cerr,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"result": res,
	})
}

func (s *Server) handleSaveFlowRules(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanWrite {
		writeError(w, http.StatusForbidden, "无权修改流量规则")
		return
	}
	var req struct {
		Source string `json:"source"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	res, cerr := rulecompiler.Compile(req.Source)
	if cerr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":        cerr.Error(),
			"compileError": cerr,
		})
		return
	}

	patch := map[string]any{
		"rules":        res.Rules,
		"capabilities": res.Capabilities,
		"tags":         res.Tags,
		"rulesSource":  req.Source,
	}
	if _, err := s.zt.UpdateNetwork(r.Context(), nwid, patch); err != nil {
		writeError(w, http.StatusBadGateway, "推送流量规则至控制器失败："+err.Error())
		return
	}

	tagsBytes, _ := json.Marshal(res.TagsByName)
	capsBytes, _ := json.Marshal(res.CapabilitiesByName)
	_, _ = s.store.DB.Exec(`
		UPDATE networks SET flow_rule_source = ?, tags_by_name_json = ?, capabilities_by_name_json = ?, updated_at = ?
		WHERE nwid = ?
	`, req.Source, string(tagsBytes), string(capsBytes), time.Now().UTC().Format(time.RFC3339Nano), nwid)

	s.logAudit(r, u, acc.OrgID, nwid, "FLOW_RULES_UPDATED", nwid, map[string]any{"ruleCount": len(res.Rules)})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"result": res,
	})
}

func (s *Server) handleDeleteNetwork(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanAdmin {
		writeError(w, http.StatusForbidden, "无权删除该网络")
		return
	}
	if err := s.zt.DeleteNetwork(r.Context(), nwid); err != nil {
		// Allow DB cleanup if already gone on controller (404)
		if apiErr, ok := err.(*ztclient.APIError); !ok || apiErr.StatusCode != 404 {
			writeError(w, http.StatusBadGateway, "删除控制器网络失败："+err.Error())
			return
		}
	}
	_, _ = s.store.DB.Exec(`DELETE FROM networks WHERE nwid = ?`, nwid)
	s.logAudit(r, u, acc.OrgID, nwid, "NETWORK_DELETED", nwid, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTransferNetwork(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanAdmin {
		writeError(w, http.StatusForbidden, "无权转移该网络归属")
		return
	}
	var req struct {
		OrganizationID string `json:"organizationId"` // empty => transfer to personal
		AuthorID       string `json:"authorId"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}

	var orgArg any
	if req.OrganizationID != "" {
		if !u.HasGlobalNetworkScope() {
			var orgRole string
			err := s.store.DB.QueryRow(`SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?`, req.OrganizationID, u.ID).Scan(&orgRole)
			if err != nil || (orgRole != auth.OrgRoleOwner && orgRole != auth.OrgRoleAdmin) {
				writeError(w, http.StatusForbidden, "您不是目标组织的管理员，无法转入")
				return
			}
		}
		orgArg = req.OrganizationID
	}
	authorID := acc.AuthorID
	if req.AuthorID != "" && u.HasGlobalNetworkScope() {
		authorID = req.AuthorID
	}
	if authorID == "" {
		authorID = u.ID
	}

	_, err = s.store.DB.Exec(`UPDATE networks SET organization_id = ?, author_id = ?, updated_at = ? WHERE nwid = ?`,
		orgArg, authorID, time.Now().UTC().Format(time.RFC3339Nano), nwid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "转移归属失败")
		return
	}
	s.logAudit(r, u, req.OrganizationID, nwid, "NETWORK_TRANSFERRED", nwid, map[string]any{"organizationId": req.OrganizationID})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Network Notations ---

func (s *Server) queryNotations(nwid string) []map[string]any {
	out := []map[string]any{}
	rows, err := s.store.DB.Query(`SELECT id, name, color, description FROM network_notations WHERE nwid = ? ORDER BY id ASC`, nwid)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var name, color, desc string
		if rows.Scan(&id, &name, &color, &desc) == nil {
			out = append(out, map[string]any{"id": id, "name": name, "color": color, "description": desc})
		}
	}
	return out
}

func (s *Server) handleListNotations(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanRead {
		writeError(w, http.StatusForbidden, "无权访问")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"notations": s.queryNotations(nwid)})
}

func (s *Server) handleCreateNotation(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanWrite {
		writeError(w, http.StatusForbidden, "无权创建标签")
		return
	}
	var req struct {
		Name        string `json:"name"`
		Color       string `json:"color"`
		Description string `json:"description"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "标签名称不能为空")
		return
	}
	color := strings.TrimSpace(req.Color)
	if color == "" {
		color = "#D97706"
	}
	res, err := s.store.DB.Exec(`
		INSERT INTO network_notations (nwid, name, color, description, created_at) VALUES (?, ?, ?, ?, ?)
	`, nwid, name, color, strings.TrimSpace(req.Description), time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		writeError(w, http.StatusConflict, "同名标签已存在")
		return
	}
	id, _ := res.LastInsertId()
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "name": name, "color": color, "description": req.Description})
}

func (s *Server) handleDeleteNotation(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	id := r.PathValue("id")
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanWrite {
		writeError(w, http.StatusForbidden, "无权删除标签")
		return
	}
	_, _ = s.store.DB.Exec(`DELETE FROM network_notations WHERE id = ? AND nwid = ?`, id, nwid)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Network Webhooks ---

func (s *Server) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanRead {
		writeError(w, http.StatusForbidden, "无权访问")
		return
	}
	rows, err := s.store.DB.Query(`
		SELECT id, name, description, url, event_types_json, enabled, last_delivery_at, last_status_code, created_at
		FROM webhooks WHERE nwid = ? ORDER BY created_at DESC
	`, nwid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询失败")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, name, desc, uStr, evJSON, createdAt string
		var enabled, code int
		var lastDel sql.NullString
		if rows.Scan(&id, &name, &desc, &uStr, &evJSON, &enabled, &lastDel, &code, &createdAt) == nil {
			var evs []string
			_ = json.Unmarshal([]byte(evJSON), &evs)
			out = append(out, map[string]any{
				"id":             id,
				"name":           name,
				"description":    desc,
				"url":            uStr,
				"eventTypes":     evs,
				"enabled":        enabled == 1,
				"lastDeliveryAt": lastDel.String,
				"lastStatusCode": code,
				"createdAt":      createdAt,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"webhooks": out})
}

func (s *Server) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanAdmin {
		writeError(w, http.StatusForbidden, "无权创建 Webhook")
		return
	}
	var req struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		URL         string   `json:"url"`
		Secret      string   `json:"secret"`
		EventTypes  []string `json:"eventTypes"`
		Enabled     bool     `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	if strings.TrimSpace(req.Name) == "" || !strings.HasPrefix(strings.TrimSpace(req.URL), "http") {
		writeError(w, http.StatusBadRequest, "请填写有效名称和 HTTP/HTTPS 回调地址")
		return
	}
	id, _ := crypto.RandomHex(10)
	evBytes, _ := json.Marshal(req.EventTypes)
	en := 0
	if req.Enabled {
		en = 1
	}
	_, err = s.store.DB.Exec(`
		INSERT INTO webhooks (id, nwid, user_id, name, description, url, secret, event_types_json, enabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, id, nwid, u.ID, strings.TrimSpace(req.Name), strings.TrimSpace(req.Description),
		strings.TrimSpace(req.URL), strings.TrimSpace(req.Secret), string(evBytes), en, time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "创建 Webhook 失败")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id})
}

func (s *Server) handleUpdateWebhook(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	id := r.PathValue("id")
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanAdmin {
		writeError(w, http.StatusForbidden, "无权修改 Webhook")
		return
	}
	var req struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		URL         string   `json:"url"`
		Secret      string   `json:"secret"`
		EventTypes  []string `json:"eventTypes"`
		Enabled     bool     `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	evBytes, _ := json.Marshal(req.EventTypes)
	en := 0
	if req.Enabled {
		en = 1
	}
	_, _ = s.store.DB.Exec(`
		UPDATE webhooks SET name = ?, description = ?, url = ?, secret = CASE WHEN ? != '' THEN ? ELSE secret END,
		       event_types_json = ?, enabled = ?
		WHERE id = ? AND nwid = ?
	`, strings.TrimSpace(req.Name), strings.TrimSpace(req.Description), strings.TrimSpace(req.URL),
		req.Secret, req.Secret, string(evBytes), en, id, nwid)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	id := r.PathValue("id")
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanAdmin {
		writeError(w, http.StatusForbidden, "无权删除 Webhook")
		return
	}
	_, _ = s.store.DB.Exec(`DELETE FROM webhooks WHERE id = ? AND nwid = ?`, id, nwid)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Helpers ---

func accessibleNetworksSQL(u *auth.User) (string, []any) {
	if u.HasGlobalNetworkScope() {
		return "1=1", nil
	}
	if u.IsScopedAdmin() {
		return "(n.nwid IN (SELECT nwid FROM admin_managed_networks WHERE user_id = ?) OR (n.author_id = ? AND n.organization_id IS NULL) OR n.organization_id IN (SELECT organization_id FROM organization_members WHERE user_id = ?))",
			[]any{u.ID, u.ID, u.ID}
	}
	return "(n.author_id = ? AND n.organization_id IS NULL) OR n.organization_id IN (SELECT organization_id FROM organization_members WHERE user_id = ?)",
		[]any{u.ID, u.ID}
}

func sqlInClause(items []string) (string, []any) {
	ph := make([]string, len(items))
	args := make([]any, len(items))
	for i, it := range items {
		ph[i] = "?"
		args[i] = it
	}
	return strings.Join(ph, ","), args
}

func computeCIDRPool(cidr string) (startIP, endIP, normCIDR string, err error) {
	_, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return "", "", "", fmt.Errorf("IPv4 CIDR 格式无效: %q", cidr)
	}
	v4 := ipNet.IP.To4()
	if v4 == nil {
		return "", "", "", fmt.Errorf("简易模式仅支持 IPv4 CIDR: %q", cidr)
	}
	ones, bits := ipNet.Mask.Size()
	if ones < 8 || ones > 30 || bits != 32 {
		return "", "", "", fmt.Errorf("IPv4 掩码应在 /8 到 /30 之间")
	}
	netInt := binary.BigEndian.Uint32(v4)
	maskInt := binary.BigEndian.Uint32(ipNet.Mask)
	bcastInt := netInt | ^maskInt

	var sBuf, eBuf [4]byte
	binary.BigEndian.PutUint32(sBuf[:], netInt+1)
	binary.BigEndian.PutUint32(eBuf[:], bcastInt-1)
	return net.IP(sBuf[:]).String(), net.IP(eBuf[:]).String(), ipNet.String(), nil
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func nonNilPools(p []ztclient.IPPool) []ztclient.IPPool {
	if p == nil {
		return []ztclient.IPPool{}
	}
	return p
}
