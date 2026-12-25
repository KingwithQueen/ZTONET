// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package api

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/KingwithQueen/ZTONET/internal/auth"
	"github.com/KingwithQueen/ZTONET/internal/monitor"
	"github.com/KingwithQueen/ZTONET/internal/ztclient"
)

var nodeIDRegex = regexp.MustCompile(`^[0-9a-fA-F]{10}$`)

func (s *Server) handleListMembers(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanRead {
		writeError(w, http.StatusForbidden, "无权查看该网络成员")
		return
	}

	if r.URL.Query().Get("sync") == "1" {
		s.monitor.ReconcileNetworkSync(r.Context(), nwid)
	}

	showStashed := r.URL.Query().Get("stashed") == "1"
	delFlag := 0
	if showStashed {
		delFlag = 1
	}

	// Preload member notations map
	notMap := map[string][]map[string]any{}
	nRows, err := s.store.DB.Query(`
		SELECT mn.node_id, nn.id, nn.name, nn.color
		FROM member_notations mn
		JOIN network_notations nn ON nn.id = mn.notation_id
		WHERE mn.nwid = ?
	`, nwid)
	if err == nil {
		for nRows.Next() {
			var nodeID, nName, color string
			var nID int64
			if nRows.Scan(&nodeID, &nID, &nName, &color) == nil {
				notMap[nodeID] = append(notMap[nodeID], map[string]any{
					"id": nID, "name": nName, "color": color,
				})
			}
		}
		nRows.Close()
	}

	rows, err := s.store.DB.Query(`
		SELECT node_id, name, description, notes, authorized, deleted,
		       ip_assignments_json, no_auto_assign_ips, active_bridge,
		       tags_json, capabilities_json, revision,
		       v_major, v_minor, v_rev, v_proto,
		       last_seen_ms, last_online_at_ms, last_offline_at_ms,
		       last_authorized_time_ms, last_deauthorized_time_ms,
		       con_status, physical_address, latency, creation_time_ms
		FROM network_members
		WHERE nwid = ? AND deleted = ?
		ORDER BY
		  CASE con_status
		    WHEN 'CONTROLLER' THEN 0
		    WHEN 'DIRECT_LAN' THEN 0
		    WHEN 'DIRECT_WAN' THEN 0
		    WHEN 'RELAY' THEN 1
		    ELSE 2
		  END,
		  node_id ASC
	`, nwid, delFlag)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询成员列表失败")
		return
	}
	defer rows.Close()

	health := s.monitor.Health()
	nowMs := time.Now().UnixMilli()
	if health.ControllerClockMs > 0 {
		nowMs = health.ControllerClockMs
	}

	members := []map[string]any{}
	var onlineCount, directCount, relayCount, authCount, pendingCount int

	for rows.Next() {
		var nodeID, name, desc, notes, ipJSON, tagsJSON, capsJSON, conStatus, phys string
		var authInt, delInt, noAutoInt, bridgeInt int
		var rev, lastSeenMs, lastOnMs, lastOffMs, lastAuthMs, lastDeauthMs, crMs int64
		var vMaj, vMin, vRev, vProto, lat int
		if err := rows.Scan(
			&nodeID, &name, &desc, &notes, &authInt, &delInt,
			&ipJSON, &noAutoInt, &bridgeInt,
			&tagsJSON, &capsJSON, &rev,
			&vMaj, &vMin, &vRev, &vProto,
			&lastSeenMs, &lastOnMs, &lastOffMs,
			&lastAuthMs, &lastDeauthMs,
			&conStatus, &phys, &lat, &crMs,
		); err != nil {
			continue
		}

		var ips []string
		var tags [][]int64
		var caps []int64
		_ = json.Unmarshal([]byte(ipJSON), &ips)
		_ = json.Unmarshal([]byte(tagsJSON), &tags)
		_ = json.Unmarshal([]byte(capsJSON), &caps)
		if ips == nil {
			ips = []string{}
		}
		if tags == nil {
			tags = [][]int64{}
		}
		if caps == nil {
			caps = []int64{}
		}

		online := conStatus != string(monitor.StatusOffline)
		if online {
			onlineCount++
			if conStatus == string(monitor.StatusRelay) {
				relayCount++
			} else {
				directCount++
			}
		}
		if authInt == 1 {
			authCount++
		} else {
			pendingCount++
		}

		versionStr := ""
		if vMaj >= 0 {
			versionStr = fmt.Sprintf("%d.%d.%d", vMaj, vMin, vRev)
		}

		var offlineDurationMs int64
		offlineText := ""
		if !online && lastSeenMs > 0 && nowMs > lastSeenMs {
			offlineDurationMs = nowMs - lastSeenMs
			offlineText = monitor.FormatOfflineDurationCN(offlineDurationMs)
		}

		nots := notMap[nodeID]
		if nots == nil {
			nots = []map[string]any{}
		}

		members = append(members, map[string]any{
			"nodeId":               nodeID,
			"nwid":                 nwid,
			"name":                 name,
			"description":          desc,
			"notes":                notes,
			"authorized":           authInt == 1,
			"deleted":              delInt == 1,
			"ipAssignments":        ips,
			"noAutoAssignIps":      noAutoInt == 1,
			"activeBridge":         bridgeInt == 1,
			"tags":                 tags,
			"capabilities":         caps,
			"revision":             rev,
			"version":              versionStr,
			"vMajor":               vMaj,
			"vMinor":               vMin,
			"vRev":                 vRev,
			"vProto":               vProto,
			"online":               online,
			"conStatus":            conStatus,
			"physicalAddress":      phys,
			"latency":              lat,
			"lastSeenMs":           lastSeenMs,
			"lastOnlineAtMs":       lastOnMs,
			"lastOfflineAtMs":      lastOffMs,
			"offlineDurationMs":    offlineDurationMs,
			"offlineDurationText":  offlineText,
			"lastAuthorizedTimeMs": lastAuthMs,
			"creationTimeMs":       crMs,
			"notations":            nots,
		})
	}

	var stashedCount int
	_ = s.store.DB.QueryRow(`SELECT COUNT(*) FROM network_members WHERE nwid = ? AND deleted = 1`, nwid).Scan(&stashedCount)

	writeJSON(w, http.StatusOK, map[string]any{
		"members":           members,
		"serverNowMs":       nowMs,
		"telemetryExtended": health.TelemetryExtended,
		"summary": map[string]int{
			"total":      len(members),
			"online":     onlineCount,
			"offline":    len(members) - onlineCount,
			"direct":     directCount,
			"relay":      relayCount,
			"authorized": authCount,
			"pending":    pendingCount,
			"stashed":    stashedCount,
		},
	})
}

func (s *Server) handleAddMember(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanWrite {
		writeError(w, http.StatusForbidden, "无权添加成员")
		return
	}
	var req struct {
		NodeID      string `json:"nodeId"`
		Name        string `json:"name"`
		Description string `json:"description"`
		Authorized  *bool  `json:"authorized"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数格式错误")
		return
	}
	nodeID := strings.ToLower(strings.TrimSpace(req.NodeID))
	if !nodeIDRegex.MatchString(nodeID) {
		writeError(w, http.StatusBadRequest, "ZeroTier 节点 ID 必须为 10 位十六进制字符")
		return
	}
	authVal := true
	if req.Authorized != nil {
		authVal = *req.Authorized
	}

	addPatch := map[string]any{
		"authorized": authVal,
		"name":       strings.TrimSpace(req.Name),
	}
	if desc := strings.TrimSpace(req.Description); desc != "" {
		addPatch["description"] = desc
	}
	cm, err := s.zt.UpdateMember(r.Context(), nwid, nodeID, addPatch)
	if err != nil {
		writeError(w, http.StatusBadGateway, "向控制器添加节点失败："+err.Error())
		return
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	ipBytes, _ := json.Marshal(cm.IPAssignments)
	if string(ipBytes) == "null" {
		ipBytes = []byte("[]")
	}
	_, _ = s.store.DB.Exec(`
		INSERT INTO network_members (nwid, node_id, name, description, authorized, deleted, ip_assignments_json, creation_time_ms, updated_at)
		VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)
		ON CONFLICT(nwid, node_id) DO UPDATE SET
			name = CASE WHEN excluded.name != '' THEN excluded.name ELSE network_members.name END,
			description = CASE WHEN excluded.description != '' THEN excluded.description ELSE network_members.description END,
			authorized = excluded.authorized,
			deleted = 0,
			updated_at = excluded.updated_at
	`, nwid, nodeID, strings.TrimSpace(req.Name), strings.TrimSpace(req.Description), boolToIntLocal(authVal), string(ipBytes), time.Now().UnixMilli(), now)

	s.logAudit(r, u, acc.OrgID, nwid, "MEMBER_ADDED", nodeID, map[string]any{"authorized": authVal})
	s.monitor.ReconcileNetworkSync(r.Context(), nwid)
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "nodeId": nodeID})
}

func (s *Server) handleUpdateMember(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	nodeID := strings.ToLower(strings.TrimSpace(r.PathValue("nodeId")))
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanWrite {
		writeError(w, http.StatusForbidden, "无权修改该成员")
		return
	}

	var req struct {
		Name            *string   `json:"name"`
		Description     *string   `json:"description"`
		Notes           *string   `json:"notes"`
		Authorized      *bool     `json:"authorized"`
		ActiveBridge    *bool     `json:"activeBridge"`
		NoAutoAssignIPs *bool     `json:"noAutoAssignIps"`
		IPAssignments   *[]string `json:"ipAssignments"`
		AutoAssignNewIP bool      `json:"autoAssignNewIp"`
		Tags            [][]int64 `json:"tags"`
		Capabilities    []int64   `json:"capabilities"`
		NotationIDs     []int64   `json:"notationIds"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "参数格式错误")
		return
	}

	ctrlPatch := map[string]any{}
	if req.Authorized != nil {
		ctrlPatch["authorized"] = *req.Authorized
	}
	if req.ActiveBridge != nil {
		ctrlPatch["activeBridge"] = *req.ActiveBridge
	}
	if req.NoAutoAssignIPs != nil {
		ctrlPatch["noAutoAssignIps"] = *req.NoAutoAssignIPs
	}
	if req.Name != nil {
		ctrlPatch["name"] = strings.TrimSpace(*req.Name)
	}
	if req.Description != nil {
		ctrlPatch["description"] = strings.TrimSpace(*req.Description)
	}
	if req.Tags != nil {
		ctrlPatch["tags"] = req.Tags
	}
	if req.Capabilities != nil {
		ctrlPatch["capabilities"] = req.Capabilities
	}

	if req.AutoAssignNewIP {
		newIP, err := s.pickFreeIPv4(r, nwid)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		var curIPs []string
		if curM, err := s.zt.GetMember(r.Context(), nwid, nodeID); err == nil && curM != nil {
			curIPs = curM.IPAssignments
		}
		curIPs = append(curIPs, newIP)
		ctrlPatch["ipAssignments"] = curIPs
	} else if req.IPAssignments != nil {
		clean := make([]string, 0, len(*req.IPAssignments))
		for _, ip := range *req.IPAssignments {
			ip = strings.TrimSpace(ip)
			if ip == "" {
				continue
			}
			if net.ParseIP(ip) == nil {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("无效的 IP 地址: %q", ip))
				return
			}
			clean = append(clean, ip)
		}
		ctrlPatch["ipAssignments"] = clean
	}

	var updatedCM *ztclient.ControllerMember
	if len(ctrlPatch) > 0 {
		updatedCM, err = s.zt.UpdateMember(r.Context(), nwid, nodeID, ctrlPatch)
		if err != nil {
			writeError(w, http.StatusBadGateway, "更新控制器成员失败："+err.Error())
			return
		}
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	if req.Name != nil {
		_, _ = s.store.DB.Exec(`UPDATE network_members SET name = ?, updated_at = ? WHERE nwid = ? AND node_id = ?`, strings.TrimSpace(*req.Name), now, nwid, nodeID)
	}
	if req.Description != nil {
		_, _ = s.store.DB.Exec(`UPDATE network_members SET description = ?, updated_at = ? WHERE nwid = ? AND node_id = ?`, strings.TrimSpace(*req.Description), now, nwid, nodeID)
	}
	if req.Notes != nil {
		_, _ = s.store.DB.Exec(`UPDATE network_members SET notes = ?, updated_at = ? WHERE nwid = ? AND node_id = ?`, *req.Notes, now, nwid, nodeID)
	}
	if updatedCM != nil {
		ipB, _ := json.Marshal(nonNilStringsLocal(updatedCM.IPAssignments))
		tagsB, _ := json.Marshal(nonNilTagsLocal(updatedCM.Tags))
		capsB, _ := json.Marshal(nonNilInt64sLocal(updatedCM.Capabilities))
		_, _ = s.store.DB.Exec(`
			UPDATE network_members SET
				authorized = ?, active_bridge = ?, no_auto_assign_ips = ?,
				ip_assignments_json = ?, tags_json = ?, capabilities_json = ?,
				revision = ?, last_authorized_time_ms = ?, last_deauthorized_time_ms = ?,
				updated_at = ?
			WHERE nwid = ? AND node_id = ?
		`, boolToIntLocal(updatedCM.Authorized), boolToIntLocal(updatedCM.ActiveBridge), boolToIntLocal(updatedCM.NoAutoAssignIPs),
			string(ipB), string(tagsB), string(capsB),
			updatedCM.Revision, updatedCM.LastAuthorizedTime, updatedCM.LastDeauthorizedTime,
			now, nwid, nodeID)
	}

	if req.NotationIDs != nil {
		_, _ = s.store.DB.Exec(`DELETE FROM member_notations WHERE nwid = ? AND node_id = ?`, nwid, nodeID)
		for _, nid := range req.NotationIDs {
			_, _ = s.store.DB.Exec(`INSERT OR IGNORE INTO member_notations (nwid, node_id, notation_id) VALUES (?, ?, ?)`, nwid, nodeID, nid)
		}
	}

	s.logAudit(r, u, acc.OrgID, nwid, "MEMBER_UPDATED", nodeID, ctrlPatch)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "member": updatedCM})
}

func (s *Server) handleStashMember(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	nodeID := strings.ToLower(strings.TrimSpace(r.PathValue("nodeId")))
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanWrite {
		writeError(w, http.StatusForbidden, "无权隐藏该成员")
		return
	}
	// Deauthorize on controller when stashing for safety.
	_, _ = s.zt.UpdateMember(r.Context(), nwid, nodeID, map[string]any{"authorized": false})
	_, _ = s.store.DB.Exec(`UPDATE network_members SET deleted = 1, authorized = 0, updated_at = ? WHERE nwid = ? AND node_id = ?`,
		time.Now().UTC().Format(time.RFC3339Nano), nwid, nodeID)
	s.logAudit(r, u, acc.OrgID, nwid, "MEMBER_STASHED", nodeID, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleRestoreMember(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	nodeID := strings.ToLower(strings.TrimSpace(r.PathValue("nodeId")))
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanWrite {
		writeError(w, http.StatusForbidden, "无权恢复该成员")
		return
	}
	_, _ = s.store.DB.Exec(`UPDATE network_members SET deleted = 0, updated_at = ? WHERE nwid = ? AND node_id = ?`,
		time.Now().UTC().Format(time.RFC3339Nano), nwid, nodeID)
	s.logAudit(r, u, acc.OrgID, nwid, "MEMBER_RESTORED", nodeID, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDeleteMemberPermanent(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	nodeID := strings.ToLower(strings.TrimSpace(r.PathValue("nodeId")))
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanWrite {
		writeError(w, http.StatusForbidden, "无权删除该成员")
		return
	}
	_, _ = s.zt.UpdateMember(r.Context(), nwid, nodeID, map[string]any{"authorized": false})
	if err := s.zt.DeleteMember(r.Context(), nwid, nodeID); err != nil {
		if apiErr, ok := err.(*ztclient.APIError); !ok || apiErr.StatusCode != 404 {
			writeError(w, http.StatusBadGateway, "控制器删除成员失败："+err.Error())
			return
		}
	}
	_, _ = s.store.DB.Exec(`DELETE FROM network_members WHERE nwid = ? AND node_id = ?`, nwid, nodeID)
	s.logAudit(r, u, acc.OrgID, nwid, "MEMBER_DELETED", nodeID, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMemberStatusEvents(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	nodeID := strings.ToLower(strings.TrimSpace(r.PathValue("nodeId")))
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanRead {
		writeError(w, http.StatusForbidden, "无权访问")
		return
	}

	rows, err := s.store.DB.Query(`
		SELECT id, from_status, to_status, physical_address, latency, created_at
		FROM member_status_events
		WHERE node_id = ? AND (nwid = ? OR nwid = '')
		ORDER BY id DESC LIMIT 100
	`, nodeID, nwid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询状态历史失败")
		return
	}
	defer rows.Close()
	events := []map[string]any{}
	for rows.Next() {
		var id int64
		var fromS, toS, phys, createdAt string
		var lat int
		if rows.Scan(&id, &fromS, &toS, &phys, &lat, &createdAt) == nil {
			events = append(events, map[string]any{
				"id":              id,
				"fromStatus":      fromS,
				"toStatus":        toS,
				"physicalAddress": phys,
				"latency":         lat,
				"createdAt":       createdAt,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) pickFreeIPv4(r *http.Request, nwid string) (string, error) {
	ctrlNet, err := s.zt.GetNetwork(r.Context(), nwid)
	if err != nil || len(ctrlNet.IPAssignmentPools) == 0 {
		return "", fmt.Errorf("请先为网络配置 IPv4 地址池")
	}
	used := map[string]bool{}
	rows, err := s.store.DB.Query(`SELECT ip_assignments_json FROM network_members WHERE nwid = ?`, nwid)
	if err == nil {
		for rows.Next() {
			var j string
			if rows.Scan(&j) == nil {
				var ips []string
				_ = json.Unmarshal([]byte(j), &ips)
				for _, ip := range ips {
					used[ip] = true
				}
			}
		}
		rows.Close()
	}

	for _, pool := range ctrlNet.IPAssignmentPools {
		sIP := net.ParseIP(pool.IPRangeStart).To4()
		eIP := net.ParseIP(pool.IPRangeEnd).To4()
		if sIP == nil || eIP == nil {
			continue
		}
		start := binary.BigEndian.Uint32(sIP)
		end := binary.BigEndian.Uint32(eIP)
		if end < start {
			continue
		}
		// Limit scan to reasonable count
		limit := end
		if end-start > 65536 {
			limit = start + 65536
		}
		for cur := start; cur <= limit; cur++ {
			var buf [4]byte
			binary.BigEndian.PutUint32(buf[:], cur)
			cand := net.IP(buf[:]).String()
			if !used[cand] {
				return cand, nil
			}
		}
	}
	return "", fmt.Errorf("地址池中已无可用 IPv4 地址")
}

func boolToIntLocal(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nonNilStringsLocal(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilTagsLocal(t [][]int64) [][]int64 {
	if t == nil {
		return [][]int64{}
	}
	return t
}

func nonNilInt64sLocal(v []int64) []int64 {
	if v == nil {
		return []int64{}
	}
	return v
}
