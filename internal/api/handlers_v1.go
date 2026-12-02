// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/KingwithQueen/ZTONET/internal/auth"
)

// Public automation REST API (/api/v1/*) authenticated via Bearer / X-API-Key.

func (s *Server) handleV1Status(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"version":    s.version,
		"user":       map[string]any{"id": u.ID, "username": u.Username, "role": u.Role},
		"controller": s.monitor.Health(),
	})
}

func (s *Server) handleV1ListNetworks(w http.ResponseWriter, r *http.Request) {
	s.handleListNetworks(w, r)
}

func (s *Server) handleV1CreateNetwork(w http.ResponseWriter, r *http.Request) {
	s.handleCreateNetwork(w, r)
}

func (s *Server) handleV1GetNetwork(w http.ResponseWriter, r *http.Request) {
	s.handleGetNetwork(w, r)
}

func (s *Server) handleV1UpdateNetwork(w http.ResponseWriter, r *http.Request) {
	s.handleUpdateNetwork(w, r)
}

func (s *Server) handleV1DeleteNetwork(w http.ResponseWriter, r *http.Request) {
	s.handleDeleteNetwork(w, r)
}

func (s *Server) handleV1ListMembers(w http.ResponseWriter, r *http.Request) {
	s.handleListMembers(w, r)
}

func (s *Server) handleV1GetMember(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	nwid := r.PathValue("nwid")
	nodeID := strings.ToLower(strings.TrimSpace(r.PathValue("nodeId")))
	acc, err := auth.CheckNetworkAccess(r.Context(), s.store, u, nwid)
	if err != nil || !acc.CanRead {
		writeError(w, http.StatusForbidden, "无权访问该网络成员")
		return
	}
	var name, desc, ipJSON, conStatus, phys string
	var authInt, delInt, noAutoInt, bridgeInt, lat int
	var lastSeenMs int64
	err = s.store.DB.QueryRow(`
		SELECT name, description, authorized, deleted, ip_assignments_json,
		       no_auto_assign_ips, active_bridge, con_status, physical_address, latency, last_seen_ms
		FROM network_members WHERE nwid = ? AND node_id = ?
	`, nwid, nodeID).Scan(&name, &desc, &authInt, &delInt, &ipJSON, &noAutoInt, &bridgeInt, &conStatus, &phys, &lat, &lastSeenMs)
	if err != nil {
		writeError(w, http.StatusNotFound, "成员不存在")
		return
	}
	var ips []string
	_ = json.Unmarshal([]byte(ipJSON), &ips)
	if ips == nil {
		ips = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nodeId":          nodeID,
		"nwid":            nwid,
		"name":            name,
		"description":     desc,
		"authorized":      authInt == 1,
		"deleted":         delInt == 1,
		"ipAssignments":   ips,
		"noAutoAssignIps": noAutoInt == 1,
		"activeBridge":    bridgeInt == 1,
		"online":          conStatus != "OFFLINE",
		"conStatus":       conStatus,
		"physicalAddress": phys,
		"latency":         lat,
		"lastSeenMs":      lastSeenMs,
		"lastSeen":        formatEpochRFC3339(lastSeenMs),
	})
}

func (s *Server) handleV1UpdateMember(w http.ResponseWriter, r *http.Request) {
	s.handleUpdateMember(w, r)
}

func (s *Server) handleV1DeleteMember(w http.ResponseWriter, r *http.Request) {
	s.handleDeleteMemberPermanent(w, r)
}

func (s *Server) handleV1ListOrgs(w http.ResponseWriter, r *http.Request) {
	s.handleListOrgs(w, r)
}

func formatEpochRFC3339(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}
