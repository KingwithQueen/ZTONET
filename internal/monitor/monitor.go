// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package monitor

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/KingwithQueen/ZTONET/internal/db"
	"github.com/KingwithQueen/ZTONET/internal/ztclient"
)

// LiveMemberSnapshot holds the latest real-time status for one (nwid, nodeID) in memory.
type LiveMemberSnapshot struct {
	NWID            string           `json:"nwid"`
	NodeID          string           `json:"nodeId"`
	Status          ConnectionStatus `json:"conStatus"`
	Online          bool             `json:"online"`
	LastSeenMs      int64            `json:"lastSeenMs"`
	LastOfflineAtMs int64            `json:"lastOfflineAtMs"`
	PhysicalAddress string           `json:"physicalAddress"`
	Latency         int              `json:"latency"`
	VMajor          int              `json:"vMajor"`
	VMinor          int              `json:"vMinor"`
	VRev            int              `json:"vRev"`
}

// ControllerHealth represents cached controller connectivity & telemetry mode.
type ControllerHealth struct {
	Reachable         bool   `json:"reachable"`
	Address           string `json:"address"`
	Version           string `json:"version"`
	Online            bool   `json:"online"`
	DatabaseReady     bool   `json:"databaseReady"`
	TelemetryExtended bool   `json:"telemetryExtended"`
	PeerCount         int    `json:"peerCount"`
	ControllerClockMs int64  `json:"controllerClockMs"`
	LastSyncAt        string `json:"lastSyncAt"`
	LastError         string `json:"lastError,omitempty"`
}

// EventMessage is broadcast over SSE to connected web clients.
type EventMessage struct {
	Type    string `json:"type"`
	NWID    string `json:"nwid,omitempty"`
	Payload any    `json:"payload"`
}

// Service runs lightweight background sampling against ZeroTierOne, keeps SQLite
// member status & lastSeen accurate, logs status transitions, dispatches webhooks,
// and streams live updates to browsers via SSE.
type Service struct {
	store  *db.Store
	zt     *ztclient.Client
	notify func(eventType, nwid, nodeID string, detail map[string]any)

	mu            sync.RWMutex
	health        ControllerHealth
	peerMem       map[string]*PeerMemory
	lastLive      map[string]LiveMemberSnapshot // key: nwid + ":" + nodeID
	subscribers   map[chan EventMessage]struct{}
	pollInterval  time.Duration
	wakeCh        chan struct{}
	webhookClient *http.Client
}

// New creates a new background monitor service.
func New(store *db.Store, zt *ztclient.Client, pollInterval time.Duration) *Service {
	if pollInterval < 3*time.Second {
		pollInterval = 10 * time.Second
	}
	return &Service{
		store:        store,
		zt:           zt,
		peerMem:      make(map[string]*PeerMemory),
		lastLive:     make(map[string]LiveMemberSnapshot),
		subscribers:  make(map[chan EventMessage]struct{}),
		pollInterval: pollInterval,
		wakeCh:       make(chan struct{}, 1),
		webhookClient: &http.Client{
			Timeout: 6 * time.Second,
		},
	}
}

// SetNotifier registers an optional callback for email notifications (e.g., new member joined).
func (s *Service) SetNotifier(fn func(eventType, nwid, nodeID string, detail map[string]any)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notify = fn
}

// TriggerSync requests an immediate sync cycle.
func (s *Service) TriggerSync() {
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

// Health returns the latest cached controller health snapshot.
func (s *Service) Health() ControllerHealth {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.health
}

// Subscribe creates an SSE event channel. Call Unsubscribe when done.
func (s *Service) Subscribe() chan EventMessage {
	ch := make(chan EventMessage, 32)
	s.mu.Lock()
	s.subscribers[ch] = struct{}{}
	s.mu.Unlock()
	return ch
}

// Unsubscribe removes an SSE subscriber channel.
func (s *Service) Unsubscribe(ch chan EventMessage) {
	s.mu.Lock()
	delete(s.subscribers, ch)
	s.mu.Unlock()
	close(ch)
}

func (s *Service) broadcast(msg EventMessage) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for ch := range s.subscribers {
		select {
		case ch <- msg:
		default:
			// Slow consumer; drop frame rather than blocking sampler.
		}
	}
}

// Start runs the background polling & daily maintenance loops until ctx is canceled.
func (s *Service) Start(ctx context.Context) {
	go s.runPollLoop(ctx)
	go s.runMaintenanceLoop(ctx)
}

func (s *Service) runPollLoop(ctx context.Context) {
	// Initial sync shortly after boot
	s.SyncOnce(ctx)

	for {
		interval := s.readSampleInterval()
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-s.wakeCh:
			timer.Stop()
			s.SyncOnce(ctx)
		case <-timer.C:
			s.SyncOnce(ctx)
		}
	}
}

func (s *Service) readSampleInterval() time.Duration {
	var sec int
	err := s.store.DB.QueryRow(`SELECT member_status_log_sample_interval FROM global_settings WHERE id = 1`).Scan(&sec)
	if err != nil || sec < 5 {
		return s.pollInterval
	}
	if sec > 120 {
		sec = 120
	}
	return time.Duration(sec) * time.Second
}

func (s *Service) runMaintenanceLoop(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.pruneLogsAndExpired(ctx)
		}
	}
}

// SyncOnce fetches /status, /controller, /peer and reconciles all managed networks.
func (s *Service) SyncOnce(ctx context.Context) {
	status, err := s.zt.Status(ctx)
	if err != nil {
		s.mu.Lock()
		s.health.Reachable = false
		s.health.LastError = err.Error()
		s.health.LastSyncAt = time.Now().UTC().Format(time.RFC3339)
		s.mu.Unlock()
		return
	}

	ctrlStatus, _ := s.zt.ControllerStatus(ctx)
	peers, err := s.zt.Peers(ctx)
	if err != nil {
		s.mu.Lock()
		s.health.Reachable = false
		s.health.LastError = err.Error()
		s.health.LastSyncAt = time.Now().UTC().Format(time.RFC3339)
		s.mu.Unlock()
		return
	}

	nowMs := status.Clock
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}

	peersByAddr := make(map[string]*ztclient.Peer, len(peers))
	extendedDetected := ctrlStatus != nil && ctrlStatus.TelemetryExtended
	for i := range peers {
		p := &peers[i]
		peersByAddr[p.Address] = p
		if p.LastReceive > 0 {
			extendedDetected = true
		}
	}

	// Read status log settings once per cycle.
	var logEnabled, logConnChanges bool
	var le, lcc int
	if err := s.store.DB.QueryRow(`SELECT member_status_log_enabled, member_status_log_connection_changes FROM global_settings WHERE id = 1`).Scan(&le, &lcc); err == nil {
		logEnabled = le == 1
		logConnChanges = lcc == 1
	}

	// Fetch all known networks in ZTONET DB.
	rows, err := s.store.DB.QueryContext(ctx, `SELECT nwid FROM networks`)
	if err != nil {
		return
	}
	var nwids []string
	for rows.Next() {
		var nwid string
		if rows.Scan(&nwid) == nil {
			nwids = append(nwids, nwid)
		}
	}
	rows.Close()

	peerNamesSupported := ctrlStatus != nil && ctrlStatus.PeerNamesSupported
	for _, nwid := range nwids {
		extFromMembers := s.reconcileNetwork(ctx, nwid, status.Address, nowMs, peersByAddr, logEnabled, logConnChanges, peerNamesSupported)
		if extFromMembers {
			extendedDetected = true
		}
	}

	s.mu.Lock()
	s.health = ControllerHealth{
		Reachable:         true,
		Address:           status.Address,
		Version:           status.Version,
		Online:            status.Online,
		DatabaseReady:     ctrlStatus == nil || ctrlStatus.DatabaseReady,
		TelemetryExtended: extendedDetected,
		PeerCount:         len(peers),
		ControllerClockMs: nowMs,
		LastSyncAt:        time.Now().UTC().Format(time.RFC3339),
	}
	healthCopy := s.health
	s.mu.Unlock()

	s.broadcast(EventMessage{
		Type:    "health",
		Payload: healthCopy,
	})
}

// ReconcileNetworkSync runs an on-demand sync for a single network (used after mutations).
func (s *Service) ReconcileNetworkSync(ctx context.Context, nwid string) {
	status, err := s.zt.Status(ctx)
	if err != nil {
		return
	}
	ctrlStatus, _ := s.zt.ControllerStatus(ctx)
	peers, err := s.zt.Peers(ctx)
	if err != nil {
		return
	}
	nowMs := status.Clock
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	peersByAddr := make(map[string]*ztclient.Peer, len(peers))
	for i := range peers {
		peersByAddr[peers[i].Address] = &peers[i]
	}
	var le, lcc int
	_ = s.store.DB.QueryRow(`SELECT member_status_log_enabled, member_status_log_connection_changes FROM global_settings WHERE id = 1`).Scan(&le, &lcc)
	s.reconcileNetwork(ctx, nwid, status.Address, nowMs, peersByAddr, le == 1, lcc == 1, ctrlStatus != nil && ctrlStatus.PeerNamesSupported)
}

func (s *Service) reconcileNetwork(
	ctx context.Context,
	nwid string,
	controllerAddr string,
	nowMs int64,
	peersByAddr map[string]*ztclient.Peer,
	logEnabled bool,
	logConnChanges bool,
	peerNamesSupported bool,
) bool {
	ctrlMembers, err := s.zt.ListMembersBulk(ctx, nwid)
	if err != nil {
		return false
	}

	// Load existing DB rows for this network in one query.
	type dbRow struct {
		nodeID          string
		name            string
		description     string
		authorized      bool
		deleted         bool
		ipJSON          string
		lastSeenMs      int64
		lastOnlineMs    int64
		lastOfflineMs   int64
		conStatus       string
		physicalAddress string
		latency         int
		vMajor          int
		vMinor          int
		vRev            int
		revision        int64
	}
	existing := make(map[string]dbRow)
	rows, err := s.store.DB.QueryContext(ctx, `
		SELECT node_id, name, description, authorized, deleted, ip_assignments_json,
		       last_seen_ms, last_online_at_ms, last_offline_at_ms,
		       con_status, physical_address, latency, v_major, v_minor, v_rev, revision
		FROM network_members WHERE nwid = ?
	`, nwid)
	if err == nil {
		for rows.Next() {
			var r dbRow
			var authInt, delInt int
			if rows.Scan(&r.nodeID, &r.name, &r.description, &authInt, &delInt, &r.ipJSON,
				&r.lastSeenMs, &r.lastOnlineMs, &r.lastOfflineMs,
				&r.conStatus, &r.physicalAddress, &r.latency, &r.vMajor, &r.vMinor, &r.vRev, &r.revision) == nil {
				r.authorized = authInt == 1
				r.deleted = delInt == 1
				existing[r.nodeID] = r
			}
		}
		rows.Close()
	}

	nowISO := time.Now().UTC().Format(time.RFC3339Nano)
	extDetected := false
	var changedSnapshots []LiveMemberSnapshot

	for i := range ctrlMembers {
		cm := &ctrlMembers[i]
		nodeID := cm.ID
		if nodeID == "" {
			nodeID = cm.Address
		}
		if nodeID == "" {
			continue
		}
		if cm.LastRequestTime > 0 || cm.ControllerOnline != nil {
			extDetected = true
		}

		s.mu.Lock()
		mem, ok := s.peerMem[nodeID]
		if !ok {
			mem = &PeerMemory{}
			s.peerMem[nodeID] = mem
		}
		s.mu.Unlock()

		dbm, existsInDB := existing[nodeID]
		eval := EvaluateMemberStatus(EvalInput{
			NodeID:            nodeID,
			ControllerAddress: controllerAddr,
			ControllerNowMs:   nowMs,
			Peer:              peersByAddr[nodeID],
			ControllerMember:  cm,
			StoredLastSeenMs:  dbm.lastSeenMs,
			StoredPhysical:    dbm.physicalAddress,
			Memory:            mem,
		})
		if eval.UsedExtended {
			extDetected = true
		}

		// Preserve last known client version when offline.
		vMajor, vMinor, vRev := eval.VMajor, eval.VMinor, eval.VRev
		if vMajor < 0 && existsInDB && dbm.vMajor >= 0 {
			vMajor, vMinor, vRev = dbm.vMajor, dbm.vMinor, dbm.vRev
		}

		ipBytes, _ := json.Marshal(nonNilStrings(cm.IPAssignments))
		tagsBytes, _ := json.Marshal(nonNilTags(cm.Tags))
		capsBytes, _ := json.Marshal(nonNilInts(cm.Capabilities))
		rawBytes, _ := json.Marshal(cm)

		lastOnlineMs := dbm.lastOnlineMs
		lastOfflineMs := dbm.lastOfflineMs
		prevStatus := ConnectionStatus(dbm.conStatus)
		if !existsInDB {
			prevStatus = StatusOffline
		}

		if eval.Online && !isOnlineStatus(prevStatus) {
			lastOnlineMs = nowMs
		} else if !eval.Online && isOnlineStatus(prevStatus) {
			if eval.LastSeenMs > 0 {
				lastOfflineMs = eval.LastSeenMs
			} else {
				lastOfflineMs = nowMs
			}
		}

		if !existsInDB {
			creationMs := cm.CreationTime
			if creationMs <= 0 {
				creationMs = nowMs
			}
			_, err := s.store.DB.ExecContext(ctx, `
				INSERT OR IGNORE INTO network_members (
					nwid, node_id, name, description, authorized, deleted,
					ip_assignments_json, no_auto_assign_ips, active_bridge,
					tags_json, capabilities_json, revision,
					v_major, v_minor, v_rev, v_proto,
					last_seen_ms, last_online_at_ms, last_offline_at_ms,
					last_authorized_time_ms, last_deauthorized_time_ms,
					con_status, physical_address, latency, creation_time_ms,
					controller_raw_json, updated_at
				) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			`, nwid, nodeID, cm.Name, cm.Description, boolToInt(cm.Authorized),
				string(ipBytes), boolToInt(cm.NoAutoAssignIPs), boolToInt(cm.ActiveBridge),
				string(tagsBytes), string(capsBytes), cm.Revision,
				vMajor, vMinor, vRev, cm.VProto,
				eval.LastSeenMs, lastOnlineMs, lastOfflineMs,
				cm.LastAuthorizedTime, cm.LastDeauthorizedTime,
				string(eval.Status), eval.PhysicalAddress, eval.Latency, creationMs,
				string(rawBytes), nowISO)
			if err == nil {
				s.dispatchWebhookAsync(nwid, "MEMBER_JOINED", map[string]any{
					"nwid": nwid, "nodeId": nodeID, "authorized": cm.Authorized,
					"ipAssignments": cm.IPAssignments, "timestamp": nowISO,
				})
				s.mu.RLock()
				notifier := s.notify
				s.mu.RUnlock()
				if notifier != nil {
					go notifier("MEMBER_JOINED", nwid, nodeID, map[string]any{
						"authorized": cm.Authorized, "physicalAddress": eval.PhysicalAddress,
					})
				}
			}
		} else {
			// Backfill member name & description stored in ZTONET SQLite into the
			// ZeroTierOne controller so peers can receive node descriptions via protocol.
			if !dbm.deleted {
				metaPatch := map[string]any{}
				if dbm.name != "" && cm.Name != dbm.name {
					metaPatch["name"] = dbm.name
				}
				if peerNamesSupported && dbm.description != "" && cm.Description != dbm.description {
					metaPatch["description"] = dbm.description
				}
				if len(metaPatch) > 0 {
					if updated, err := s.zt.UpdateMember(ctx, nwid, nodeID, metaPatch); err == nil && updated != nil {
						cm.Name = updated.Name
						cm.Description = updated.Description
					}
				}
			}

			// Check whether anything actually changed before writing SQLite (minimizes disk I/O!).
			ipStr := string(ipBytes)
			changed := dbm.authorized != cm.Authorized ||
				dbm.ipJSON != ipStr ||
				dbm.revision != cm.Revision ||
				dbm.conStatus != string(eval.Status) ||
				dbm.physicalAddress != eval.PhysicalAddress ||
				dbm.latency != eval.Latency ||
				dbm.lastSeenMs != eval.LastSeenMs ||
				dbm.vMajor != vMajor || dbm.vMinor != vMinor || dbm.vRev != vRev ||
				(dbm.name == "" && cm.Name != "") ||
				(dbm.description == "" && cm.Description != "")

			if changed {
				// Preserve custom DB name/description; adopt controller values only if DB is blank.
				resolvedName := dbm.name
				if resolvedName == "" && cm.Name != "" {
					resolvedName = cm.Name
				}
				resolvedDesc := dbm.description
				if resolvedDesc == "" && cm.Description != "" {
					resolvedDesc = cm.Description
				}
				_, _ = s.store.DB.ExecContext(ctx, `
					UPDATE network_members SET
						name = ?, description = ?, authorized = ?,
						ip_assignments_json = ?, no_auto_assign_ips = ?, active_bridge = ?,
						tags_json = ?, capabilities_json = ?, revision = ?,
						v_major = ?, v_minor = ?, v_rev = ?, v_proto = ?,
						last_seen_ms = ?, last_online_at_ms = ?, last_offline_at_ms = ?,
						last_authorized_time_ms = ?, last_deauthorized_time_ms = ?,
						con_status = ?, physical_address = ?, latency = ?,
						controller_raw_json = ?, updated_at = ?
					WHERE nwid = ? AND node_id = ?
				`, resolvedName, resolvedDesc, boolToInt(cm.Authorized),
					ipStr, boolToInt(cm.NoAutoAssignIPs), boolToInt(cm.ActiveBridge),
					string(tagsBytes), string(capsBytes), cm.Revision,
					vMajor, vMinor, vRev, cm.VProto,
					eval.LastSeenMs, lastOnlineMs, lastOfflineMs,
					cm.LastAuthorizedTime, cm.LastDeauthorizedTime,
					string(eval.Status), eval.PhysicalAddress, eval.Latency,
					string(rawBytes), nowISO, nwid, nodeID)

				if dbm.ipJSON != ipStr && dbm.ipJSON != "[]" && ipStr != "[]" {
					s.dispatchWebhookAsync(nwid, "MEMBER_IP_CHANGED", map[string]any{
						"nwid": nwid, "nodeId": nodeID, "ipAssignments": cm.IPAssignments, "timestamp": nowISO,
					})
				}
			}

			// Record connection status transitions in member_status_events.
			if logEnabled && prevStatus != eval.Status && !dbm.deleted {
				shouldLog := logConnChanges || (isOnlineStatus(prevStatus) != isOnlineStatus(eval.Status))
				if shouldLog {
					_, _ = s.store.DB.ExecContext(ctx, `
						INSERT INTO member_status_events (node_id, nwid, from_status, to_status, physical_address, latency, created_at)
						VALUES (?, ?, ?, ?, ?, ?, ?)
					`, nodeID, nwid, string(prevStatus), string(eval.Status), eval.PhysicalAddress, eval.Latency, nowISO)

					if isOnlineStatus(prevStatus) != isOnlineStatus(eval.Status) {
						evt := "MEMBER_OFFLINE"
						if eval.Online {
							evt = "MEMBER_ONLINE"
						}
						s.dispatchWebhookAsync(nwid, evt, map[string]any{
							"nwid": nwid, "nodeId": nodeID, "fromStatus": prevStatus, "toStatus": eval.Status,
							"physicalAddress": eval.PhysicalAddress, "timestamp": nowISO,
						})
					}
				}
			}
		}

		snap := LiveMemberSnapshot{
			NWID:            nwid,
			NodeID:          nodeID,
			Status:          eval.Status,
			Online:          eval.Online,
			LastSeenMs:      eval.LastSeenMs,
			LastOfflineAtMs: lastOfflineMs,
			PhysicalAddress: eval.PhysicalAddress,
			Latency:         eval.Latency,
			VMajor:          vMajor,
			VMinor:          vMinor,
			VRev:            vRev,
		}
		key := nwid + ":" + nodeID
		s.mu.Lock()
		prevSnap, had := s.lastLive[key]
		if !had || prevSnap != snap {
			s.lastLive[key] = snap
			changedSnapshots = append(changedSnapshots, snap)
		}
		s.mu.Unlock()
	}

	if len(changedSnapshots) > 0 {
		s.broadcast(EventMessage{
			Type:    "members_update",
			NWID:    nwid,
			Payload: changedSnapshots,
		})
	}

	return extDetected
}

func (s *Service) dispatchWebhookAsync(nwid, eventType string, payload map[string]any) {
	rows, err := s.store.DB.Query(`
		SELECT w.id, w.url, w.secret, w.event_types_json
		FROM webhooks w
		LEFT JOIN networks n ON n.nwid = ?
		WHERE w.enabled = 1
		  AND (w.nwid = ? OR (w.nwid IS NULL AND w.organization_id IS NOT NULL AND w.organization_id = n.organization_id))
	`, nwid, nwid)
	if err != nil {
		return
	}
	type hook struct {
		id, url, secret, eventsJSON string
	}
	var hooks []hook
	for rows.Next() {
		var h hook
		if rows.Scan(&h.id, &h.url, &h.secret, &h.eventsJSON) == nil {
			hooks = append(hooks, h)
		}
	}
	rows.Close()

	for _, h := range hooks {
		var allowed []string
		_ = json.Unmarshal([]byte(h.eventsJSON), &allowed)
		matched := len(allowed) == 0
		for _, ev := range allowed {
			if ev == eventType || ev == "*" {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		go s.sendSingleWebhook(h.id, h.url, h.secret, eventType, payload)
	}
}

func (s *Service) sendSingleWebhook(id, targetURL, secret, eventType string, payload map[string]any) {
	body, err := json.Marshal(map[string]any{
		"event":     eventType,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"data":      payload,
	})
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ZTONET-Webhook/1.0")
	req.Header.Set("X-ZTONET-Event", eventType)
	if secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		req.Header.Set("X-ZTONET-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := s.webhookClient.Do(req)
	statusCode := 0
	if err == nil {
		statusCode = resp.StatusCode
		resp.Body.Close()
	}
	_, _ = s.store.DB.Exec(`UPDATE webhooks SET last_delivery_at = ?, last_status_code = ? WHERE id = ?`,
		time.Now().UTC().Format(time.RFC3339), statusCode, id)
}

func (s *Service) pruneLogsAndExpired(ctx context.Context) {
	now := time.Now().UTC()
	var statusDays, auditDays int
	if err := s.store.DB.QueryRow(`SELECT member_status_log_retention_days, activity_log_retention_days FROM global_settings WHERE id = 1`).Scan(&statusDays, &auditDays); err == nil {
		if statusDays > 0 {
			cutoff := now.AddDate(0, 0, -statusDays).Format(time.RFC3339Nano)
			_, _ = s.store.DB.ExecContext(ctx, `DELETE FROM member_status_events WHERE created_at < ?`, cutoff)
		}
		if auditDays > 0 {
			cutoff := now.AddDate(0, 0, -auditDays).Format(time.RFC3339Nano)
			_, _ = s.store.DB.ExecContext(ctx, `DELETE FROM audit_logs WHERE created_at < ?`, cutoff)
		}
	}
	// Clean expired sessions & challenges
	nowStr := now.Format(time.RFC3339Nano)
	_, _ = s.store.DB.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at < ?`, nowStr)
	_, _ = s.store.DB.ExecContext(ctx, `DELETE FROM mfa_challenges WHERE expires_at < ?`, nowStr)
	_, _ = s.store.DB.ExecContext(ctx, `DELETE FROM password_resets WHERE expires_at < ?`, nowStr)

	// Deactivate expired non-admin/non-superadmin users
	res, err := s.store.DB.ExecContext(ctx, `
		UPDATE users SET is_active = 0, updated_at = ?
		WHERE is_active = 1
		  AND role NOT IN ('SUPER_ADMIN', 'ADMIN')
		  AND (
		      (expires_at IS NOT NULL AND expires_at != '' AND expires_at < ?)
		      OR user_group_id IN (SELECT id FROM user_groups WHERE expires_at IS NOT NULL AND expires_at != '' AND expires_at < ?)
		  )
	`, nowStr, nowStr, nowStr)
	if err == nil {
		if n, _ := res.RowsAffected(); n > 0 {
			log.Printf("[monitor] 已自动停用 %d 个过期普通账号", n)
		}
	}
}

func isOnlineStatus(st ConnectionStatus) bool {
	return st != "" && st != StatusOffline
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilTags(t [][]int64) [][]int64 {
	if t == nil {
		return [][]int64{}
	}
	return t
}

func nonNilInts(v []int64) []int64 {
	if v == nil {
		return []int64{}
	}
	return v
}

// FormatOfflineDurationCN formats milliseconds offline into clean Chinese relative text.
func FormatOfflineDurationCN(ms int64) string {
	if ms < 60_000 {
		return "不足 1 分钟"
	}
	mins := ms / 60_000
	if mins < 60 {
		return fmt.Sprintf("%d 分钟", mins)
	}
	hours := mins / 60
	remMins := mins % 60
	if hours < 24 {
		if remMins == 0 {
			return fmt.Sprintf("%d 小时", hours)
		}
		return fmt.Sprintf("%d 小时 %d 分", hours, remMins)
	}
	days := hours / 24
	remHours := hours % 24
	if days < 30 && remHours > 0 {
		return fmt.Sprintf("%d 天 %d 小时", days, remHours)
	}
	return fmt.Sprintf("%d 天", days)
}
