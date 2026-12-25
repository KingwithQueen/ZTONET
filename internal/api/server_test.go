// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KingwithQueen/ZTONET/internal/config"
	"github.com/KingwithQueen/ZTONET/internal/crypto"
	"github.com/KingwithQueen/ZTONET/internal/db"
	"github.com/KingwithQueen/ZTONET/internal/mail"
	"github.com/KingwithQueen/ZTONET/internal/monitor"
	"github.com/KingwithQueen/ZTONET/internal/ztclient"
)

// mockZeroTier simulates a ZeroTierOne 1.16.2 controller + /status + /peer API.
type mockZeroTier struct {
	mu         sync.Mutex
	clockMs    int64
	nextNetSeq int
	networks   map[string]map[string]any
	members    map[string]map[string]map[string]any
	peers      []ztclient.Peer
}

func newMockZeroTier(nowMs int64) (*mockZeroTier, *httptest.Server) {
	m := &mockZeroTier{
		clockMs:  nowMs,
		networks: map[string]map[string]any{},
		members:  map[string]map[string]map[string]any{},
		peers:    []ztclient.Peer{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		clk := m.clockMs
		m.mu.Unlock()
		writeJSON(w, 200, ztclient.NodeStatus{
			Address: "aaaaaaaaaa", Version: "1.16.2", Online: true, Clock: clk,
			PublicIdentity: "aaaaaaaaaa:0:" + strings.Repeat("ab", 64),
		})
	})
	mux.HandleFunc("GET /controller", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		clk := m.clockMs
		m.mu.Unlock()
		writeJSON(w, 200, ztclient.ControllerStatus{Controller: true, APIVersion: 4, Clock: clk, DatabaseReady: true, PeerNamesSupported: true})
	})
	mux.HandleFunc("GET /peer", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		cp := append([]ztclient.Peer(nil), m.peers...)
		m.mu.Unlock()
		writeJSON(w, 200, cp)
	})
	mux.HandleFunc("GET /controller/network", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		ids := make([]string, 0, len(m.networks))
		for id := range m.networks {
			ids = append(ids, id)
		}
		m.mu.Unlock()
		writeJSON(w, 200, ids)
	})
	mux.HandleFunc("POST /controller/network", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		m.mu.Lock()
		m.nextNetSeq++
		nwid := fmt.Sprintf("aaaaaaaaaa%06x", m.nextNetSeq)
		body["id"] = nwid
		body["nwid"] = nwid
		if _, ok := body["private"]; !ok {
			body["private"] = true
		}
		m.networks[nwid] = body
		m.members[nwid] = map[string]map[string]any{}
		m.mu.Unlock()
		writeJSON(w, 200, body)
	})
	mux.HandleFunc("GET /controller/network/{nwid}", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		nw, ok := m.networks[r.PathValue("nwid")]
		m.mu.Unlock()
		if !ok {
			w.WriteHeader(404)
			return
		}
		writeJSON(w, 200, nw)
	})
	mux.HandleFunc("POST /controller/network/{nwid}", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		m.mu.Lock()
		nw := m.networks[r.PathValue("nwid")]
		for k, v := range body {
			nw[k] = v
		}
		m.mu.Unlock()
		writeJSON(w, 200, nw)
	})
	mux.HandleFunc("DELETE /controller/network/{nwid}", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		delete(m.networks, r.PathValue("nwid"))
		delete(m.members, r.PathValue("nwid"))
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("GET /unstable/controller/network/{nwid}/member", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		mems := m.members[r.PathValue("nwid")]
		list := make([]map[string]any, 0, len(mems))
		for _, v := range mems {
			list = append(list, v)
		}
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"data": list})
	})
	mux.HandleFunc("POST /controller/network/{nwid}/member/{mid}", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		nwid := r.PathValue("nwid")
		mid := r.PathValue("mid")
		m.mu.Lock()
		if m.members[nwid] == nil {
			m.members[nwid] = map[string]map[string]any{}
		}
		cur := m.members[nwid][mid]
		if cur == nil {
			cur = map[string]any{"id": mid, "address": mid, "nwid": nwid, "ipAssignments": []string{}}
		}
		for k, v := range body {
			cur[k] = v
		}
		m.members[nwid][mid] = cur
		m.mu.Unlock()
		writeJSON(w, 200, cur)
	})
	mux.HandleFunc("DELETE /controller/network/{nwid}/member/{mid}", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		delete(m.members[r.PathValue("nwid")], r.PathValue("mid"))
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	return m, httptest.NewServer(mux)
}

func TestEndToEndRBACAndMemberAccuracy(t *testing.T) {
	tmp := t.TempDir()
	nowMs := time.Now().UnixMilli()
	mockZT, ztSrv := newMockZeroTier(nowMs)
	defer ztSrv.Close()

	store, err := db.Open(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()

	box, _ := crypto.NewBox("test-secret-key-32-bytes-minimum!!")
	cfg := &config.Config{
		DataDir:         tmp,
		DBPath:          filepath.Join(tmp, "test.db"),
		BackupDir:       filepath.Join(tmp, "backups"),
		SecretKey:       "test-secret-key-32-bytes-minimum!!",
		ZeroTierURL:     ztSrv.URL,
		SessionTTLHours: 24,
		PollIntervalSec: 10,
	}
	ztClient := ztclient.New(ztSrv.URL, "secret")
	mon := monitor.New(store, ztClient, 10*time.Second)
	srv := NewServer(cfg, store, box, ztClient, mon, "1.0.0-test")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	doReq := func(method, path string, body any, cookie *http.Cookie, apiKey string) (*http.Response, map[string]any) {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, ts.URL+path, rdr)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if apiKey != "" {
			req.Header.Set("Authorization", "Bearer "+apiKey)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		return resp, out
	}

	// 1. Setup unique SUPER_ADMIN
	resp, data := doReq("POST", "/api/auth/setup", map[string]any{
		"username": "owner", "name": "系统超级管理员", "email": "owner@example.com", "password": "SuperPassword123!",
	}, nil, "")
	if resp.StatusCode != 201 {
		t.Fatalf("setup superadmin failed (%d): %v", resp.StatusCode, data)
	}
	superCookie := resp.Cookies()[0]

	// Second setup MUST fail (unique SUPER_ADMIN invariant!)
	resp2, _ := doReq("POST", "/api/auth/setup", map[string]any{
		"username": "owner2", "email": "owner2@example.com", "password": "SuperPassword123!",
	}, nil, "")
	if resp2.StatusCode != 409 {
		t.Fatalf("expected 409 for duplicate setup, got %d", resp2.StatusCode)
	}

	// 2. SuperAdmin creates regular user + admin user
	resp, u1 := doReq("POST", "/api/admin/users", map[string]any{
		"username": "alice", "name": "Alice", "email": "alice@example.com", "password": "Password123!", "role": "USER",
	}, superCookie, "")
	if resp.StatusCode != 201 {
		t.Fatalf("create user alice failed: %d %v", resp.StatusCode, u1)
	}
	aliceID := u1["id"].(string)

	resp, u2 := doReq("POST", "/api/admin/users", map[string]any{
		"username": "bob", "name": "Bob", "email": "bob@example.com", "password": "Password123!", "role": "USER",
	}, superCookie, "")
	if resp.StatusCode != 201 {
		t.Fatalf("create user bob failed: %d %v", resp.StatusCode, u2)
	}
	bobID := u2["id"].(string)

	// SuperAdmin promotes Alice -> ADMIN
	resp, _ = doReq("PUT", "/api/admin/users/"+aliceID+"/role", map[string]any{"role": "ADMIN"}, superCookie, "")
	if resp.StatusCode != 200 {
		t.Fatalf("superadmin promote alice -> ADMIN failed: %d", resp.StatusCode)
	}

	// Login as Alice (ADMIN)
	resp, _ = doReq("POST", "/api/auth/login", map[string]any{"identifier": "alice", "password": "Password123!"}, nil, "")
	if resp.StatusCode != 200 {
		t.Fatalf("alice login failed: %d", resp.StatusCode)
	}
	aliceCookie := resp.Cookies()[0]

	// Alice (ADMIN) MUST NOT be able to promote Bob to ADMIN!
	resp, _ = doReq("PUT", "/api/admin/users/"+bobID+"/role", map[string]any{"role": "ADMIN"}, aliceCookie, "")
	if resp.StatusCode != 403 {
		t.Fatalf("ADMIN should be forbidden from promoting another ADMIN, got %d", resp.StatusCode)
	}

	// SuperAdmin revokes Alice back to USER
	resp, _ = doReq("PUT", "/api/admin/users/"+aliceID+"/role", map[string]any{"role": "USER"}, superCookie, "")
	if resp.StatusCode != 200 {
		t.Fatalf("superadmin demote alice -> USER failed: %d", resp.StatusCode)
	}

	// 3. Create network, add members, simulate accurate direct & offline states
	resp, netRes := doReq("POST", "/api/networks", map[string]any{
		"name": "生产内网", "cidr": "10.200.1.0/24",
	}, superCookie, "")
	if resp.StatusCode != 201 {
		t.Fatalf("create network failed: %d %v", resp.StatusCode, netRes)
	}
	nwid := netRes["nwid"].(string)

	_, _ = doReq("POST", "/api/networks/"+nwid+"/members", map[string]any{"nodeId": "1111111111", "name": "办公电脑", "authorized": true}, superCookie, "")
	_, _ = doReq("POST", "/api/networks/"+nwid+"/members", map[string]any{"nodeId": "2222222222", "name": "机房服务器", "authorized": true}, superCookie, "")

	mockZT.mu.Lock()
	mockZT.peers = []ztclient.Peer{
		{
			Address: "1111111111", Latency: 12, VersionMajor: 1, VersionMinor: 16, VersionRev: 2,
			Paths: []ztclient.PeerPath{{Address: "198.51.100.20/9993", LastReceive: nowMs - 8000, Active: true, Preferred: true}},
		},
		{
			Address: "2222222222", Latency: -1, VersionMajor: 1, VersionMinor: 16, VersionRev: 2,
			// Stale direct path (silent for 180s, still <243s ZeroTier path expiry!)
			Paths: []ztclient.PeerPath{{Address: "192.168.10.8/9993", LastReceive: nowMs - 180_000, Active: true, Preferred: true}},
		},
	}
	mockZT.mu.Unlock()

	mon.SyncOnce(t.Context())

	resp, memRes := doReq("GET", "/api/networks/"+nwid+"/members", nil, superCookie, "")
	if resp.StatusCode != 200 {
		t.Fatalf("list members failed: %d", resp.StatusCode)
	}
	mems := memRes["members"].([]any)
	if len(mems) != 2 {
		t.Fatalf("expected 2 members, got %d", len(mems))
	}
	found := map[string]map[string]any{}
	for _, raw := range mems {
		m := raw.(map[string]any)
		found[m["nodeId"].(string)] = m
	}
	if found["1111111111"]["conStatus"] != "DIRECT_WAN" || found["1111111111"]["online"] != true {
		t.Fatalf("expected 1111111111 DIRECT_WAN online, got %+v", found["1111111111"])
	}
	if found["2222222222"]["conStatus"] != "OFFLINE" || found["2222222222"]["online"] != false {
		t.Fatalf("expected 2222222222 OFFLINE (silent 180s), got %+v", found["2222222222"])
	}
	if found["2222222222"]["offlineDurationText"] != "3 分钟" {
		t.Fatalf("expected offlineDurationText '3 分钟', got %v", found["2222222222"]["offlineDurationText"])
	}

	// 4. Create API Token & test /api/v1/network
	resp, tokRes := doReq("POST", "/api/me/tokens", map[string]any{"name": "CI 脚本"}, superCookie, "")
	if resp.StatusCode != 201 {
		t.Fatalf("create api token failed: %d", resp.StatusCode)
	}
	apiTok := tokRes["token"].(string)
	resp, v1Res := doReq("GET", "/api/v1/network", nil, nil, apiTok)
	if resp.StatusCode != 200 || len(v1Res["networks"].([]any)) != 1 {
		t.Fatalf("v1 list networks failed: %d %v", resp.StatusCode, v1Res)
	}

	// 5. SuperAdmin updates siteName and /api/public/bootstrap reflects it immediately
	resp, setRes := doReq("PUT", "/api/admin/settings", map[string]any{
		"siteName":                      "  JVN 虚拟网络平台  ",
		"enablePersonalNetworks":        true,
		"memberStatusLogEnabled":        true,
		"memberStatusLogRetentionDays":  30,
		"memberStatusLogSampleInterval": 15,
		"activityLogRetentionDays":      90,
	}, superCookie, "")
	if resp.StatusCode != 200 || setRes["siteName"] != "JVN 虚拟网络平台" {
		t.Fatalf("update siteName failed (%d): %v", resp.StatusCode, setRes)
	}
	resp, bootRes := doReq("GET", "/api/public/bootstrap", nil, nil, "")
	if resp.StatusCode != 200 || bootRes["siteName"] != "JVN 虚拟网络平台" {
		t.Fatalf("bootstrap did not reflect updated siteName: %v", bootRes)
	}

	// 6. User group with maxNetworks=1 enforces cap; updating to maxNetworks=0 grants unlimited personal networks
	resp, grpRes := doReq("POST", "/api/admin/groups", map[string]any{
		"name": "单网络组", "maxNetworks": 1,
	}, superCookie, "")
	if resp.StatusCode != 201 {
		t.Fatalf("create group failed: %d %v", resp.StatusCode, grpRes)
	}
	grpID := int64(grpRes["id"].(float64))

	resp, _ = doReq("PUT", "/api/admin/users/"+bobID, map[string]any{"userGroupId": grpID}, superCookie, "")
	if resp.StatusCode != 200 {
		t.Fatalf("assign bob to group failed: %d", resp.StatusCode)
	}
	resp, _ = doReq("POST", "/api/auth/login", map[string]any{"identifier": "bob", "password": "Password123!"}, nil, "")
	if resp.StatusCode != 200 {
		t.Fatalf("bob login failed: %d", resp.StatusCode)
	}
	bobCookie := resp.Cookies()[0]

	// Bob creates 1st personal network -> allowed
	resp, _ = doReq("POST", "/api/networks", map[string]any{"name": "Bob网1", "cidr": "10.201.1.0/24"}, bobCookie, "")
	if resp.StatusCode != 201 {
		t.Fatalf("bob 1st network failed: %d", resp.StatusCode)
	}
	// Bob creates 2nd personal network -> blocked by maxNetworks=1
	resp, _ = doReq("POST", "/api/networks", map[string]any{"name": "Bob网2", "cidr": "10.201.2.0/24"}, bobCookie, "")
	if resp.StatusCode != 403 {
		t.Fatalf("expected bob 2nd network to be blocked by quota 1, got %d", resp.StatusCode)
	}
	// Update group maxNetworks to 0 (unlimited!)
	resp, _ = doReq("PUT", fmt.Sprintf("/api/admin/groups/%d", grpID), map[string]any{
		"name": "无限网络组", "maxNetworks": 0,
	}, superCookie, "")
	if resp.StatusCode != 200 {
		t.Fatalf("update group to 0 (unlimited) failed: %d", resp.StatusCode)
	}
	// Now Bob can create 2nd and 3rd networks freely!
	for i := 2; i <= 3; i++ {
		resp, nr := doReq("POST", "/api/networks", map[string]any{
			"name": fmt.Sprintf("Bob网%d", i), "cidr": fmt.Sprintf("10.201.%d.0/24", i),
		}, bobCookie, "")
		if resp.StatusCode != 201 {
			t.Fatalf("expected unlimited group (0) to allow network %d, got %d %v", i, resp.StatusCode, nr)
		}
	}

	// 7. Per-Admin network scope: SELECTED restricts Admin to designated networks; ALL restores full visibility
	resp, net2Res := doReq("POST", "/api/networks", map[string]any{
		"name": "机密财务网", "cidr": "10.200.2.0/24",
	}, superCookie, "")
	if resp.StatusCode != 201 {
		t.Fatalf("create 2nd superadmin network failed: %d %v", resp.StatusCode, net2Res)
	}
	nwid2 := net2Res["nwid"].(string)

	// Re-promote Alice to ADMIN and restrict her scope strictly to [nwid]
	resp, _ = doReq("PUT", "/api/admin/users/"+aliceID+"/role", map[string]any{"role": "ADMIN"}, superCookie, "")
	if resp.StatusCode != 200 {
		t.Fatalf("promote alice -> ADMIN failed: %d", resp.StatusCode)
	}
	resp, scopeRes := doReq("PUT", "/api/admin/users/"+aliceID+"/network-scope", map[string]any{
		"scope": "SELECTED", "networkIds": []string{nwid},
	}, superCookie, "")
	if resp.StatusCode != 200 || scopeRes["scope"] != "SELECTED" {
		t.Fatalf("set alice network scope failed (%d): %v", resp.StatusCode, scopeRes)
	}

	// Alice lists networks -> must ONLY see nwid (not nwid2 or Bob's personal networks)
	resp, aList := doReq("GET", "/api/networks", nil, aliceCookie, "")
	if resp.StatusCode != 200 {
		t.Fatalf("alice list networks failed: %d", resp.StatusCode)
	}
	aNets := aList["networks"].([]any)
	if len(aNets) != 1 || aNets[0].(map[string]any)["nwid"] != nwid {
		t.Fatalf("scoped admin should only see %s, got: %v", nwid, aNets)
	}
	// Alice CAN read nwid, MUST BE FORBIDDEN (403) on nwid2
	resp, _ = doReq("GET", "/api/networks/"+nwid, nil, aliceCookie, "")
	if resp.StatusCode != 200 {
		t.Fatalf("scoped admin should access assigned network %s, got %d", nwid, resp.StatusCode)
	}
	resp, _ = doReq("GET", "/api/networks/"+nwid2, nil, aliceCookie, "")
	if resp.StatusCode != 403 {
		t.Fatalf("scoped admin must be forbidden from unassigned network %s, got %d", nwid2, resp.StatusCode)
	}
	// Scoped admin cannot access global full backups or overwrite mail templates
	resp, _ = doReq("GET", "/api/admin/backups", nil, aliceCookie, "")
	if resp.StatusCode != 403 {
		t.Fatalf("scoped admin should be forbidden from global backups, got %d", resp.StatusCode)
	}
	resp, _ = doReq("PUT", "/api/admin/mail/templates/invite_register", map[string]any{
		"subject": "hacked", "title": "t", "bodyHtml": "<p>x</p>",
	}, aliceCookie, "")
	if resp.StatusCode != 403 {
		t.Fatalf("scoped admin should be forbidden from editing mail templates, got %d", resp.StatusCode)
	}

	// Switch Alice's scope back to ALL -> now she sees all networks including nwid2
	resp, _ = doReq("PUT", "/api/admin/users/"+aliceID+"/network-scope", map[string]any{
		"scope": "ALL",
	}, superCookie, "")
	if resp.StatusCode != 200 {
		t.Fatalf("set alice scope to ALL failed: %d", resp.StatusCode)
	}
	resp, _ = doReq("GET", "/api/networks/"+nwid2, nil, aliceCookie, "")
	if resp.StatusCode != 200 {
		t.Fatalf("global admin should access %s after scope=ALL, got %d", nwid2, resp.StatusCode)
	}

	// 8. Mail templates: list defaults, customize invite_register, verify rendering, and reset to default
	resp, tplList := doReq("GET", "/api/admin/mail/templates", nil, superCookie, "")
	if resp.StatusCode != 200 || len(tplList["templates"].([]any)) != 5 {
		t.Fatalf("list mail templates failed (%d): %v", resp.StatusCode, tplList)
	}
	resp, tplUpd := doReq("PUT", "/api/admin/mail/templates/invite_register", map[string]any{
		"subject":    "【自定义】欢迎加入 {{siteName}}",
		"title":      "专属邀请函",
		"bodyHtml":   "<p>你好，{{inviterName}} 邀你加入 {{siteName}}！</p>",
		"actionText": "点此加入",
	}, superCookie, "")
	if resp.StatusCode != 200 || tplUpd["isCustomized"] != true {
		t.Fatalf("update mail template failed (%d): %v", resp.StatusCode, tplUpd)
	}
	renderedSubj, renderedHTML := srv.renderMailTemplate(mail.TplInviteRegister, "JVN 虚拟网络平台", map[string]string{
		"inviterName": "超级管理员",
	}, "https://zt.example.com/register?invite=xyz")
	if renderedSubj != "【自定义】欢迎加入 JVN 虚拟网络平台" || !strings.Contains(renderedHTML, "点此加入") || !strings.Contains(renderedHTML, "专属邀请函") {
		t.Fatalf("custom mail template did not render as expected: subj=%q html=%s", renderedSubj, renderedHTML)
	}

	// Reset invite_register back to default
	resp, tplReset := doReq("POST", "/api/admin/mail/templates/invite_register/reset", nil, superCookie, "")
	if resp.StatusCode != 200 || tplReset["isCustomized"] != false {
		t.Fatalf("reset mail template failed (%d): %v", resp.StatusCode, tplReset)
	}
	defSubj, _ := srv.renderMailTemplate(mail.TplInviteRegister, "JVN 虚拟网络平台", map[string]string{
		"inviterName": "超级管理员",
		"expiresDays": "7",
	}, "https://zt.example.com/register?invite=xyz")
	if defSubj != "[JVN 虚拟网络平台] 邀请您注册账号" {
		t.Fatalf("expected restored default subject, got %q", defSubj)
	}
}

func TestMemberStableOrderAndControllerDescriptionSync(t *testing.T) {
	tmp := t.TempDir()
	nowMs := time.Now().UnixMilli()
	mockZT, ztSrv := newMockZeroTier(nowMs)
	defer ztSrv.Close()

	store, err := db.Open(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()

	box, _ := crypto.NewBox("test-secret-key-32-bytes-minimum!!")
	cfg := &config.Config{
		DataDir:         tmp,
		DBPath:          filepath.Join(tmp, "test.db"),
		BackupDir:       filepath.Join(tmp, "backups"),
		SecretKey:       "test-secret-key-32-bytes-minimum!!",
		ZeroTierURL:     ztSrv.URL,
		SessionTTLHours: 24,
		PollIntervalSec: 10,
	}
	ztClient := ztclient.New(ztSrv.URL, "secret")
	mon := monitor.New(store, ztClient, 10*time.Second)
	srv := NewServer(cfg, store, box, ztClient, mon, "1.0.3-test")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	doReq := func(method, path string, body any, cookie *http.Cookie) (*http.Response, map[string]any) {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, ts.URL+path, rdr)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp, out
	}

	resp, _ := doReq("POST", "/api/auth/setup", map[string]any{
		"username": "root", "name": "超管", "email": "root@example.com", "password": "SuperPassword123!",
	}, nil)
	if resp.StatusCode != 201 {
		t.Fatalf("setup failed: %d", resp.StatusCode)
	}
	cookie := resp.Cookies()[0]

	resp, netRes := doReq("POST", "/api/networks", map[string]any{"name": "SortNet", "private": true}, cookie)
	if resp.StatusCode != 201 {
		t.Fatalf("create network failed: %d", resp.StatusCode)
	}
	nwid := netRes["nwid"].(string)

	// Seed 4 members on controller: two direct online, one relay, one offline.
	mockZT.mu.Lock()
	mockZT.members[nwid]["2222222222"] = map[string]any{"id": "2222222222", "address": "2222222222", "nwid": nwid, "authorized": true, "ipAssignments": []string{"10.0.0.2"}}
	mockZT.members[nwid]["1111111111"] = map[string]any{"id": "1111111111", "address": "1111111111", "nwid": nwid, "authorized": true, "ipAssignments": []string{"10.0.0.1"}}
	mockZT.members[nwid]["3333333333"] = map[string]any{"id": "3333333333", "address": "3333333333", "nwid": nwid, "authorized": true, "ipAssignments": []string{"10.0.0.3"}}
	mockZT.members[nwid]["0000000001"] = map[string]any{"id": "0000000001", "address": "0000000001", "nwid": nwid, "authorized": true, "ipAssignments": []string{"10.0.0.4"}}
	mockZT.peers = []ztclient.Peer{
		{Address: "2222222222", Latency: 5, Paths: []ztclient.PeerPath{{Address: "192.168.1.2/9993", Active: true, Preferred: true, LastReceive: nowMs - 1000}}},
		{Address: "1111111111", Latency: 20, Paths: []ztclient.PeerPath{{Address: "1.2.3.4/9993", Active: true, Preferred: true, LastReceive: nowMs - 5000}}},
		{Address: "3333333333", Latency: -1, Paths: []ztclient.PeerPath{}},
	}
	mockZT.mu.Unlock()

	mon.SyncOnce(t.Context())

	// Check deterministic order: direct (1111111111, 2222222222) -> relay (3333333333) -> offline (0000000001).
	// Even though 2222222222 has newer lastReceive and is LAN vs WAN, node_id ASC stays stable!
	resp, mRes := doReq("GET", "/api/networks/"+nwid+"/members", nil, cookie)
	if resp.StatusCode != 200 {
		t.Fatalf("list members failed: %d", resp.StatusCode)
	}
	mems := mRes["members"].([]any)
	gotOrder := []string{}
	for _, it := range mems {
		gotOrder = append(gotOrder, it.(map[string]any)["nodeId"].(string))
	}
	wantOrder := []string{"1111111111", "2222222222", "3333333333", "0000000001"}
	if strings.Join(gotOrder, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("unexpected member order: got=%v want=%v", gotOrder, wantOrder)
	}

	// Update name and description via ZTONET API -> must propagate BOTH to ZeroTierOne controller.
	resp, _ = doReq("PUT", "/api/networks/"+nwid+"/members/1111111111", map[string]any{
		"name":        "北京主节点",
		"description": "核心网关",
	}, cookie)
	if resp.StatusCode != 200 {
		t.Fatalf("update member failed: %d", resp.StatusCode)
	}
	mockZT.mu.Lock()
	c1 := mockZT.members[nwid]["1111111111"]
	gotName, _ := c1["name"].(string)
	gotDesc, _ := c1["description"].(string)
	mockZT.mu.Unlock()
	if gotName != "北京主节点" || gotDesc != "核心网关" {
		t.Fatalf("expected controller to receive name & description, got name=%q desc=%q", gotName, gotDesc)
	}

	// Simulate an existing SQLite row that has name & description not yet present on controller -> SyncOnce must backfill!
	_, err = store.DB.Exec(`UPDATE network_members SET name = ?, description = ? WHERE nwid = ? AND node_id = ?`, "上海备机", "灾备节点", nwid, "2222222222")
	if err != nil {
		t.Fatalf("seed db name/desc: %v", err)
	}
	mon.SyncOnce(t.Context())
	mockZT.mu.Lock()
	c2 := mockZT.members[nwid]["2222222222"]
	gotName2, _ := c2["name"].(string)
	gotDesc2, _ := c2["description"].(string)
	mockZT.mu.Unlock()
	if gotName2 != "上海备机" || gotDesc2 != "灾备节点" {
		t.Fatalf("expected SyncOnce backfill to controller, got name=%q desc=%q", gotName2, gotDesc2)
	}
}
