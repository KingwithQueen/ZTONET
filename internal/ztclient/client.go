// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// Package ztclient provides a lightweight, pooled HTTP client for the
// ZeroTierOne local service & embedded controller JSON API, with seamless
// dual-mode support for standard and optional telemetry-patched controllers.
package ztclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// NodeStatus maps ZeroTierOne GET /status.
type NodeStatus struct {
	Address           string `json:"address"`
	PublicIdentity    string `json:"publicIdentity"`
	WorldID           uint64 `json:"worldId"`
	WorldTimestamp    uint64 `json:"worldTimestamp"`
	Online            bool   `json:"online"`
	TCPFallbackActive bool   `json:"tcpFallbackActive"`
	VersionMajor      int    `json:"versionMajor"`
	VersionMinor      int    `json:"versionMinor"`
	VersionRev        int    `json:"versionRev"`
	Version           string `json:"version"`
	Clock             int64  `json:"clock"`
}

// ControllerStatus maps ZeroTierOne GET /controller.
type ControllerStatus struct {
	Controller    bool  `json:"controller"`
	APIVersion    int   `json:"apiVersion"`
	Clock         int64 `json:"clock"`
	DatabaseReady bool  `json:"databaseReady"`
	// Optional telemetry extension marker from patches/zerotier-one-telemetry.patch
	TelemetryExtended bool `json:"telemetryExtended,omitempty"`
	// Optional peer-names extension marker from JVN ZeroTierOne builds
	PeerNamesSupported bool `json:"peerNamesSupported,omitempty"`
}

// PeerPath maps an entry in ZeroTierOne GET /peer -> paths[].
type PeerPath struct {
	Address       string `json:"address"`
	LastSend      int64  `json:"lastSend"`
	LastReceive   int64  `json:"lastReceive"`
	TrustedPathID uint64 `json:"trustedPathId"`
	Active        bool   `json:"active"`
	Expired       bool   `json:"expired"`
	Preferred     bool   `json:"preferred"`
	LocalSocket   int64  `json:"localSocket"`
	LocalPort     int    `json:"localPort"`
}

// Peer maps an entry in ZeroTierOne GET /peer.
type Peer struct {
	Address      string     `json:"address"`
	VersionMajor int        `json:"versionMajor"`
	VersionMinor int        `json:"versionMinor"`
	VersionRev   int        `json:"versionRev"`
	Version      string     `json:"version"`
	Latency      int        `json:"latency"`
	Role         string     `json:"role"`
	IsBonded     bool       `json:"isBonded"`
	Tunneled     bool       `json:"tunneled"`
	Paths        []PeerPath `json:"paths"`
	// Optional extended field (from patches/zerotier-one-telemetry.patch):
	// exact Peer::lastReceive() ms timestamp covering both direct & relayed packets!
	LastReceive int64 `json:"lastReceive,omitempty"`
	// Optional peer name/description populated by JVN ZeroTierOne builds
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
}

// Route represents a ZeroTier managed route.
type Route struct {
	Target string  `json:"target"`
	Via    *string `json:"via"`
}

// IPPool represents an IPv4/IPv6 auto-assignment pool.
type IPPool struct {
	IPRangeStart string `json:"ipRangeStart"`
	IPRangeEnd   string `json:"ipRangeEnd"`
}

// DNSConfig represents ZeroTier network DNS settings.
type DNSConfig struct {
	Domain  string   `json:"domain"`
	Servers []string `json:"servers"`
}

// V4AssignMode configures IPv4 auto-assignment.
type V4AssignMode struct {
	ZT bool `json:"zt"`
}

// V6AssignMode configures IPv6 auto-assignment.
type V6AssignMode struct {
	ZT      bool `json:"zt"`
	RFC4193 bool `json:"rfc4193"`
	SixPlan bool `json:"6plane"`
}

// Network represents a ZeroTierOne controller network object.
type Network struct {
	ID                string           `json:"id"`
	NWID              string           `json:"nwid"`
	Name              string           `json:"name"`
	Private           bool             `json:"private"`
	CreationTime      int64            `json:"creationTime"`
	Revision          int64            `json:"revision"`
	MulticastLimit    int              `json:"multicastLimit"`
	EnableBroadcast   bool             `json:"enableBroadcast"`
	MTU               int              `json:"mtu"`
	V4AssignMode      V4AssignMode     `json:"v4AssignMode"`
	V6AssignMode      V6AssignMode     `json:"v6AssignMode"`
	IPAssignmentPools []IPPool         `json:"ipAssignmentPools"`
	Routes            []Route          `json:"routes"`
	DNS               any              `json:"dns"` // array or object depending on ZT version
	Rules             []map[string]any `json:"rules"`
	Capabilities      []map[string]any `json:"capabilities"`
	Tags              []map[string]any `json:"tags"`
	RulesSource       string           `json:"rulesSource,omitempty"`
}

// ParseDNS extracts normalized DNSConfig from ZeroTier's dns field (which may be [] or {}).
func (n *Network) ParseDNS() DNSConfig {
	var out DNSConfig
	if n == nil || n.DNS == nil {
		return out
	}
	b, err := json.Marshal(n.DNS)
	if err != nil {
		return out
	}
	var obj DNSConfig
	if err := json.Unmarshal(b, &obj); err == nil {
		if obj.Servers == nil {
			obj.Servers = []string{}
		}
		return obj
	}
	out.Servers = []string{}
	return out
}

// ControllerMember represents a ZeroTierOne controller member object.
type ControllerMember struct {
	ID                   string    `json:"id"`
	Address              string    `json:"address"`
	NWID                 string    `json:"nwid"`
	Name                 string    `json:"name,omitempty"`
	Description          string    `json:"description,omitempty"`
	Identity             string    `json:"identity,omitempty"`
	Authorized           bool      `json:"authorized"`
	ActiveBridge         bool      `json:"activeBridge"`
	NoAutoAssignIPs      bool      `json:"noAutoAssignIps"`
	IPAssignments        []string  `json:"ipAssignments"`
	Tags                 [][]int64 `json:"tags"`
	Capabilities         []int64   `json:"capabilities"`
	CreationTime         int64     `json:"creationTime"`
	Revision             int64     `json:"revision"`
	LastAuthorizedTime   int64     `json:"lastAuthorizedTime"`
	LastDeauthorizedTime int64     `json:"lastDeauthorizedTime"`
	VMajor               int       `json:"vMajor"`
	VMinor               int       `json:"vMinor"`
	VRev                 int       `json:"vRev"`
	VProto               int       `json:"vProto"`
	SSOExempt            bool      `json:"ssoExempt,omitempty"`
	// Optional extended fields (from patches/zerotier-one-telemetry.patch):
	// exact per-network _memberStatus[msk].lastRequestTime ms & online bool!
	LastRequestTime  int64 `json:"lastRequestTime,omitempty"`
	ControllerOnline *bool `json:"controllerOnline,omitempty"`
}

// APIError represents an HTTP error returned by ZeroTierOne.
type APIError struct {
	StatusCode int
	Body       string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("ZeroTier 控制器返回错误 (HTTP %d): %s", e.StatusCode, strings.TrimSpace(e.Body))
}

// Client talks to a ZeroTierOne controller instance.
type Client struct {
	mu      sync.RWMutex
	baseURL string
	secret  string
	http    *http.Client
}

// New creates a new ZeroTierOne controller API client.
func New(baseURL, secret string) *Client {
	return &Client{
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		secret:  strings.TrimSpace(secret),
		http: &http.Client{
			Timeout: 8 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        16,
				MaxIdleConnsPerHost: 16,
				IdleConnTimeout:     60 * time.Second,
			},
		},
	}
}

// Configure updates endpoint URL and auth secret dynamically at runtime.
func (c *Client) Configure(baseURL, secret string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	c.secret = strings.TrimSpace(secret)
}

// Config returns the current baseURL and secret.
func (c *Client) Config() (string, string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.baseURL, c.secret
}

func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	baseURL, secret := c.Config()
	if baseURL == "" {
		return errors.New("未配置 ZeroTier 控制器地址")
	}
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, baseURL+path, reader)
	if err != nil {
		return err
	}
	if secret != "" {
		req.Header.Set("X-ZT1-Auth", secret)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("无法连接 ZeroTier 控制器 (%s): %w", baseURL, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return &APIError{StatusCode: resp.StatusCode, Body: string(raw)}
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("解析 ZeroTier 响应失败 (%s): %w", path, err)
		}
	}
	return nil
}

func (c *Client) Status(ctx context.Context) (*NodeStatus, error) {
	var out NodeStatus
	if err := c.do(ctx, http.MethodGet, "/status", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ControllerStatus(ctx context.Context) (*ControllerStatus, error) {
	var out ControllerStatus
	if err := c.do(ctx, http.MethodGet, "/controller", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) Peers(ctx context.Context) ([]Peer, error) {
	var out []Peer
	if err := c.do(ctx, http.MethodGet, "/peer", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) ListNetworkIDs(ctx context.Context) ([]string, error) {
	var out []string
	if err := c.do(ctx, http.MethodGet, "/controller/network", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) GetNetwork(ctx context.Context, nwid string) (*Network, error) {
	var out Network
	if err := c.do(ctx, http.MethodGet, "/controller/network/"+nwid, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) CreateNetwork(ctx context.Context, controllerAddr string, payload map[string]any) (*Network, error) {
	if payload == nil {
		payload = map[string]any{}
	}
	var out Network
	// Prefer modern POST /controller/network, fallback to /controller/network/{addr}______
	err := c.do(ctx, http.MethodPost, "/controller/network", payload, &out)
	if err != nil && controllerAddr != "" {
		err = c.do(ctx, http.MethodPost, "/controller/network/"+controllerAddr+"______", payload, &out)
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) UpdateNetwork(ctx context.Context, nwid string, payload map[string]any) (*Network, error) {
	var out Network
	if err := c.do(ctx, http.MethodPost, "/controller/network/"+nwid, payload, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteNetwork(ctx context.Context, nwid string) error {
	return c.do(ctx, http.MethodDelete, "/controller/network/"+nwid, nil, nil)
}

func (c *Client) ListMemberRevisions(ctx context.Context, nwid string) (map[string]int64, error) {
	var out map[string]int64
	if err := c.do(ctx, http.MethodGet, "/controller/network/"+nwid+"/member", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ListMembersBulk fetches all members of a network in one request via ZeroTierOne's
// /unstable/controller/network/{nwid}/member endpoint, transparently falling back
// to /controller/network/{nwid}/member + individual fetches if unsupported.
func (c *Client) ListMembersBulk(ctx context.Context, nwid string) ([]ControllerMember, error) {
	var resp struct {
		Data []ControllerMember `json:"data"`
	}
	err := c.do(ctx, http.MethodGet, "/unstable/controller/network/"+nwid+"/member", nil, &resp)
	if err == nil && resp.Data != nil {
		return resp.Data, nil
	}
	// Fallback to standard stable endpoint
	revs, err := c.ListMemberRevisions(ctx, nwid)
	if err != nil {
		return nil, err
	}
	members := make([]ControllerMember, 0, len(revs))
	for mid := range revs {
		m, err := c.GetMember(ctx, nwid, mid)
		if err == nil && m != nil {
			members = append(members, *m)
		}
	}
	return members, nil
}

func (c *Client) GetMember(ctx context.Context, nwid, nodeID string) (*ControllerMember, error) {
	var out ControllerMember
	if err := c.do(ctx, http.MethodGet, "/controller/network/"+nwid+"/member/"+nodeID, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) UpdateMember(ctx context.Context, nwid, nodeID string, payload map[string]any) (*ControllerMember, error) {
	var out ControllerMember
	if err := c.do(ctx, http.MethodPost, "/controller/network/"+nwid+"/member/"+nodeID, payload, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteMember(ctx context.Context, nwid, nodeID string) error {
	return c.do(ctx, http.MethodDelete, "/controller/network/"+nwid+"/member/"+nodeID, nil, nil)
}
