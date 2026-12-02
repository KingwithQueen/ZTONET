// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package monitor

import (
	"net"
	"strings"

	"github.com/KingwithQueen/ZTONET/internal/ztclient"
)

// ConnectionStatus enumerates precise, unambiguous member connection states.
type ConnectionStatus string

const (
	StatusOffline    ConnectionStatus = "OFFLINE"
	StatusRelay      ConnectionStatus = "RELAY"
	StatusDirectLAN  ConnectionStatus = "DIRECT_LAN"
	StatusDirectWAN  ConnectionStatus = "DIRECT_WAN"
	StatusController ConnectionStatus = "CONTROLLER"
)

const (
	// ZeroTierOne sends autoconf heartbeats every 60s (ZT_NETWORK_AUTOCONF_DELAY)
	// and peer pings every 60s (ZT_PEER_PING_PERIOD). Two missed heartbeats +
	// jitter (135s) reliably indicates a path or node went silent, without waiting
	// for ZeroTierOne's 243s path expiry or 500s peer eviction!
	DirectStaleThresholdMs     int64 = 135_000
	ExtendedHeartbeatTimeoutMs int64 = 135_000
	// ZeroTierOne evicts dead peers from /peer after ZT_PEER_ACTIVITY_TIMEOUT (500s).
	// If a previously-direct peer has empty paths and remains in /peer beyond 520s,
	// ZeroTierOne mathematically MUST still be receiving relayed packets from it.
	RelayEvictionGraceMs int64 = 520_000
)

// PeerMemory tracks in-memory state per node to separate post-direct zombie paths
// (243s–500s in ZeroTierOne Topology) from genuine relayed peers.
type PeerMemory struct {
	LastDirectRecvMs   int64
	LastPhysicalAddr   string
	LastConfirmedState ConnectionStatus
	PendingState       ConnectionStatus
	PendingSinceMs     int64
}

// EvalInput collects all observations available for one (nwid, nodeID) at nowMs.
type EvalInput struct {
	NodeID            string
	ControllerAddress string
	ControllerNowMs   int64
	Peer              *ztclient.Peer
	ControllerMember  *ztclient.ControllerMember
	StoredLastSeenMs  int64
	StoredPhysical    string
	Memory            *PeerMemory
}

// EvalResult is the deterministic classification of a member's connection state.
type EvalResult struct {
	Status          ConnectionStatus
	Online          bool
	LastSeenMs      int64
	PhysicalAddress string
	Latency         int
	VMajor          int
	VMinor          int
	VRev            int
	UsedExtended    bool
}

// EvaluateMemberStatus classifies a ZeroTier member accurately in BOTH standard
// ZeroTierOne mode and optional telemetry-extended mode.
func EvaluateMemberStatus(in EvalInput) EvalResult {
	res := EvalResult{
		Status:          StatusOffline,
		Online:          false,
		LastSeenMs:      in.StoredLastSeenMs,
		PhysicalAddress: in.StoredPhysical,
		Latency:         -1,
		VMajor:          -1,
		VMinor:          -1,
		VRev:            -1,
	}

	nowMs := in.ControllerNowMs

	// Pull version info from peer or controller member if known.
	if in.Peer != nil && in.Peer.VersionMajor > 0 {
		res.VMajor = in.Peer.VersionMajor
		res.VMinor = in.Peer.VersionMinor
		res.VRev = in.Peer.VersionRev
	} else if in.ControllerMember != nil && in.ControllerMember.VMajor > 0 {
		res.VMajor = in.ControllerMember.VMajor
		res.VMinor = in.ControllerMember.VMinor
		res.VRev = in.ControllerMember.VRev
	}

	// Case 0: Controller's own node is always online as CONTROLLER.
	if in.ControllerAddress != "" && strings.EqualFold(in.NodeID, in.ControllerAddress) {
		res.Status = StatusController
		res.Online = true
		res.LastSeenMs = nowMs
		res.Latency = 0
		return res
	}

	// Check optional extended telemetry fields (per-network lastRequestTime & peer.lastReceive).
	var extMemberReqMs int64
	if in.ControllerMember != nil && in.ControllerMember.LastRequestTime > 0 {
		extMemberReqMs = in.ControllerMember.LastRequestTime
	}
	var extPeerRecvMs int64
	if in.Peer != nil && in.Peer.LastReceive > 0 {
		extPeerRecvMs = in.Peer.LastReceive
	}
	extBestMs := maxInt64(extMemberReqMs, extPeerRecvMs)
	hasExtended := extBestMs > 0

	// Helper to find best active direct path & freshest lastReceive among active paths.
	var bestPath *ztclient.PeerPath
	var maxPathRecvMs int64
	if in.Peer != nil {
		for i := range in.Peer.Paths {
			p := &in.Peer.Paths[i]
			if !p.Active || p.Expired {
				continue
			}
			if p.LastReceive > maxPathRecvMs {
				maxPathRecvMs = p.LastReceive
			}
			if bestPath == nil || (p.Preferred && !bestPath.Preferred) || (p.Preferred == bestPath.Preferred && p.LastReceive > bestPath.LastReceive) {
				bestPath = p
			}
		}
	}

	// Case 1: Peer NOT present in /peer.
	if in.Peer == nil {
		// With extended telemetry, a member might still have checked in recently via relay.
		if extMemberReqMs > 0 {
			res.UsedExtended = true
			res.LastSeenMs = maxInt64(res.LastSeenMs, extMemberReqMs)
			if nowMs-extMemberReqMs <= ExtendedHeartbeatTimeoutMs {
				res.Status = StatusRelay
				res.Online = true
			}
		}
		return res
	}

	// Case 2: Peer IS in /peer and has at least one active direct path.
	if bestPath != nil {
		if bestPath.Address != "" {
			res.PhysicalAddress = bestPath.Address
			if in.Memory != nil {
				in.Memory.LastPhysicalAddr = bestPath.Address
			}
		}
		if maxPathRecvMs > 0 {
			res.LastSeenMs = maxInt64(res.LastSeenMs, maxPathRecvMs)
			if in.Memory != nil && maxPathRecvMs > in.Memory.LastDirectRecvMs {
				in.Memory.LastDirectRecvMs = maxPathRecvMs
			}
		}

		// Determine whether the direct path is actively receiving packets.
		pathAge := nowMs - maxPathRecvMs
		directFresh := (maxPathRecvMs > 0 && pathAge <= DirectStaleThresholdMs) ||
			// Handle edge case where a brand-new path hasn't populated lastReceive yet but latency is valid.
			(maxPathRecvMs == 0 && in.Peer.Latency >= 0)

		if directFresh {
			if isLANEndpoint(bestPath.Address) {
				res.Status = StatusDirectLAN
			} else {
				res.Status = StatusDirectWAN
			}
			res.Online = true
			res.Latency = in.Peer.Latency
			if maxPathRecvMs == 0 {
				res.LastSeenMs = maxInt64(res.LastSeenMs, nowMs)
			}
			return res
		}

		// Direct path is silent (>135s, <243s before ZeroTierOne expires it).
		// Check if extended telemetry proves it switched to relay.
		if hasExtended {
			res.UsedExtended = true
			res.LastSeenMs = maxInt64(res.LastSeenMs, extBestMs)
			if extBestMs > maxPathRecvMs && nowMs-extBestMs <= ExtendedHeartbeatTimeoutMs {
				res.Status = StatusRelay
				res.Online = true
				return res
			}
		}
		// Otherwise: genuinely OFFLINE, preserving exact maxPathRecvMs as LastSeen!
		return res
	}

	// Case 3: Peer IS in /peer, but paths[] is EMPTY (either relayed OR dying post-direct zombie).
	if hasExtended {
		res.UsedExtended = true
		res.LastSeenMs = maxInt64(res.LastSeenMs, extBestMs)
		if nowMs-extBestMs <= ExtendedHeartbeatTimeoutMs {
			res.Status = StatusRelay
			res.Online = true
			return res
		}
		// Extended telemetry confirms silence > 135s => OFFLINE with exact timestamp!
		return res
	}

	// Standard unmodified ZeroTierOne fallback (no extended fields):
	// Distinguish 243s–500s post-direct zombie window from genuine relayed peers.
	if in.Memory != nil && in.Memory.LastDirectRecvMs > 0 {
		sinceDirect := nowMs - in.Memory.LastDirectRecvMs
		if sinceDirect < RelayEvictionGraceMs {
			// Still inside ZeroTierOne's 500s eviction window after a direct path died.
			// Do NOT falsely classify as RELAY and do NOT overwrite LastSeen!
			res.LastSeenMs = maxInt64(res.LastSeenMs, in.Memory.LastDirectRecvMs)
			return res
		}
		// Survived > 520s in /peer with empty paths => ZeroTierOne IS receiving relayed packets!
		res.Status = StatusRelay
		res.Online = true
		res.LastSeenMs = maxInt64(res.LastSeenMs, nowMs)
		return res
	}

	// Never had a direct path and currently appears in /peer => genuine RELAY peer!
	res.Status = StatusRelay
	res.Online = true
	res.LastSeenMs = maxInt64(res.LastSeenMs, nowMs)
	return res
}

// IsLANEndpoint returns true when the ip/port endpoint belongs to private,
// loopback, link-local, CGNAT, or RFC4193 ULA address space.
func isLANEndpoint(endpoint string) bool {
	if endpoint == "" {
		return false
	}
	host := endpoint
	if idx := strings.LastIndexByte(endpoint, '/'); idx > 0 {
		host = endpoint[:idx]
	}
	host = strings.Trim(host, "[]")
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return true
	}
	// Check CGNAT 100.64.0.0/10
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return true
		}
	}
	return false
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
