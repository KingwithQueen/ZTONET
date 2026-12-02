// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package monitor

import (
	"testing"

	"github.com/KingwithQueen/ZTONET/internal/ztclient"
)

func TestEvaluateMemberStatus_DirectLifecycleNoFalseRelay(t *testing.T) {
	const t0 int64 = 1_700_000_000_000
	mem := &PeerMemory{}

	// 1. Online direct WAN (even if latency temporarily -1 right after handshake!)
	r1 := EvaluateMemberStatus(EvalInput{
		NodeID:            "1111111111",
		ControllerAddress: "aaaaaaaaaa",
		ControllerNowMs:   t0,
		Peer: &ztclient.Peer{
			Address:      "1111111111",
			Latency:      -1, // ztnet wrongly marks this RELAYED!
			VersionMajor: 1,
			VersionMinor: 16,
			VersionRev:   2,
			Paths: []ztclient.PeerPath{
				{Address: "203.0.113.5/9993", LastReceive: t0 - 10_000, Active: true, Preferred: true},
			},
		},
		Memory: mem,
	})
	if r1.Status != StatusDirectWAN || !r1.Online {
		t.Fatalf("expected DIRECT_WAN online, got %+v", r1)
	}
	if r1.LastSeenMs != t0-10_000 {
		t.Fatalf("expected exact path.lastReceive %d, got %d", t0-10_000, r1.LastSeenMs)
	}

	// 2. Direct LAN detection
	rLAN := EvaluateMemberStatus(EvalInput{
		NodeID:            "2222222222",
		ControllerAddress: "aaaaaaaaaa",
		ControllerNowMs:   t0,
		Peer: &ztclient.Peer{
			Address: "2222222222",
			Latency: 2,
			Paths: []ztclient.PeerPath{
				{Address: "192.168.1.50/9993", LastReceive: t0 - 5_000, Active: true, Preferred: true},
			},
		},
		Memory: &PeerMemory{},
	})
	if rLAN.Status != StatusDirectLAN || rLAN.Latency != 2 {
		t.Fatalf("expected DIRECT_LAN latency 2, got %+v", rLAN)
	}

	// 3. Peer disconnects: 150s later, path still exists in ZeroTierOne (<243s) with frozen lastReceive.
	// ZTONET must immediately mark it OFFLINE with exact lastReceive!
	r2 := EvaluateMemberStatus(EvalInput{
		NodeID:            "1111111111",
		ControllerAddress: "aaaaaaaaaa",
		ControllerNowMs:   t0 + 150_000,
		StoredLastSeenMs:  r1.LastSeenMs,
		Peer: &ztclient.Peer{
			Address: "1111111111",
			Latency: 20,
			Paths: []ztclient.PeerPath{
				{Address: "203.0.113.5/9993", LastReceive: t0 - 10_000, Active: true, Preferred: true},
			},
		},
		Memory: mem,
	})
	if r2.Status != StatusOffline || r2.Online {
		t.Fatalf("expected OFFLINE after direct silence, got %+v", r2)
	}
	if r2.LastSeenMs != t0-10_000 {
		t.Fatalf("lastSeen should stay frozen at %d, got %d", t0-10_000, r2.LastSeenMs)
	}

	// 4. 300s later: ZeroTierOne expired paths[] (>243s) but peer is still in /peer (<500s).
	// ztnet wrongly flips this to RELAYED and overwrites lastSeen=now; ZTONET keeps it OFFLINE!
	r3 := EvaluateMemberStatus(EvalInput{
		NodeID:            "1111111111",
		ControllerAddress: "aaaaaaaaaa",
		ControllerNowMs:   t0 + 300_000,
		StoredLastSeenMs:  r2.LastSeenMs,
		Peer: &ztclient.Peer{
			Address: "1111111111",
			Latency: -1,
			Paths:   nil,
		},
		Memory: mem,
	})
	if r3.Status != StatusOffline || r3.Online {
		t.Fatalf("expected OFFLINE during 243-500s zombie window, got %+v", r3)
	}
	if r3.LastSeenMs != t0-10_000 {
		t.Fatalf("lastSeen must remain %d, got %d", t0-10_000, r3.LastSeenMs)
	}

	// 5. 550s later: STILL in /peer past 520s => mathematically MUST be receiving relayed packets!
	r4 := EvaluateMemberStatus(EvalInput{
		NodeID:            "1111111111",
		ControllerAddress: "aaaaaaaaaa",
		ControllerNowMs:   t0 + 550_000,
		StoredLastSeenMs:  r3.LastSeenMs,
		Peer: &ztclient.Peer{
			Address: "1111111111",
			Latency: -1,
			Paths:   nil,
		},
		Memory: mem,
	})
	if r4.Status != StatusRelay || !r4.Online {
		t.Fatalf("expected RELAY after surviving 520s eviction window, got %+v", r4)
	}
}

func TestEvaluateMemberStatus_ExtendedTelemetryExactRelay(t *testing.T) {
	const t0 int64 = 1_700_000_000_000

	// Relayed peer with fresh extended lastRequestTime => RELAY with exact timestamp
	r1 := EvaluateMemberStatus(EvalInput{
		NodeID:            "3333333333",
		ControllerAddress: "aaaaaaaaaa",
		ControllerNowMs:   t0,
		Peer:              &ztclient.Peer{Address: "3333333333", Latency: -1, LastReceive: t0 - 20_000},
		ControllerMember:  &ztclient.ControllerMember{ID: "3333333333", LastRequestTime: t0 - 15_000},
		Memory:            &PeerMemory{},
	})
	if r1.Status != StatusRelay || !r1.Online || !r1.UsedExtended || r1.LastSeenMs != t0-15_000 {
		t.Fatalf("unexpected extended relay online: %+v", r1)
	}

	// Relayed peer disconnects: 150s later still in /peer, but lastRequestTime/lastReceive is stale => immediately OFFLINE!
	r2 := EvaluateMemberStatus(EvalInput{
		NodeID:            "3333333333",
		ControllerAddress: "aaaaaaaaaa",
		ControllerNowMs:   t0 + 150_000,
		StoredLastSeenMs:  r1.LastSeenMs,
		Peer:              &ztclient.Peer{Address: "3333333333", Latency: -1, LastReceive: t0 - 20_000},
		ControllerMember:  &ztclient.ControllerMember{ID: "3333333333", LastRequestTime: t0 - 15_000},
		Memory:            &PeerMemory{},
	})
	if r2.Status != StatusOffline || r2.Online || r2.LastSeenMs != t0-15_000 {
		t.Fatalf("expected immediate OFFLINE with exact lastSeen via extended telemetry, got %+v", r2)
	}
}
