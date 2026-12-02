// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package rulecompiler

import (
	"testing"
)

func TestCompileDefaultRules(t *testing.T) {
	res, cerr := Compile(DefaultRuleSource)
	if cerr != nil {
		t.Fatalf("unexpected compile error: %v", cerr)
	}
	if len(res.Rules) != 5 {
		t.Fatalf("expected 5 rules, got %d: %#v", len(res.Rules), res.Rules)
	}
	if res.Rules[0]["type"] != "MATCH_ETHERTYPE" || res.Rules[0]["etherType"] != uint64(0x0800) || res.Rules[0]["not"] != true {
		t.Fatalf("unexpected first rule: %#v", res.Rules[0])
	}
	if res.Rules[3]["type"] != "ACTION_DROP" {
		t.Fatalf("expected ACTION_DROP at index 3, got %#v", res.Rules[3])
	}
	if res.Rules[4]["type"] != "ACTION_ACCEPT" {
		t.Fatalf("expected ACTION_ACCEPT at index 4, got %#v", res.Rules[4])
	}
}

func TestCompileCapabilitiesTagsMacros(t *testing.T) {
	src := `
macro allow_ssh($dst)
	accept
		ipprotocol tcp
		and dport 22
		and ipdest $dst
	;
;

tag department
	id 1000
	default 0
	enum 100 engineering
	enum 200 sales
;

tag clearance
	id 1001
	flag 0 read
	flag 1 write
	flag read,write admin
;

cap superuser
	id 1
	accept;
;

drop
	not ethertype ipv4
	and not ethertype arp
	and not ethertype ipv6
;

drop
	chr tcp_syn
	and not chr tcp_ack
	and not teq department 0
;

include allow_ssh(10.147.20.0/24)

accept
	tand clearance admin
	and sport 1024-65535
;
`
	res, cerr := Compile(src)
	if cerr != nil {
		t.Fatalf("compile failed: %v", cerr)
	}
	if len(res.TagsByName) != 2 {
		t.Fatalf("expected 2 tags, got %d", len(res.TagsByName))
	}
	if res.TagsByName["department"].Enums["engineering"] != 100 {
		t.Fatalf("unexpected enum: %#v", res.TagsByName["department"])
	}
	if res.TagsByName["clearance"].Flags["admin"] != 3 {
		t.Fatalf("expected admin flag = 3, got %d", res.TagsByName["clearance"].Flags["admin"])
	}
	if len(res.Capabilities) != 1 || res.CapabilitiesByName["superuser"].ID != 1 {
		t.Fatalf("unexpected capabilities: %#v", res.CapabilitiesByName)
	}
	// Verify chr tcp_syn bit 1 => 0000000000000002
	foundChr := false
	for _, r := range res.Rules {
		if r["type"] == "MATCH_CHARACTERISTICS" && r["mask"] == "0000000000000002" {
			foundChr = true
		}
	}
	if !foundChr {
		t.Fatalf("expected tcp_syn characteristic mask 0000000000000002 in rules: %#v", res.Rules)
	}
}

func TestCompileSyntaxError(t *testing.T) {
	_, cerr := Compile("accept ipsrc 192.168.1.1;") // missing /bits
	if cerr == nil {
		t.Fatal("expected syntax error for missing /bits")
	}
	if cerr.Line != 1 {
		t.Fatalf("expected line 1, got %d", cerr.Line)
	}
}

func TestCompileOfficialCapabilitiesAndTagsParity(t *testing.T) {
	src := `
drop
	not ethertype 0x0800 # IPv4
	not ethertype 0x0806 # IPv4 ARP
	not ethertype 0x86dd # IPv6
;

cap ssh
	id 1000
	accept
		ipprotocol tcp
		dport 22
	;
;

tag department
	id 1000
	enum 100 sales
	enum 200 marketing
	enum 300 accounting
	enum 400 engineering
;

accept
	tdiff department 0
;

accept;
`
	res, cerr := Compile(src)
	if cerr != nil {
		t.Fatalf("compile failed: %v", cerr)
	}
	if len(res.Rules) != 7 {
		t.Fatalf("expected 7 rules matching official compiler, got %d", len(res.Rules))
	}
	if res.Rules[4]["type"] != "MATCH_TAGS_DIFFERENCE" || res.Rules[4]["id"] != uint32(1000) || res.Rules[4]["value"] != uint32(0) {
		t.Fatalf("unexpected rule 4: %#v", res.Rules[4])
	}
	sshCap, ok := res.CapabilitiesByName["ssh"]
	if !ok || sshCap.ID != 1000 || len(sshCap.Rules) != 3 {
		t.Fatalf("unexpected ssh capability: %#v", sshCap)
	}
	dept, ok := res.TagsByName["department"]
	if !ok || dept.ID != 1000 || dept.Default != nil || dept.Enums["engineering"] != 400 {
		t.Fatalf("unexpected department tag: %#v", dept)
	}
}

