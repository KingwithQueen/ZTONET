// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package world

import (
	"encoding/hex"
	"os"
	"testing"
)

func TestBuildSignParsePlanetAndMoon(t *testing.T) {
	kp1, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair 1: %v", err)
	}
	kp2, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair 2: %v", err)
	}

	rootKP, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair root: %v", err)
	}
	fakeIdentity := "a1b2c3d4e5:0:" + hex.EncodeToString(rootKP.Public[:])

	roots := []RootConfig{
		{
			Identity:  fakeIdentity,
			Endpoints: []string{"203.0.113.10/9993", "2001:db8::10/9993"},
			Comments:  "test-root",
		},
	}

	// Build & verify Planet
	planetBlob, w, err := BuildAndSign(TypePlanet, WorldIDEarth, 1700000000000, roots, kp1, kp2.Public)
	if err != nil {
		t.Fatalf("BuildAndSign planet: %v", err)
	}
	parsed, err := Parse(planetBlob)
	if err != nil {
		t.Fatalf("Parse planet: %v", err)
	}
	if parsed.Type != TypePlanet || parsed.ID != WorldIDEarth || len(parsed.Roots) != 1 {
		t.Fatalf("unexpected parsed planet: %#v", parsed)
	}
	if parsed.Roots[0].Identity != fakeIdentity || len(parsed.Roots[0].Endpoints) != 2 {
		t.Fatalf("unexpected parsed root: %#v", parsed.Roots[0])
	}
	toSign, _ := w.serialize(true)
	if !VerifySignature(kp1.Public, toSign, parsed.Signature) {
		t.Fatal("planet signature verification failed")
	}

	// Build & verify Moon
	moonID, err := MoonIDFromNodeID("a1b2c3d4e5")
	if err != nil {
		t.Fatalf("MoonIDFromNodeID: %v", err)
	}
	moonBlob, mw, err := BuildAndSign(TypeMoon, moonID, 1700000000001, roots, kp1, kp2.Public)
	if err != nil {
		t.Fatalf("BuildAndSign moon: %v", err)
	}
	parsedMoon, err := Parse(moonBlob)
	if err != nil {
		t.Fatalf("Parse moon: %v", err)
	}
	if parsedMoon.Type != TypeMoon || parsedMoon.ID != moonID {
		t.Fatalf("unexpected parsed moon: %#v", parsedMoon)
	}
	mSign, _ := mw.serialize(true)
	if !VerifySignature(kp1.Public, mSign, parsedMoon.Signature) {
		t.Fatal("moon signature verification failed")
	}
}

func TestParseRealJVNPlanetIfPresent(t *testing.T) {
	const jvnPlanet = "/home/antigravity/KingwithQueen/ZeroTierOne/jvn/Resources/planet"
	data, err := os.ReadFile(jvnPlanet)
	if err != nil {
		t.Skip("JVN planet file not present in this environment")
	}
	w, err := Parse(data)
	if err != nil {
		t.Fatalf("failed to parse real JVN planet: %v", err)
	}
	if w.Type != TypePlanet || len(w.Roots) == 0 {
		t.Fatalf("unexpected JVN planet structure: %#v", w)
	}
	t.Logf("Parsed real JVN planet successfully: ID=%d roots=%d endpoints=%v", w.ID, len(w.Roots), w.Roots[0].Endpoints)
}
