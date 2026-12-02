// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package crypto

import (
	"testing"
	"time"
)

func TestPasswordBoxAndTOTP(t *testing.T) {
	hash, err := HashPassword("SecretPass123!")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !VerifyPassword("SecretPass123!", hash) || VerifyPassword("WrongPass", hash) {
		t.Fatal("VerifyPassword mismatch")
	}

	box, err := NewBox("my-master-secret-key")
	if err != nil {
		t.Fatalf("NewBox: %v", err)
	}
	enc, err := box.Encrypt("zt-controller-secret-token")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if enc == "zt-controller-secret-token" {
		t.Fatal("plaintext leaked in ciphertext")
	}
	dec, err := box.Decrypt(enc)
	if err != nil || dec != "zt-controller-secret-token" {
		t.Fatalf("Decrypt failed: %q err=%v", dec, err)
	}

	totpSec, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	now := time.Now().UTC()
	code, err := GenerateTOTPAt(totpSec, now)
	if err != nil || len(code) != 6 {
		t.Fatalf("GenerateTOTPAt: %q %v", code, err)
	}
	if !VerifyTOTP(totpSec, code, now) {
		t.Fatal("VerifyTOTP failed for valid code")
	}
	if VerifyTOTP(totpSec, "000000", now.Add(5*time.Minute)) && code != "000000" {
		t.Fatal("VerifyTOTP accepted stale/invalid code")
	}

	plain, hashed, err := GenerateRecoveryCodes(4)
	if err != nil || len(plain) != 4 || len(hashed) != 4 {
		t.Fatalf("GenerateRecoveryCodes failed: %v", err)
	}
	if !VerifyPassword(plain[0], hashed[0]) {
		t.Fatal("recovery code hash verification failed")
	}
}
