// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// Package world implements ZeroTier World (Planet & Moon) binary parsing,
// serialization, and Curve25519/Ed25519 signing strictly following ZeroTierOne's
// node/World.hpp wire format.
package world

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
)

const (
	TypeNull   uint8 = 0
	TypePlanet uint8 = 1
	TypeMoon   uint8 = 127

	WorldIDEarth uint64 = 149604618
	WorldIDMars  uint64 = 227883110

	PublicKeyLen  = 64
	PrivateKeyLen = 64
	SignatureLen  = 96
	AddressLen    = 5

	MaxRoots            = 4
	MaxEndpointsPerRoot = 32
)

// RootConfig describes a root server node and its stable UDP endpoints (ip/port).
type RootConfig struct {
	Identity  string   `json:"identity"`  // identity.public string: "<10-hex>:0:<128-hex>"
	Endpoints []string `json:"endpoints"` // e.g. ["1.2.3.4/9993", "2001:db8::1/9993"]
	Comments  string   `json:"comments,omitempty"`
}

// World represents a parsed or constructed ZeroTier Planet or Moon definition.
type World struct {
	Type                  uint8        `json:"type"`
	ID                    uint64       `json:"id"`
	Timestamp             uint64       `json:"timestamp"`
	UpdatesMustBeSignedBy [64]byte     `json:"-"`
	Signature             [96]byte     `json:"-"`
	Roots                 []RootConfig `json:"roots"`
}

// SigningKeyPair represents a ZeroTier C25519 dual keypair (32B Curve25519 + 32B Ed25519).
type SigningKeyPair struct {
	Public  [64]byte
	Private [64]byte
}

// GenerateSigningKeyPair generates a fresh ZeroTier C25519 keypair suitable for signing Worlds.
func GenerateSigningKeyPair() (SigningKeyPair, error) {
	var kp SigningKeyPair
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return kp, err
	}
	var dhPriv, dhPub [32]byte
	if _, err := rand.Read(dhPriv[:]); err != nil {
		return kp, err
	}
	curve25519.ScalarBaseMult(&dhPub, &dhPriv)
	copy(kp.Public[0:32], dhPub[:])
	copy(kp.Private[0:32], dhPriv[:])
	copy(kp.Public[32:64], edPub[0:32])
	copy(kp.Private[32:64], edPriv[0:32])
	return kp, nil
}

// KeyPairFromHex reconstructs a SigningKeyPair from 128-char hex strings.
func KeyPairFromHex(pubHex, privHex string) (SigningKeyPair, error) {
	var kp SigningKeyPair
	pb, err := hex.DecodeString(strings.TrimSpace(pubHex))
	if err != nil || len(pb) != PublicKeyLen {
		return kp, errors.New("签名公钥格式无效（需 64 字节十六进制）")
	}
	sb, err := hex.DecodeString(strings.TrimSpace(privHex))
	if err != nil || len(sb) != PrivateKeyLen {
		return kp, errors.New("签名私钥格式无效（需 64 字节十六进制）")
	}
	copy(kp.Public[:], pb)
	copy(kp.Private[:], sb)
	return kp, nil
}

// Sign computes ZeroTier's 96-byte C25519 signature: ed25519.Sign(sha512(msg)[:32]) || sha512(msg)[:32].
func (kp SigningKeyPair) Sign(msg []byte) [SignatureLen]byte {
	digest := sha512.Sum512(msg)
	edPriv := make([]byte, ed25519.PrivateKeySize)
	copy(edPriv[0:32], kp.Private[32:64])
	copy(edPriv[32:64], kp.Public[32:64])
	sig64 := ed25519.Sign(edPriv, digest[:32])
	var out [SignatureLen]byte
	copy(out[0:64], sig64)
	copy(out[64:96], digest[:32])
	return out
}

// VerifySignature checks a 96-byte ZeroTier C25519 signature against pub and msg.
func VerifySignature(pub [PublicKeyLen]byte, msg []byte, sig [SignatureLen]byte) bool {
	digest := sha512.Sum512(msg)
	if !bytes.Equal(digest[:32], sig[64:96]) {
		return false
	}
	return ed25519.Verify(pub[32:64], digest[:32], sig[0:64])
}

// BuildAndSign builds a Planet or Moon binary signed by prevKey and chained to nextPub.
func BuildAndSign(worldType uint8, worldID, timestampMs uint64, roots []RootConfig, signKey SigningKeyPair, nextPub [PublicKeyLen]byte) ([]byte, *World, error) {
	if worldType != TypePlanet && worldType != TypeMoon {
		return nil, nil, errors.New("无效的 World 类型")
	}
	if len(roots) == 0 || len(roots) > MaxRoots {
		return nil, nil, fmt.Errorf("根服务器数量必须在 1 到 %d 之间", MaxRoots)
	}
	if timestampMs == 0 {
		timestampMs = uint64(time.Now().UnixMilli())
	}

	w := &World{
		Type:                  worldType,
		ID:                    worldID,
		Timestamp:             timestampMs,
		UpdatesMustBeSignedBy: nextPub,
		Roots:                 roots,
	}

	toSign, err := w.serialize(true)
	if err != nil {
		return nil, nil, err
	}
	w.Signature = signKey.Sign(toSign)

	blob, err := w.serialize(false)
	if err != nil {
		return nil, nil, err
	}
	return blob, w, nil
}

// Parse deserializes a ZeroTier binary planet or moon file.
func Parse(data []byte) (*World, error) {
	if len(data) < 1+8+8+PublicKeyLen+SignatureLen+1 {
		return nil, errors.New("World 二进制数据长度不足")
	}
	p := 0
	w := &World{}
	w.Type = data[p]
	p++
	if w.Type != TypePlanet && w.Type != TypeMoon && w.Type != TypeNull {
		return nil, fmt.Errorf("未知的 World 类型: %d", w.Type)
	}
	w.ID = binary.BigEndian.Uint64(data[p : p+8])
	p += 8
	w.Timestamp = binary.BigEndian.Uint64(data[p : p+8])
	p += 8
	copy(w.UpdatesMustBeSignedBy[:], data[p:p+PublicKeyLen])
	p += PublicKeyLen
	copy(w.Signature[:], data[p:p+SignatureLen])
	p += SignatureLen

	numRoots := int(data[p])
	p++
	if numRoots > MaxRoots {
		return nil, errors.New("根服务器数量超过协议上限")
	}
	w.Roots = make([]RootConfig, 0, numRoots)
	for i := 0; i < numRoots; i++ {
		if p+AddressLen+1+PublicKeyLen+1 > len(data) {
			return nil, errors.New("节点身份数据截断")
		}
		addr := data[p : p+AddressLen]
		p += AddressLen
		idType := data[p]
		p++
		if idType != 0 {
			return nil, fmt.Errorf("不支持的 Identity 类型: %d", idType)
		}
		pub := data[p : p+PublicKeyLen]
		p += PublicKeyLen
		privLen := int(data[p])
		p++
		if privLen > 0 {
			if p+privLen > len(data) {
				return nil, errors.New("节点私钥数据截断")
			}
			p += privLen
		}
		if p >= len(data) {
			return nil, errors.New("端点计数截断")
		}
		numEps := int(data[p])
		p++
		if numEps > MaxEndpointsPerRoot {
			return nil, errors.New("单节点端点数量超限")
		}
		eps := make([]string, 0, numEps)
		for j := 0; j < numEps; j++ {
			if p >= len(data) {
				return nil, errors.New("端点数据截断")
			}
			fam := data[p]
			p++
			switch fam {
			case 0x04:
				if p+6 > len(data) {
					return nil, errors.New("IPv4 端点截断")
				}
				ip := net.IPv4(data[p], data[p+1], data[p+2], data[p+3])
				port := binary.BigEndian.Uint16(data[p+4 : p+6])
				p += 6
				eps = append(eps, fmt.Sprintf("%s/%d", ip.String(), port))
			case 0x06:
				if p+18 > len(data) {
					return nil, errors.New("IPv6 端点截断")
				}
				ip := make(net.IP, 16)
				copy(ip, data[p:p+16])
				port := binary.BigEndian.Uint16(data[p+16 : p+18])
				p += 18
				eps = append(eps, fmt.Sprintf("%s/%d", ip.String(), port))
			default:
				return nil, fmt.Errorf("不支持的端点地址族: %d", fam)
			}
		}
		w.Roots = append(w.Roots, RootConfig{
			Identity:  fmt.Sprintf("%s:0:%s", hex.EncodeToString(addr), hex.EncodeToString(pub)),
			Endpoints: eps,
		})
	}
	return w, nil
}

func (w *World) serialize(forSign bool) ([]byte, error) {
	var buf bytes.Buffer
	if forSign {
		_ = binary.Write(&buf, binary.BigEndian, uint64(0x7f7f7f7f7f7f7f7f))
	}
	buf.WriteByte(w.Type)
	_ = binary.Write(&buf, binary.BigEndian, w.ID)
	_ = binary.Write(&buf, binary.BigEndian, w.Timestamp)
	buf.Write(w.UpdatesMustBeSignedBy[:])
	if !forSign {
		buf.Write(w.Signature[:])
	}
	buf.WriteByte(byte(len(w.Roots)))
	for _, r := range w.Roots {
		addrBytes, pubBytes, err := parseIdentityPublic(r.Identity)
		if err != nil {
			return nil, err
		}
		buf.Write(addrBytes)
		buf.WriteByte(0) // identity type 0
		buf.Write(pubBytes)
		buf.WriteByte(0) // no private key included
		if len(r.Endpoints) > MaxEndpointsPerRoot {
			return nil, fmt.Errorf("节点 %s 端点数量超过上限 %d", r.Identity[:10], MaxEndpointsPerRoot)
		}
		buf.WriteByte(byte(len(r.Endpoints)))
		for _, ep := range r.Endpoints {
			epBytes, err := serializeEndpoint(ep)
			if err != nil {
				return nil, err
			}
			buf.Write(epBytes)
		}
	}
	if w.Type == TypeMoon {
		_ = binary.Write(&buf, binary.BigEndian, uint16(0)) // empty dictionary
	}
	if forSign {
		_ = binary.Write(&buf, binary.BigEndian, uint64(0xf7f7f7f7f7f7f7f7))
	}
	return buf.Bytes(), nil
}

// ParseIdentityPublic parses "<10-hex>:0:<128-hex>" (and tolerates optional ":<priv>") into 5B address + 64B pubkey.
func parseIdentityPublic(s string) ([]byte, []byte, error) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) < 3 {
		return nil, nil, fmt.Errorf("Identity 格式无效（应为 节点ID:0:公钥十六进制）: %q", s)
	}
	addr, err := hex.DecodeString(parts[0])
	if err != nil || len(addr) != AddressLen {
		return nil, nil, fmt.Errorf("Identity 节点地址无效: %q", parts[0])
	}
	if parts[1] != "0" {
		return nil, nil, fmt.Errorf("Identity 类型无效: %q", parts[1])
	}
	pub, err := hex.DecodeString(parts[2])
	if err != nil || len(pub) != PublicKeyLen {
		return nil, nil, errors.New("Identity 公钥长度无效（需 128 位十六进制）")
	}
	return addr, pub, nil
}

// ParseNodeIDFromIdentity extracts the 10-char lowercase node ID from an identity.public string.
func ParseNodeIDFromIdentity(s string) (string, error) {
	addr, _, err := parseIdentityPublic(s)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(addr), nil
}

func serializeEndpoint(ep string) ([]byte, error) {
	ep = strings.TrimSpace(ep)
	idx := strings.LastIndexByte(ep, '/')
	if idx <= 0 {
		return nil, fmt.Errorf("端点格式无效（应为 IP/端口，例如 1.2.3.4/9993）: %q", ep)
	}
	ipStr := strings.Trim(ep[:idx], "[]")
	portNum, err := strconv.ParseUint(ep[idx+1:], 10, 16)
	if err != nil || portNum == 0 {
		return nil, fmt.Errorf("端点端口无效: %q", ep)
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return nil, fmt.Errorf("端点 IP 地址无效: %q", ipStr)
	}
	var out []byte
	if v4 := ip.To4(); v4 != nil {
		out = make([]byte, 1+4+2)
		out[0] = 0x04
		copy(out[1:5], v4)
		binary.BigEndian.PutUint16(out[5:7], uint16(portNum))
	} else {
		v6 := ip.To16()
		out = make([]byte, 1+16+2)
		out[0] = 0x06
		copy(out[1:17], v6)
		binary.BigEndian.PutUint16(out[17:19], uint16(portNum))
	}
	return out, nil
}

// MoonIDFromNodeID computes the canonical 64-bit Moon ID from the first root's 10-hex node ID.
func MoonIDFromNodeID(nodeID string) (uint64, error) {
	clean := strings.ToLower(strings.TrimSpace(nodeID))
	if len(clean) != 10 {
		return 0, errors.New("节点 ID 必须为 10 位十六进制")
	}
	return strconv.ParseUint(clean, 16, 64)
}
