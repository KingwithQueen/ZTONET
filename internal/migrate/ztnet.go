// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// Package migrate imports existing data (users with preserved bcrypt passwords,
// user groups, organizations, networks, member names/notes/notations/lastSeen,
// route notes, flow rules, webhooks, SMTP settings) from a ztnet PostgreSQL DB
// into ZTONET's SQLite database.
package migrate

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/KingwithQueen/ZTONET/internal/auth"
	"github.com/KingwithQueen/ZTONET/internal/crypto"
	"github.com/KingwithQueen/ZTONET/internal/db"
	"github.com/jackc/pgx/v5"
)

// Report summarizes preview counts or completed migration results.
type Report struct {
	Users         int      `json:"users"`
	UserGroups    int      `json:"userGroups"`
	Organizations int      `json:"organizations"`
	Networks      int      `json:"networks"`
	Members       int      `json:"members"`
	Routes        int      `json:"routes"`
	Notations     int      `json:"notations"`
	Webhooks      int      `json:"webhooks"`
	Warnings      []string `json:"warnings"`
}

// Preview connects to a ztnet PostgreSQL database and counts migratable records without writing.
func Preview(ctx context.Context, pgDSN string) (*Report, error) {
	conn, err := pgx.Connect(ctx, pgDSN)
	if err != nil {
		return nil, fmt.Errorf("连接 ztnet PostgreSQL 失败: %w", err)
	}
	defer conn.Close(ctx)

	rep := &Report{Warnings: []string{}}
	countTable := func(table string, dst *int) {
		var n int
		if err := conn.QueryRow(ctx, `SELECT COUNT(*) FROM "`+table+`"`).Scan(&n); err != nil {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("跳过表 %s: %v", table, err))
			return
		}
		*dst = n
	}

	countTable("User", &rep.Users)
	countTable("UserGroup", &rep.UserGroups)
	countTable("Organization", &rep.Organizations)
	countTable("network", &rep.Networks)
	countTable("network_members", &rep.Members)
	countTable("Routes", &rep.Routes)
	countTable("Notation", &rep.Notations)
	countTable("Webhook", &rep.Webhooks)
	return rep, nil
}

// Import migrates data from a ztnet PostgreSQL database into ZTONET idempotently.
func Import(ctx context.Context, pgDSN string, store *db.Store, box *crypto.Box) (*Report, error) {
	conn, err := pgx.Connect(ctx, pgDSN)
	if err != nil {
		return nil, fmt.Errorf("连接 ztnet PostgreSQL 失败: %w", err)
	}
	defer conn.Close(ctx)

	rep := &Report{Warnings: []string{}}
	now := time.Now().UTC().Format(time.RFC3339Nano)

	// Check whether a SUPER_ADMIN already exists in ZTONET.
	var superCount int
	_ = store.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role = 'SUPER_ADMIN'`).Scan(&superCount)
	promotedSuper := superCount > 0

	// 1. UserGroups
	groupIDMap := map[int]int64{}
	if rows, err := conn.Query(ctx, `SELECT id, name, COALESCE(description,''), "maxNetworks", "isDefault", "expiresAt" FROM "UserGroup"`); err == nil {
		for rows.Next() {
			var oldID, maxNet int
			var name, desc string
			var isDef bool
			var expAt *time.Time
			if rows.Scan(&oldID, &name, &desc, &maxNet, &isDef, &expAt) != nil {
				continue
			}
			var expStr any
			if expAt != nil {
				expStr = expAt.UTC().Format(time.RFC3339)
			}
			res, err := store.DB.ExecContext(ctx, `
				INSERT OR IGNORE INTO user_groups (name, description, max_networks, is_default, expires_at, created_at)
				VALUES (?, ?, ?, ?, ?, ?)
			`, name, desc, maxNet, boolInt(isDef), expStr, now)
			if err == nil {
				if id, err := res.LastInsertId(); err == nil && id > 0 {
					groupIDMap[oldID] = id
					rep.UserGroups++
				} else {
					var existingID int64
					if store.DB.QueryRowContext(ctx, `SELECT id FROM user_groups WHERE name = ?`, name).Scan(&existingID) == nil {
						groupIDMap[oldID] = existingID
					}
				}
			}
		}
		rows.Close()
	} else {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("读取 UserGroup 跳过: %v", err))
	}

	// 2. Users (preserving bcrypt hashes from User.hash or Account.password)
	userIDMap := map[string]string{}
	if rows, err := conn.Query(ctx, `
		SELECT u.id, u.name, u.email, u.role::text, COALESCE(u.hash,''), COALESCE(u."isActive", true),
		       COALESCE(u."emailVerified", false), u."userGroupId", u."expiresAt",
		       COALESCE((SELECT a.password FROM "Account" a WHERE a."userId" = u.id AND a.password IS NOT NULL LIMIT 1), '')
		FROM "User" u
		ORDER BY u."createdAt" ASC
	`); err == nil {
		for rows.Next() {
			var oldID, name, email, role, hash, accPass string
			var isActive, emailVerified bool
			var oldGrpID *int
			var expAt *time.Time
			if rows.Scan(&oldID, &name, &email, &role, &hash, &isActive, &emailVerified, &oldGrpID, &expAt, &accPass) != nil {
				continue
			}
			if hash == "" && accPass != "" {
				hash = accPass
			}
			mappedRole := auth.RoleUser
			switch strings.ToUpper(role) {
			case "ADMIN":
				if !promotedSuper {
					mappedRole = auth.RoleSuperAdmin
					promotedSuper = true
				} else {
					mappedRole = auth.RoleAdmin
				}
			case "READ_ONLY":
				mappedRole = auth.RoleReadOnly
			default:
				mappedRole = auth.RoleUser
			}

			username := strings.Split(email, "@")[0]
			if username == "" {
				username = "user_" + oldID[:min(8, len(oldID))]
			}
			var existingID string
			if store.DB.QueryRowContext(ctx, `SELECT id FROM users WHERE email = ?`, email).Scan(&existingID) == nil {
				userIDMap[oldID] = existingID
				continue
			}
			// Ensure unique username
			var cnt int
			if store.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE username = ?`, username).Scan(&cnt); cnt > 0 {
				username = username + "_" + oldID[:min(6, len(oldID))]
			}

			var newGrp any
			if oldGrpID != nil {
				if gid, ok := groupIDMap[*oldGrpID]; ok {
					newGrp = gid
				}
			}
			var expStr any
			if expAt != nil {
				expStr = expAt.UTC().Format(time.RFC3339)
			}

			_, err := store.DB.ExecContext(ctx, `
				INSERT INTO users (
					id, username, name, email, password_hash, role, is_active, email_verified,
					user_group_id, expires_at, created_at, updated_at
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			`, oldID, username, name, email, hash, mappedRole, boolInt(isActive), boolInt(emailVerified),
				newGrp, expStr, now, now)
			if err == nil {
				userIDMap[oldID] = oldID
				rep.Users++
			} else {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("导入用户 %s 失败: %v", email, err))
			}
		}
		rows.Close()
	} else {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("读取 User 失败: %v", err))
	}

	// 3. Organizations & members
	if rows, err := conn.Query(ctx, `
		SELECT id, "orgName", COALESCE(description,''), "ownerId", COALESCE("isActive", true), "maxNetworks", "maxMembersPerNetwork"
		FROM "Organization"
	`); err == nil {
		for rows.Next() {
			var id, orgName, desc, ownerID string
			var isActive bool
			var maxNet, maxMem *int
			if rows.Scan(&id, &orgName, &desc, &ownerID, &isActive, &maxNet, &maxMem) != nil {
				continue
			}
			mappedOwner := userIDMap[ownerID]
			if mappedOwner == "" {
				continue
			}
			_, err := store.DB.ExecContext(ctx, `
				INSERT OR IGNORE INTO organizations (id, name, description, owner_id, is_active, max_networks, max_members_per_network, created_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			`, id, orgName, desc, mappedOwner, boolInt(isActive), maxNet, maxMem, now, now)
			if err == nil {
				rep.Organizations++
				_, _ = store.DB.ExecContext(ctx, `
					INSERT OR IGNORE INTO organization_members (organization_id, user_id, role, joined_at)
					VALUES (?, ?, 'OWNER', ?)
				`, id, mappedOwner, now)
			}
		}
		rows.Close()
	}

	if rows, err := conn.Query(ctx, `SELECT "userId", "organizationId", role::text FROM "UserOrganizationRole"`); err == nil {
		for rows.Next() {
			var uid, oid, role string
			if rows.Scan(&uid, &oid, &role) != nil {
				continue
			}
			mappedUID := userIDMap[uid]
			if mappedUID == "" {
				continue
			}
			orgRole := auth.OrgRoleUser
			switch strings.ToUpper(role) {
			case "ADMIN":
				orgRole = auth.OrgRoleAdmin
			case "READ_ONLY":
				orgRole = auth.OrgRoleReadOnly
			}
			_, _ = store.DB.ExecContext(ctx, `
				INSERT OR IGNORE INTO organization_members (organization_id, user_id, role, joined_at)
				VALUES (?, ?, ?, ?)
			`, oid, mappedUID, orgRole, now)
		}
		rows.Close()
	}

	// 4. Networks
	if rows, err := conn.Query(ctx, `
		SELECT nwid, COALESCE(name,''), COALESCE(description,''), "authorId", "organizationId",
		       COALESCE("flowRule",''), "tagsByName", "capabilitiesByName", COALESCE("autoAssignIp", true)
		FROM network
	`); err == nil {
		for rows.Next() {
			var nwid, name, desc, flowRule string
			var authorID, orgID *string
			var tagsRaw, capsRaw []byte
			var autoIP bool
			if rows.Scan(&nwid, &name, &desc, &authorID, &orgID, &flowRule, &tagsRaw, &capsRaw, &autoIP) != nil {
				continue
			}
			var mappedAuthor any
			if authorID != nil && userIDMap[*authorID] != "" {
				mappedAuthor = userIDMap[*authorID]
			}
			var mappedOrg any
			if orgID != nil && *orgID != "" {
				mappedOrg = *orgID
			}
			tagsJSON := "{}"
			if len(tagsRaw) > 0 && json.Valid(tagsRaw) {
				tagsJSON = string(tagsRaw)
			}
			capsJSON := "{}"
			if len(capsRaw) > 0 && json.Valid(capsRaw) {
				capsJSON = string(capsRaw)
			}
			res, err := store.DB.ExecContext(ctx, `
				INSERT OR IGNORE INTO networks (nwid, name, description, author_id, organization_id, flow_rule_source, tags_by_name_json, capabilities_by_name_json, auto_assign_ip, created_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			`, nwid, name, desc, mappedAuthor, mappedOrg, flowRule, tagsJSON, capsJSON, boolInt(autoIP), now, now)
			if err == nil {
				if n, _ := res.RowsAffected(); n > 0 {
					rep.Networks++
				}
			}
		}
		rows.Close()
	}

	// 5. Route notes
	if rows, err := conn.Query(ctx, `SELECT "networkId", target, COALESCE(via,''), COALESCE(notes,'') FROM "Routes"`); err == nil {
		for rows.Next() {
			var nwid, target, via, notes string
			if rows.Scan(&nwid, &target, &via, &notes) != nil {
				continue
			}
			res, err := store.DB.ExecContext(ctx, `
				INSERT OR IGNORE INTO network_route_notes (nwid, target, via, notes) VALUES (?, ?, ?, ?)
			`, nwid, target, via, notes)
			if err == nil {
				if n, _ := res.RowsAffected(); n > 0 {
					rep.Routes++
				}
			}
		}
		rows.Close()
	}

	// 6. Notations
	notationIDMap := map[int]int64{}
	if rows, err := conn.Query(ctx, `SELECT id, nwid, name, COALESCE(color,'#D97706'), COALESCE(description,'') FROM "Notation"`); err == nil {
		for rows.Next() {
			var oldID int
			var nwid, name, color, desc string
			if rows.Scan(&oldID, &nwid, &name, &color, &desc) != nil {
				continue
			}
			res, err := store.DB.ExecContext(ctx, `
				INSERT OR IGNORE INTO network_notations (nwid, name, color, description, created_at)
				VALUES (?, ?, ?, ?, ?)
			`, nwid, name, color, desc, now)
			if err == nil {
				if id, err := res.LastInsertId(); err == nil && id > 0 {
					notationIDMap[oldID] = id
					rep.Notations++
				} else {
					var eid int64
					if store.DB.QueryRowContext(ctx, `SELECT id FROM network_notations WHERE nwid = ? AND name = ?`, nwid, name).Scan(&eid) == nil {
						notationIDMap[oldID] = eid
					}
				}
			}
		}
		rows.Close()
	}

	// 7. Network Members (+ notes from NetworkMemberNote if present)
	memberNotes := map[int]string{}
	if rows, err := conn.Query(ctx, `SELECT nodeid, COALESCE(notes,'') FROM "NetworkMemberNote"`); err == nil {
		for rows.Next() {
			var nid int
			var note string
			if rows.Scan(&nid, &note) == nil {
				memberNotes[nid] = note
			}
		}
		rows.Close()
	}

	memberPKMap := map[int][2]string{} // ztnet nodeid -> [nwid, node_id]
	if rows, err := conn.Query(ctx, `
		SELECT nodeid, id, nwid, COALESCE(name,''), COALESCE(description,''),
		       COALESCE(authorized, false), COALESCE(deleted, false),
		       COALESCE("physicalAddress",''), "lastSeen", "creationTime"
		FROM network_members
	`); err == nil {
		for rows.Next() {
			var pk int
			var nodeID, nwid, name, desc, phys string
			var authBool, delBool bool
			var lastSeen, created *time.Time
			if rows.Scan(&pk, &nodeID, &nwid, &name, &desc, &authBool, &delBool, &phys, &lastSeen, &created) != nil {
				continue
			}
			var lsMs, crMs int64
			if lastSeen != nil {
				lsMs = lastSeen.UnixMilli()
			}
			if created != nil {
				crMs = created.UnixMilli()
			}
			note := memberNotes[pk]
			_, err := store.DB.ExecContext(ctx, `
				INSERT INTO network_members (
					nwid, node_id, name, description, notes, authorized, deleted,
					physical_address, last_seen_ms, creation_time_ms, updated_at
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(nwid, node_id) DO UPDATE SET
					name = CASE WHEN network_members.name = '' THEN excluded.name ELSE network_members.name END,
					description = CASE WHEN network_members.description = '' THEN excluded.description ELSE network_members.description END,
					notes = CASE WHEN network_members.notes = '' THEN excluded.notes ELSE network_members.notes END
			`, nwid, nodeID, name, desc, note, boolInt(authBool), boolInt(delBool), phys, lsMs, crMs, now)
			if err == nil {
				memberPKMap[pk] = [2]string{nwid, nodeID}
				rep.Members++
			}
		}
		rows.Close()
	}

	// Member notations
	if rows, err := conn.Query(ctx, `SELECT "notationId", nodeid FROM "NetworkMemberNotation"`); err == nil {
		for rows.Next() {
			var oldNotID, oldMemPK int
			if rows.Scan(&oldNotID, &oldMemPK) != nil {
				continue
			}
			newNotID, ok1 := notationIDMap[oldNotID]
			pair, ok2 := memberPKMap[oldMemPK]
			if ok1 && ok2 {
				_, _ = store.DB.ExecContext(ctx, `
					INSERT OR IGNORE INTO member_notations (nwid, node_id, notation_id) VALUES (?, ?, ?)
				`, pair[0], pair[1], newNotID)
			}
		}
		rows.Close()
	}

	// 8. Webhooks
	if rows, err := conn.Query(ctx, `
		SELECT id, name, COALESCE(description,''), url, COALESCE(secret,''), enabled, "eventTypes", "organizationId", "userId"
		FROM "Webhook"
	`); err == nil {
		for rows.Next() {
			var id, name, desc, urlStr, secret string
			var enabled bool
			var evRaw []byte
			var orgID, uid *string
			if rows.Scan(&id, &name, &desc, &urlStr, &secret, &enabled, &evRaw, &orgID, &uid) != nil {
				continue
			}
			var mappedUID any
			if uid != nil && userIDMap[*uid] != "" {
				mappedUID = userIDMap[*uid]
			}
			var mappedOrg any
			if orgID != nil && *orgID != "" {
				mappedOrg = *orgID
			}
			evJSON := "[]"
			if len(evRaw) > 0 && json.Valid(evRaw) {
				evJSON = string(evRaw)
			}
			res, err := store.DB.ExecContext(ctx, `
				INSERT OR IGNORE INTO webhooks (id, organization_id, user_id, name, description, url, secret, event_types_json, enabled, created_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			`, id, mappedOrg, mappedUID, name, desc, urlStr, secret, evJSON, boolInt(enabled), now)
			if err == nil {
				if n, _ := res.RowsAffected(); n > 0 {
					rep.Webhooks++
				}
			}
		}
		rows.Close()
	}

	// 9. Global SMTP Options (best effort, encrypted at rest)
	var smtpHost, smtpPort, smtpEmail, smtpFromName, smtpUser, smtpPass, smtpEnc sql.NullString
	var smtpUseAuth bool
	if err := conn.QueryRow(ctx, `
		SELECT "smtpHost", "smtpPort", "smtpEmail", "smtpFromName", "smtpUsername", "smtpPassword",
		       COALESCE("smtpEncryption", 'STARTTLS'), COALESCE("smtpUseAuthentication", true)
		FROM "GlobalOptions" WHERE id = 1
	`).Scan(&smtpHost, &smtpPort, &smtpEmail, &smtpFromName, &smtpUser, &smtpPass, &smtpEnc, &smtpUseAuth); err == nil && smtpHost.Valid && smtpHost.String != "" {
		encPass := ""
		if smtpPass.Valid && smtpPass.String != "" && box != nil {
			if e, err := box.Encrypt(smtpPass.String); err == nil {
				encPass = e
			}
		}
		_, _ = store.DB.ExecContext(ctx, `
			UPDATE global_settings SET
				smtp_host = ?, smtp_port = ?, smtp_from_email = ?, smtp_from_name = ?,
				smtp_username = ?, smtp_password = CASE WHEN ? != '' THEN ? ELSE smtp_password END,
				smtp_encryption = ?, smtp_use_auth = ?, updated_at = ?
			WHERE id = 1 AND smtp_host = ''
		`, smtpHost.String, nullStr(smtpPort, "587"), nullStr(smtpEmail, ""), nullStr(smtpFromName, "ZTONET"),
			nullStr(smtpUser, ""), encPass, encPass, nullStr(smtpEnc, "STARTTLS"), boolInt(smtpUseAuth), now)
	}

	return rep, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nullStr(ns sql.NullString, fallback string) string {
	if ns.Valid && ns.String != "" {
		return ns.String
	}
	return fallback
}
