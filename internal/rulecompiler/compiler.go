// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// Package rulecompiler implements a native, zero-dependency Go compiler for
// ZeroTier Flow Rules matching ZeroTierOne's official rule-compiler semantics.
package rulecompiler

import (
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"unicode"
)

// CompileError describes a syntax or semantic error in flow rule source.
type CompileError struct {
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	Message string `json:"message"`
}

func (e *CompileError) Error() string {
	return fmt.Sprintf("第 %d 行第 %d 列: %s", e.Line, e.Column, e.Message)
}

// CompiledTag describes a compiled tag definition extracted from flow rule source.
type CompiledTag struct {
	ID      uint32            `json:"id"`
	Default *uint32           `json:"default"`
	Enums   map[string]uint32 `json:"enums"`
	Flags   map[string]uint32 `json:"flags"`
}

// CompiledCapability describes a compiled capability definition.
type CompiledCapability struct {
	ID      uint32           `json:"id"`
	Default bool             `json:"default"`
	Rules   []map[string]any `json:"rules"`
}

// CompileResult holds the compiled ZeroTier controller structures.
type CompileResult struct {
	Rules              []map[string]any              `json:"rules"`
	Capabilities       []map[string]any              `json:"capabilities"`
	Tags               []map[string]any              `json:"tags"`
	CapabilitiesByName map[string]CompiledCapability `json:"capabilitiesByName"`
	TagsByName         map[string]CompiledTag        `json:"tagsByName"`
}

var characteristicBits = map[string]int{
	"inbound":   63,
	"multicast": 62,
	"broadcast": 61,
	"ipauth":    60,
	"macauth":   59,
	"tcp_fin":   0,
	"tcp_syn":   1,
	"tcp_rst":   2,
	"tcp_psh":   3,
	"tcp_ack":   4,
	"tcp_urg":   5,
	"tcp_ece":   6,
	"tcp_cwr":   7,
	"tcp_ns":    8,
	"tcp_rs2":   9,
	"tcp_rs1":   10,
	"tcp_rs0":   11,
}

var etherTypes = map[string]uint64{
	"ipv4":  0x0800,
	"arp":   0x0806,
	"wol":   0x0842,
	"rarp":  0x8035,
	"ipv6":  0x86dd,
	"atalk": 0x809b,
	"aarp":  0x80f3,
	"ipx_a": 0x8137,
	"ipx_b": 0x8138,
}

var ipProtocols = map[string]uint64{
	"icmp":    0x01,
	"icmp4":   0x01,
	"icmpv4":  0x01,
	"igmp":    0x02,
	"ipip":    0x04,
	"tcp":     0x06,
	"egp":     0x08,
	"igp":     0x09,
	"udp":     0x11,
	"rdp":     0x1b,
	"esp":     0x32,
	"ah":      0x33,
	"icmp6":   0x3a,
	"icmpv6":  0x3a,
	"l2tp":    0x73,
	"sctp":    0x84,
	"udplite": 0x88,
}

var openBlockKeywords = map[string]bool{
	"macro": true, "tag": true, "cap": true, "drop": true, "accept": true,
	"tee": true, "watch": true, "redirect": true, "break": true, "priority": true,
}

var reservedWords = map[string]bool{
	"macro": true, "tag": true, "cap": true, "default": true,
	"drop": true, "accept": true, "tee": true, "watch": true, "redirect": true, "break": true, "priority": true,
	"ztsrc": true, "ztdest": true, "vlan": true, "vlanpcp": true, "vlandei": true, "ethertype": true,
	"macsrc": true, "macdest": true, "ipsrc": true, "ipdest": true, "iptos": true, "ipprotocol": true,
	"icmp": true, "sport": true, "dport": true, "chr": true, "framesize": true, "random": true,
	"tand": true, "tor": true, "txor": true, "tdiff": true, "teq": true, "tseq": true, "treq": true,
	"type": true, "enum": true, "class": true, "define": true, "import": true, "include": true,
	"log": true, "not": true, "xor": true, "or": true, "and": true, "set": true, "var": true, "let": true,
}

var keywordToAPI = map[string]string{
	"drop":       "ACTION_DROP",
	"accept":     "ACTION_ACCEPT",
	"tee":        "ACTION_TEE",
	"watch":      "ACTION_WATCH",
	"redirect":   "ACTION_REDIRECT",
	"break":      "ACTION_BREAK",
	"priority":   "ACTION_PRIORITY",
	"ztsrc":      "MATCH_SOURCE_ZEROTIER_ADDRESS",
	"ztdest":     "MATCH_DEST_ZEROTIER_ADDRESS",
	"vlan":       "MATCH_VLAN_ID",
	"vlanpcp":    "MATCH_VLAN_PCP",
	"vlandei":    "MATCH_VLAN_DEI",
	"ethertype":  "MATCH_ETHERTYPE",
	"macsrc":     "MATCH_MAC_SOURCE",
	"macdest":    "MATCH_MAC_DEST",
	"iptos":      "MATCH_IP_TOS",
	"ipprotocol": "MATCH_IP_PROTOCOL",
	"icmp":       "MATCH_ICMP",
	"sport":      "MATCH_IP_SOURCE_PORT_RANGE",
	"dport":      "MATCH_IP_DEST_PORT_RANGE",
	"chr":        "MATCH_CHARACTERISTICS",
	"framesize":  "MATCH_FRAME_SIZE_RANGE",
	"random":     "MATCH_RANDOM",
	"tand":       "MATCH_TAGS_BITWISE_AND",
	"tor":        "MATCH_TAGS_BITWISE_OR",
	"txor":       "MATCH_TAGS_BITWISE_XOR",
	"tdiff":      "MATCH_TAGS_DIFFERENCE",
	"teq":        "MATCH_TAGS_EQUAL",
	"tseq":       "MATCH_TAG_SENDER",
	"treq":       "MATCH_TAG_RECEIVER",
}

var matchArgCounts = map[string]int{
	"ztsrc": 1, "ztdest": 1, "vlan": 1, "vlanpcp": 1, "vlandei": 1, "ethertype": 1,
	"macsrc": 1, "macdest": 1, "ipsrc": 1, "ipdest": 1, "iptos": 2, "ipprotocol": 1,
	"icmp": 2, "sport": 1, "dport": 1, "chr": 1, "framesize": 1, "random": 1,
	"tand": 2, "tor": 2, "txor": 2, "tdiff": 2, "teq": 2, "tseq": 2, "treq": 2,
}

type node struct {
	isBlock bool
	text    string
	line    int
	col     int
	items   []node
}

type macroDef struct {
	params map[string]int
	rules  []node
}

type capDef struct {
	id      uint32
	dfl     bool
	rawTree []node
}

// Compile compiles ZeroTier Flow Rules source into controller-ready JSON objects.
func Compile(src string) (*CompileResult, *CompileError) {
	// Pass 1: tokenize into block tree.
	blockStack := [][]node{{}}
	currText := ""
	currLine, currCol := -1, -1
	skipLine := false
	lineNo, lineIdx := 1, 0

	flushToken := func() {
		if len(currText) == 0 {
			return
		}
		endOfBlock := false
		if strings.HasSuffix(currText, ";") {
			endOfBlock = true
			currText = currText[:len(currText)-1]
		}
		if len(currText) > 0 {
			top := len(blockStack) - 1
			blockStack[top] = append(blockStack[top], node{
				text: currText, line: currLine, col: currCol,
			})
		}
		if endOfBlock && len(blockStack) > 1 && len(blockStack[len(blockStack)-1]) > 0 {
			finished := blockStack[len(blockStack)-1]
			blockStack = blockStack[:len(blockStack)-1]
			parent := len(blockStack) - 1
			blockStack[parent] = append(blockStack[parent], node{
				isBlock: true,
				line:    finished[0].line,
				col:     finished[0].col,
				items:   finished,
			})
		} else if openBlockKeywords[strings.ToLower(currText)] {
			blockStack = append(blockStack, []node{})
		}
		currText = ""
		currLine, currCol = -1, -1
	}

	for _, ch := range src {
		if skipLine {
			if ch == '\r' || ch == '\n' {
				skipLine = false
				lineNo++
				lineIdx = 0
			} else {
				lineIdx++
			}
			continue
		}
		switch ch {
		case '\n':
			flushToken()
			lineNo++
			lineIdx = 0
		case '\r', '\t', ' ':
			flushToken()
			lineIdx++
		default:
			if len(currText) == 0 {
				if ch == '#' {
					skipLine = true
					lineIdx++
					continue
				}
				currLine = lineNo
				currCol = lineIdx
			}
			currText += string(ch)
			lineIdx++
		}
	}

	if len(currText) > 0 {
		if strings.HasSuffix(currText, ";") {
			currText = currText[:len(currText)-1]
		}
		if len(currText) > 0 {
			top := len(blockStack) - 1
			blockStack[top] = append(blockStack[top], node{
				text: currText, line: currLine, col: currCol,
			})
		}
	}
	for len(blockStack) > 1 && len(blockStack[len(blockStack)-1]) > 0 {
		finished := blockStack[len(blockStack)-1]
		blockStack = blockStack[:len(blockStack)-1]
		parent := len(blockStack) - 1
		blockStack[parent] = append(blockStack[parent], node{
			isBlock: true,
			line:    finished[0].line,
			col:     finished[0].col,
			items:   finished,
		})
	}
	parsed := blockStack[0]

	// Pass 2: collect macros, tags, capabilities, and top-level rule actions.
	var baseRuleTree []node
	macros := map[string]macroDef{}
	tags := map[string]CompiledTag{}
	capsRaw := map[string]*capDef{}
	var capOrder []string
	var tagOrder []string

	for i := 0; i < len(parsed); i++ {
		if parsed[i].isBlock {
			baseRuleTree = append(baseRuleTree, parsed[i])
			continue
		}
		kw := strings.ToLower(parsed[i].text)
		switch kw {
		case "macro":
			if i+1 >= len(parsed) || !parsed[i+1].isBlock || len(parsed[i+1].items) < 1 || parsed[i+1].items[0].isBlock {
				return nil, &CompileError{parsed[i].line, parsed[i].col, "宏定义缺少名称"}
			}
			i++
			blk := parsed[i].items
			macroName := strings.ToLower(blk[0].text)
			params := map[string]int{}
			if idx := strings.IndexByte(macroName, '('); idx > 0 {
				parts := splitByCommaParen(macroName[idx+1:])
				for k, p := range parts {
					params[p] = k
				}
				macroName = macroName[:idx]
			}
			if !isValidName(macroName) {
				return nil, &CompileError{blk[0].line, blk[0].col, "宏名称无效"}
			}
			if reservedWords[macroName] {
				return nil, &CompileError{blk[0].line, blk[0].col, "宏名称不能使用保留字"}
			}
			if _, exists := macros[macroName]; exists {
				return nil, &CompileError{blk[0].line, blk[0].col, "重复定义宏名称"}
			}
			macros[macroName] = macroDef{params: params, rules: blk[1:]}

		case "tag":
			if i+1 >= len(parsed) || !parsed[i+1].isBlock || len(parsed[i+1].items) < 1 || parsed[i+1].items[0].isBlock {
				return nil, &CompileError{parsed[i].line, parsed[i].col, "标签(tag)定义缺少名称"}
			}
			i++
			blk := parsed[i].items
			tagName := strings.ToLower(blk[0].text)
			if !isValidName(tagName) {
				return nil, &CompileError{blk[0].line, blk[0].col, "标签名称无效"}
			}
			if reservedWords[tagName] {
				return nil, &CompileError{blk[0].line, blk[0].col, "标签名称不能使用保留字"}
			}
			if _, exists := tags[tagName]; exists {
				return nil, &CompileError{blk[0].line, blk[0].col, "重复定义标签名称"}
			}
			flags := map[string]uint32{}
			enums := map[string]uint32{}
			idVal := int64(-1)
			dflRaw := ""
			hasDfl := false

			for k := 1; k < len(blk); k++ {
				if blk[k].isBlock {
					return nil, &CompileError{blk[k].line, blk[k].col, "标签定义中出现意外的代码块"}
				}
				tkw := strings.ToLower(blk[k].text)
				switch tkw {
				case "id":
					if idVal >= 0 {
						return nil, &CompileError{blk[k].line, blk[k].col, "标签 ID 重复定义"}
					}
					if k+1 >= len(blk) {
						return nil, &CompileError{blk[k].line, blk[k].col, "标签 ID 缺少数值"}
					}
					k++
					v, ok := parseUint32(blk[k].text)
					if !ok {
						return nil, &CompileError{blk[k].line, blk[k].col, "标签 ID 无效或超出范围"}
					}
					idVal = int64(v)
				case "default":
					if hasDfl {
						return nil, &CompileError{blk[k].line, blk[k].col, "标签 default 重复定义"}
					}
					if k+1 >= len(blk) {
						return nil, &CompileError{blk[k].line, blk[k].col, "标签 default 缺少默认值"}
					}
					k++
					dflRaw = blk[k].text
					hasDfl = true
				case "flag":
					if k+2 >= len(blk) {
						return nil, &CompileError{blk[k].line, blk[k].col, "标签 flag 缺少位索引或名称"}
					}
					k++
					bits := strings.Split(blk[k].text, ",")
					var mask uint32
					for _, rawBit := range bits {
						b := strings.ToLower(strings.TrimSpace(rawBit))
						if b == "" {
							continue
						}
						if fm, ok := flags[b]; ok {
							mask |= fm
						} else {
							bn, ok := parseUint32(b)
							if !ok || bn > 31 {
								return nil, &CompileError{blk[k].line, blk[k].col, "flag 位索引无效（范围 0-31）或引用了未定义的 flag"}
							}
							mask |= 1 << bn
						}
					}
					k++
					flagName := strings.ToLower(blk[k].text)
					if !isValidName(flagName) || reservedWords[flagName] {
						return nil, &CompileError{blk[k].line, blk[k].col, "flag 名称无效或为保留字"}
					}
					if _, exists := flags[flagName]; exists {
						return nil, &CompileError{blk[k].line, blk[k].col, "标签中 flag 名称重复"}
					}
					flags[flagName] = mask
				case "enum":
					if k+2 >= len(blk) {
						return nil, &CompileError{blk[k].line, blk[k].col, "标签 enum 缺少数值或名称"}
					}
					k++
					ev, ok := parseUint32(blk[k].text)
					if !ok {
						return nil, &CompileError{blk[k].line, blk[k].col, "标签 enum 数值无效或超出范围"}
					}
					k++
					enumName := strings.ToLower(blk[k].text)
					if !isValidName(enumName) || reservedWords[enumName] {
						return nil, &CompileError{blk[k].line, blk[k].col, "enum 名称无效或为保留字"}
					}
					if _, exists := enums[enumName]; exists {
						return nil, &CompileError{blk[k].line, blk[k].col, "标签中 enum 名称重复"}
					}
					enums[enumName] = ev
				default:
					return nil, &CompileError{blk[k].line, blk[k].col, fmt.Sprintf("标签定义中存在无法识别的关键字 %q", blk[k].text)}
				}
			}
			if idVal < 0 {
				return nil, &CompileError{blk[0].line, blk[0].col, "标签定义缺少数字 ID"}
			}
			var dflPtr *uint32
			if hasDfl {
				lowerDfl := strings.ToLower(dflRaw)
				var resolved uint32
				if v, ok := enums[lowerDfl]; ok {
					resolved = v
				} else if v, ok := flags[lowerDfl]; ok {
					resolved = v
				} else if v, ok := parseUint32(dflRaw); ok {
					resolved = v
				}
				dflPtr = &resolved
			}
			tags[tagName] = CompiledTag{
				ID:      uint32(idVal),
				Default: dflPtr,
				Enums:   enums,
				Flags:   flags,
			}
			tagOrder = append(tagOrder, tagName)

		case "cap":
			if i+1 >= len(parsed) || !parsed[i+1].isBlock || len(parsed[i+1].items) < 1 || parsed[i+1].items[0].isBlock {
				return nil, &CompileError{parsed[i].line, parsed[i].col, "权限组(cap)定义缺少名称"}
			}
			i++
			blk := parsed[i].items
			capName := strings.ToLower(blk[0].text)
			if !isValidName(capName) {
				return nil, &CompileError{blk[0].line, blk[0].col, "权限组(cap)名称无效"}
			}
			if reservedWords[capName] {
				return nil, &CompileError{blk[0].line, blk[0].col, "权限组(cap)名称不能使用保留字"}
			}
			if _, exists := capsRaw[capName]; exists {
				return nil, &CompileError{blk[0].line, blk[0].col, "重复定义权限组(cap)名称"}
			}
			var capRules []node
			idVal := int64(-1)
			dfl := false
			for k := 1; k < len(blk); k++ {
				if !blk[k].isBlock {
					dn := strings.ToLower(blk[k].text)
					if dn == "id" {
						if idVal >= 0 {
							return nil, &CompileError{blk[k].line, blk[k].col, "权限组(cap) ID 重复定义"}
						}
						if k+1 >= len(blk) {
							return nil, &CompileError{blk[k].line, blk[k].col, "权限组(cap) ID 缺少数值"}
						}
						k++
						v, ok := parseUint32(blk[k].text)
						if !ok {
							return nil, &CompileError{blk[k-1].line, blk[k-1].col, "权限组(cap) ID 无效或超出范围"}
						}
						for _, existing := range capsRaw {
							if existing.id == v {
								return nil, &CompileError{blk[k-1].line, blk[k-1].col, "权限组(cap) ID 重复"}
							}
						}
						idVal = int64(v)
						continue
					}
					if dn == "default" {
						dfl = true
						continue
					}
				}
				capRules = append(capRules, blk[k])
			}
			if idVal < 0 {
				return nil, &CompileError{blk[0].line, blk[0].col, "权限组(cap)定义缺少数字 ID"}
			}
			capsRaw[capName] = &capDef{id: uint32(idVal), dfl: dfl, rawTree: capRules}
			capOrder = append(capOrder, capName)

		default:
			baseRuleTree = append(baseRuleTree, parsed[i])
		}
	}

	// Pass 3: render low-level controller rules for capabilities and base rule set.
	capsByName := map[string]CompiledCapability{}
	capsList := make([]map[string]any, 0, len(capOrder))
	for _, name := range capOrder {
		cd := capsRaw[name]
		var r []map[string]any
		if err := renderActions(cd.rawTree, &r, macros, tags, nil); err != nil {
			return nil, err
		}
		if r == nil {
			r = []map[string]any{}
		}
		capsByName[name] = CompiledCapability{
			ID:      cd.id,
			Default: cd.dfl,
			Rules:   r,
		}
		capsList = append(capsList, map[string]any{
			"id":      cd.id,
			"default": cd.dfl,
			"rules":   r,
		})
	}

	tagsList := make([]map[string]any, 0, len(tagOrder))
	for _, name := range tagOrder {
		t := tags[name]
		entry := map[string]any{
			"id": t.ID,
		}
		if t.Default != nil {
			entry["default"] = *t.Default
		} else {
			entry["default"] = nil
		}
		tagsList = append(tagsList, entry)
	}

	var rules []map[string]any
	if err := renderActions(baseRuleTree, &rules, macros, tags, nil); err != nil {
		return nil, err
	}
	if rules == nil {
		rules = []map[string]any{}
	}

	return &CompileResult{
		Rules:              rules,
		Capabilities:       capsList,
		Tags:               tagsList,
		CapabilitiesByName: capsByName,
		TagsByName:         tags,
	}, nil
}

func renderActions(rtree []node, rules *[]map[string]any, macros map[string]macroDef, tags map[string]CompiledTag, params map[string]string) *CompileError {
	for k := 0; k < len(rtree); k++ {
		if rtree[k].isBlock {
			return &CompileError{rtree[k].line, rtree[k].col, "无法识别的规则动作或代码块"}
		}
		action := strings.ToLower(rtree[k].text)
		if action == "" {
			continue
		}
		switch action {
		case "include":
			if k+1 >= len(rtree) || rtree[k+1].isBlock {
				return &CompileError{rtree[k].line, rtree[k].col, "include 指令缺少宏名称"}
			}
			k++
			macroName := rtree[k].text
			var macroParamVals []string
			if idx := strings.IndexByte(macroName, '('); idx > 0 {
				macroParamVals = splitByCommaParen(macroName[idx+1:])
				macroName = macroName[:idx]
			}
			macro, ok := macros[strings.ToLower(macroName)]
			if !ok {
				return &CompileError{rtree[k].line, rtree[k].col, fmt.Sprintf("未找到宏 %q", macroName)}
			}
			mparams := map[string]string{}
			for pName, pidx := range macro.params {
				if pidx >= len(macroParamVals) {
					return &CompileError{rtree[k].line, rtree[k].col, "宏调用缺少必需参数"}
				}
				mparams[pName] = macroParamVals[pidx]
			}
			if err := renderActions(macro.rules, rules, macros, tags, mparams); err != nil {
				return err
			}

		case "drop", "accept", "break":
			if k+1 < len(rtree) && rtree[k+1].isBlock {
				k++
				if err := renderMatches(rtree[k].items, rules, tags, params); err != nil {
					return err
				}
			}
			*rules = append(*rules, map[string]any{
				"type": keywordToAPI[action],
			})

		case "tee", "watch":
			if k+1 >= len(rtree) || !rtree[k+1].isBlock || len(rtree[k+1].items) < 2 {
				return &CompileError{rtree[k].line, rtree[k].col, fmt.Sprintf("%s 动作需要两个参数（最大包长度和目标 ZeroTier 地址）", action)}
			}
			k++
			mtree := rtree[k].items
			maxLen, ok := parseInt64(mtree[0].text)
			if !ok || maxLen < -1 || maxLen > 0xffff {
				return &CompileError{mtree[0].line, mtree[0].col, "tee/watch 转发包长度参数无效或超出范围"}
			}
			target := cleanHex(mtree[1].text)
			if len(target) != 10 {
				return &CompileError{mtree[1].line, mtree[1].col, "tee/watch 目标 ZeroTier 地址无效（需 10 位十六进制）"}
			}
			if err := renderMatches(mtree[2:], rules, tags, params); err != nil {
				return err
			}
			*rules = append(*rules, map[string]any{
				"type":    keywordToAPI[action],
				"address": target,
				"length":  maxLen,
			})

		case "redirect":
			if k+1 >= len(rtree) || !rtree[k+1].isBlock || len(rtree[k+1].items) < 1 {
				return &CompileError{rtree[k].line, rtree[k].col, "redirect 动作缺少目标 ZeroTier 地址"}
			}
			k++
			mtree := rtree[k].items
			target := cleanHex(mtree[0].text)
			if len(target) != 10 {
				return &CompileError{mtree[0].line, mtree[0].col, "redirect 目标 ZeroTier 地址无效（需 10 位十六进制）"}
			}
			if err := renderMatches(mtree[1:], rules, tags, params); err != nil {
				return err
			}
			*rules = append(*rules, map[string]any{
				"type":    keywordToAPI[action],
				"address": target,
			})

		case "priority":
			if k+1 >= len(rtree) || !rtree[k+1].isBlock || len(rtree[k+1].items) < 1 {
				return &CompileError{rtree[k].line, rtree[k].col, "priority 动作缺少优先级数值"}
			}
			k++
			mtree := rtree[k].items
			prio, ok := parseUint32(mtree[0].text)
			if !ok || prio > 0xffff {
				return &CompileError{mtree[0].line, mtree[0].col, "priority 优先级数值无效"}
			}
			if err := renderMatches(mtree[1:], rules, tags, params); err != nil {
				return err
			}
			*rules = append(*rules, map[string]any{
				"type":     keywordToAPI[action],
				"priority": prio,
			})

		default:
			return &CompileError{rtree[k].line, rtree[k].col, fmt.Sprintf("无法识别的规则动作 %q", rtree[k].text)}
		}
	}
	return nil
}

func renderMatches(mtree []node, rules *[]map[string]any, tags map[string]CompiledTag, params map[string]string) *CompileError {
	notFlag := false
	orFlag := false
	for k := 0; k < len(mtree); k++ {
		if mtree[k].isBlock {
			return &CompileError{mtree[k].line, mtree[k].col, "匹配条件中出现意外代码块"}
		}
		match := strings.ToLower(mtree[k].text)
		if match == "" || match == "and" {
			continue
		}
		if match == "not" {
			notFlag = true
			continue
		}
		if match == "or" {
			orFlag = true
			continue
		}

		argCount, ok := matchArgCounts[match]
		if !ok {
			return &CompileError{mtree[k].line, mtree[k].col, fmt.Sprintf("无法识别的匹配类型 %q", match)}
		}
		args := make([]node, 0, argCount)
		for i := 0; i < argCount; i++ {
			k++
			if k >= len(mtree) {
				prev := mtree[k-1]
				return &CompileError{prev.line, prev.col, "匹配条件缺少参数"}
			}
			argNode := mtree[k]
			if argNode.isBlock || argNode.text == "" || reservedWords[strings.ToLower(argNode.text)] {
				prev := mtree[k-1]
				return &CompileError{prev.line, prev.col, "匹配参数无效或误用了保留字"}
			}
			if strings.HasPrefix(argNode.text, "$") {
				val, exists := params[argNode.text]
				if !exists {
					return &CompileError{argNode.line, argNode.col, fmt.Sprintf("未定义的宏变量 %q", argNode.text)}
				}
				argNode.text = val
			}
			args = append(args, argNode)
		}

		switch match {
		case "ztsrc", "ztdest":
			zt := cleanHex(args[0].text)
			if len(zt) != 10 {
				return &CompileError{args[0].line, args[0].col, "ZeroTier 节点地址无效（需 10 位十六进制）"}
			}
			*rules = append(*rules, map[string]any{
				"type": keywordToAPI[match],
				"not":  notFlag,
				"or":   orFlag,
				"zt":   zt,
			})

		case "vlan", "vlanpcp", "vlandei", "ethertype", "ipprotocol":
			var num uint64
			found := false
			lower := strings.ToLower(args[0].text)
			switch match {
			case "ethertype":
				num, found = etherTypes[lower]
			case "ipprotocol":
				num, found = ipProtocols[lower]
			}
			if !found {
				v, ok := parseUint32(args[0].text)
				if !ok {
					return &CompileError{args[0].line, args[0].col, fmt.Sprintf("无效的数值或协议名 %q", args[0].text)}
				}
				num = uint64(v)
			}
			r := map[string]any{
				"type": keywordToAPI[match],
				"not":  notFlag,
				"or":   orFlag,
			}
			switch match {
			case "vlan":
				r["vlanId"] = num
			case "vlanpcp":
				r["vlanPcp"] = num
			case "vlandei":
				r["vlanDei"] = num
			case "ethertype":
				r["etherType"] = num
			case "ipprotocol":
				r["ipProtocol"] = num
			}
			*rules = append(*rules, r)

		case "random":
			f, err := strconv.ParseFloat(args[0].text, 64)
			if err != nil {
				f = 0
			}
			if f < 0 {
				f = 0
			} else if f > 1 {
				f = 1
			}
			*rules = append(*rules, map[string]any{
				"type":        keywordToAPI[match],
				"not":         notFlag,
				"or":          orFlag,
				"probability": uint64(math.Floor(4294967295.0 * f)),
			})

		case "macsrc", "macdest":
			mac := cleanMac(args[0].text)
			if len(mac) != 17 {
				return &CompileError{args[0].line, args[0].col, "MAC 地址格式无效"}
			}
			*rules = append(*rules, map[string]any{
				"type": keywordToAPI[match],
				"not":  notFlag,
				"or":   orFlag,
				"mac":  mac,
			})

		case "ipsrc", "ipdest":
			ipCIDR := args[0].text
			slash := strings.IndexByte(ipCIDR, '/')
			if slash <= 0 {
				return &CompileError{args[0].line, args[0].col, "IP 地址缺少 /掩码长度（例如 10.0.0.0/24）"}
			}
			ip, _, err := net.ParseCIDR(ipCIDR)
			if err != nil {
				return &CompileError{args[0].line, args[0].col, "IP/CIDR 格式无效"}
			}
			var rtype string
			if ip.To4() != nil {
				if match == "ipsrc" {
					rtype = "MATCH_IPV4_SOURCE"
				} else {
					rtype = "MATCH_IPV4_DEST"
				}
			} else {
				if match == "ipsrc" {
					rtype = "MATCH_IPV6_SOURCE"
				} else {
					rtype = "MATCH_IPV6_DEST"
				}
			}
			*rules = append(*rules, map[string]any{
				"type": rtype,
				"not":  notFlag,
				"or":   orFlag,
				"ip":   ipCIDR,
			})

		case "icmp":
			icmpType, ok := parseInt64(args[0].text)
			if !ok || icmpType < 0 || icmpType > 0xff {
				return &CompileError{args[0].line, args[0].col, "ICMP Type 无效（范围 0-255）"}
			}
			icmpCode, ok := parseInt64(args[1].text)
			if !ok || icmpCode > 0xff {
				return &CompileError{args[1].line, args[1].col, "ICMP Code 无效（-1 表示不限制）"}
			}
			var codeVal any
			if icmpCode >= 0 {
				codeVal = icmpCode
			}
			*rules = append(*rules, map[string]any{
				"type":     "MATCH_ICMP",
				"not":      notFlag,
				"or":       orFlag,
				"icmpType": icmpType,
				"icmpCode": codeVal,
			})

		case "sport", "dport", "framesize":
			fn, tn, ok := parseRange(args[0].text, 0xffff)
			if !ok {
				return &CompileError{args[0].line, args[0].col, "端口或帧大小范围无效（范围 0-65535）"}
			}
			*rules = append(*rules, map[string]any{
				"type":  keywordToAPI[match],
				"not":   notFlag,
				"or":    orFlag,
				"start": fn,
				"end":   tn,
			})

		case "iptos":
			mask, ok := parseUint32(args[0].text)
			if !ok || mask > 0xff {
				return &CompileError{args[0].line, args[0].col, "IP TOS 掩码无效（范围 0-255）"}
			}
			fn, tn, ok := parseRange(args[1].text, 0xff)
			if !ok {
				return &CompileError{args[1].line, args[1].col, "IP TOS 数值范围无效（范围 0-255）"}
			}
			*rules = append(*rules, map[string]any{
				"type":  "MATCH_IP_TOS",
				"not":   notFlag,
				"or":    orFlag,
				"mask":  mask,
				"start": fn,
				"end":   tn,
			})

		case "chr":
			parts := strings.Split(args[0].text, ",")
			var mask uint64
			for _, p := range parts {
				p = strings.ToLower(strings.TrimSpace(p))
				if p == "" {
					continue
				}
				bit, exists := characteristicBits[p]
				if !exists {
					v, ok := parseInt64(p)
					if !ok || v < 0 || v > 63 {
						return &CompileError{args[0].line, args[0].col, fmt.Sprintf("无效的特征位名称或编号 %q（范围 0-63）", p)}
					}
					bit = int(v)
				}
				mask |= uint64(1) << uint(bit)
			}
			*rules = append(*rules, map[string]any{
				"type": "MATCH_CHARACTERISTICS",
				"not":  notFlag,
				"or":   orFlag,
				"mask": fmt.Sprintf("%016x", mask),
			})

		case "tand", "tor", "txor", "tdiff", "teq", "tseq", "treq":
			var tagID uint32
			var tagVal uint32
			tag, exists := tags[strings.ToLower(args[0].text)]
			if exists {
				tagID = tag.ID
				vName := strings.ToLower(args[1].text)
				if fv, ok := tag.Flags[vName]; ok {
					tagVal = fv
				} else if ev, ok := tag.Enums[vName]; ok {
					tagVal = ev
				} else if nv, ok := parseUint32(args[1].text); ok {
					tagVal = nv
				} else {
					return &CompileError{args[1].line, args[1].col, fmt.Sprintf("无效的标签值或未定义的 flag/enum %q", args[1].text)}
				}
			} else {
				idNum, ok1 := parseUint32(args[0].text)
				if !ok1 {
					return &CompileError{args[0].line, args[0].col, fmt.Sprintf("未定义的标签名称 %q", args[0].text)}
				}
				valNum, ok2 := parseUint32(args[1].text)
				if !ok2 {
					return &CompileError{args[1].line, args[1].col, "标签数值无效"}
				}
				tagID = idNum
				tagVal = valNum
			}
			*rules = append(*rules, map[string]any{
				"type":  keywordToAPI[match],
				"not":   notFlag,
				"or":    orFlag,
				"id":    tagID,
				"value": tagVal,
			})
		}

		notFlag = false
		orFlag = false
	}
	return nil
}

func isValidName(n string) bool {
	if len(n) == 0 {
		return false
	}
	for i, r := range n {
		if i == 0 && r >= '0' && r <= '9' {
			return false
		}
		if r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

func splitByCommaParen(s string) []string {
	var out []string
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ')' })
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseUint32(s string) (uint32, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return 0, false
	}
	base := 10
	if strings.HasPrefix(s, "0x") {
		base = 16
		s = s[2:]
	}
	v, err := strconv.ParseUint(s, base, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

func parseInt64(s string) (int64, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return 0, false
	}
	if strings.HasPrefix(s, "0x") {
		v, err := strconv.ParseInt(s[2:], 16, 64)
		return v, err == nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	return v, err == nil
}

func parseRange(s string, maxVal uint32) (uint32, uint32, bool) {
	if idx := strings.IndexByte(s, '-'); idx > 0 {
		parts := strings.Split(s, "-")
		if len(parts) != 2 {
			return 0, 0, false
		}
		a, ok1 := parseUint32(parts[0])
		b, ok2 := parseUint32(parts[1])
		if !ok1 || !ok2 || a > maxVal || b > maxVal || b < a {
			return 0, 0, false
		}
		return a, b, true
	}
	v, ok := parseUint32(s)
	if !ok || v > maxVal {
		return 0, 0, false
	}
	return v, v, true
}

func cleanHex(s string) string {
	var sb strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

func cleanMac(s string) string {
	h := cleanHex(s)
	if len(h) != 12 {
		return ""
	}
	return fmt.Sprintf("%s:%s:%s:%s:%s:%s", h[0:2], h[2:4], h[4:6], h[6:8], h[8:10], h[10:12])
}

// DefaultRuleSource is the standard ZeroTier Flow Rules template allowing IPv4/IPv6/ARP.
const DefaultRuleSource = `# 允许 IPv4、IPv6 与 ARP 流量（ZeroTier 官方默认规则）
drop
	not ethertype ipv4
	and not ethertype arp
	and not ethertype ipv6
;

# 放行其余已通过上述检查的流量
accept;
`
