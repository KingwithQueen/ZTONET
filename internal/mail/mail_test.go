// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package mail

import (
	"strings"
	"testing"
)

func TestDefaultTemplatesAndRendering(t *testing.T) {
	defs := DefaultTemplates()
	if len(defs) != 5 {
		t.Fatalf("expected 5 default mail templates, got %d", len(defs))
	}

	tpl, ok := DefaultTemplate(TplInviteRegister)
	if !ok {
		t.Fatalf("missing default template %s", TplInviteRegister)
	}

	subj, htmlBody := RenderEmailTemplate(TemplateContent{
		Subject:    tpl.Subject,
		Title:      tpl.Title,
		BodyHTML:   tpl.BodyHTML,
		ActionText: tpl.ActionText,
	}, "JVN 控制台", map[string]string{
		"inviterName": `<script>alert(1)</script>`,
		"expiresDays": "7",
		"roleName":    "普通用户",
	}, "https://zt.example.com/register?invite=abc")

	if subj != "[JVN 控制台] 邀请您注册账号" {
		t.Fatalf("unexpected subject: %q", subj)
	}
	if strings.Contains(htmlBody, "<script>") {
		t.Fatalf("expected dynamic variable to be HTML-escaped in body: %s", htmlBody)
	}
	if !strings.Contains(htmlBody, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("expected escaped inviterName in body: %s", htmlBody)
	}
	if !strings.Contains(htmlBody, "立即注册") || !strings.Contains(htmlBody, "https://zt.example.com/register?invite=abc") {
		t.Fatalf("expected action button in rendered html")
	}

	// Full custom HTML document should bypass outer wrapper.
	_, rawHTML := RenderEmailTemplate(TemplateContent{
		Subject:  "Custom {{siteName}}",
		BodyHTML: "<!doctype html><html><body>Hello {{siteName}}</body></html>",
	}, "MyNet", nil, "")
	if !strings.HasPrefix(rawHTML, "<!doctype html><html><body>Hello MyNet") {
		t.Fatalf("expected full custom HTML document untouched, got: %s", rawHTML)
	}
}
