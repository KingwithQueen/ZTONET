// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package mail

import (
	"html"
	"strings"
)

const (
	TplInviteRegister  = "invite_register"
	TplInviteOrg       = "invite_org"
	TplPasswordReset   = "password_reset"
	TplNewMemberJoined = "new_member_joined"
	TplSMTPTest        = "smtp_test"
)

// TemplateVar documents a supported {{variable}} placeholder in a mail template.
type TemplateVar struct {
	Name   string `json:"name"`
	Label  string `json:"label"`
	Sample string `json:"sample"`
}

// TemplateDef describes a built-in customizable email template and its defaults.
type TemplateDef struct {
	Key             string        `json:"key"`
	Name            string        `json:"name"`
	Description     string        `json:"description"`
	HasActionButton bool          `json:"hasActionButton"`
	Variables       []TemplateVar `json:"variables"`
	Subject         string        `json:"subject"`
	Title           string        `json:"title"`
	BodyHTML        string        `json:"bodyHtml"`
	ActionText      string        `json:"actionText"`
}

// TemplateContent holds the editable fields of an email template.
type TemplateContent struct {
	Subject    string `json:"subject"`
	Title      string `json:"title"`
	BodyHTML   string `json:"bodyHtml"`
	ActionText string `json:"actionText"`
}

func htmlEscape(s string) string {
	return html.EscapeString(s)
}

// DefaultTemplates returns all built-in Chinese email templates in display order.
func DefaultTemplates() []TemplateDef {
	return []TemplateDef{
		{
			Key:             TplInviteRegister,
			Name:            "账号注册邀请邮件",
			Description:     "管理员生成邀请链接并勾选「发送 SMTP 邮件」时发送给受邀用户",
			HasActionButton: true,
			Variables: []TemplateVar{
				{Name: "siteName", Label: "网站 / 平台名称", Sample: "ZTONET"},
				{Name: "inviterName", Label: "邀请人名称", Sample: "系统管理员"},
				{Name: "roleName", Label: "授予角色", Sample: "普通用户"},
				{Name: "expiresDays", Label: "有效天数", Sample: "7"},
				{Name: "actionUrl", Label: "注册链接地址", Sample: "https://zt.example.com/register?invite=demo-token"},
			},
			Subject:    "[{{siteName}}] 邀请您注册账号",
			Title:      "账号注册邀请",
			BodyHTML:   "<p>{{inviterName}} 邀请您注册 {{siteName}} 管理平台，请点击下方按钮完成账号创建（链接 {{expiresDays}} 天内有效）。</p>",
			ActionText: "立即注册",
		},
		{
			Key:             TplInviteOrg,
			Name:            "组织协作邀请邮件",
			Description:     "组织所有者或管理员通过邮件邀请成员加入指定组织时发送",
			HasActionButton: true,
			Variables: []TemplateVar{
				{Name: "siteName", Label: "网站 / 平台名称", Sample: "ZTONET"},
				{Name: "inviterName", Label: "邀请人名称", Sample: "团队负责人"},
				{Name: "orgName", Label: "组织名称", Sample: "研发运维部"},
				{Name: "expiresDays", Label: "有效天数", Sample: "7"},
				{Name: "actionUrl", Label: "接受邀请链接", Sample: "https://zt.example.com/register?invite=org-token"},
			},
			Subject:    "[{{siteName}}] 邀请您加入组织 {{orgName}}",
			Title:      "组织协作邀请",
			BodyHTML:   "<p>{{inviterName}} 邀请您加入组织 <strong>{{orgName}}</strong>，请点击下方按钮完成注册或加入（链接 {{expiresDays}} 天内有效）。</p>",
			ActionText: "接受邀请",
		},
		{
			Key:             TplPasswordReset,
			Name:            "密码重置邮件",
			Description:     "用户在登录页点击「忘记密码」提交邮箱后发送",
			HasActionButton: true,
			Variables: []TemplateVar{
				{Name: "siteName", Label: "网站 / 平台名称", Sample: "ZTONET"},
				{Name: "userName", Label: "用户显示名称", Sample: "张三"},
				{Name: "expireMinutes", Label: "链接有效分钟数", Sample: "30"},
				{Name: "actionUrl", Label: "密码重置链接", Sample: "https://zt.example.com/reset-password?token=demo"},
			},
			Subject:    "[{{siteName}}] 密码重置链接",
			Title:      "重置登录密码",
			BodyHTML:   "<p>您好，{{userName}}：</p><p>我们收到了您的密码重置请求。请点击下方按钮在 {{expireMinutes}} 分钟内设置新密码。如非本人操作请忽略此邮件。</p>",
			ActionText: "重置密码",
		},
		{
			Key:             TplNewMemberJoined,
			Name:            "新设备加入网络通知邮件",
			Description:     "开启「新设备加入时邮件通知网络所有者」后，有新节点请求加入网络时发送",
			HasActionButton: true,
			Variables: []TemplateVar{
				{Name: "siteName", Label: "网站 / 平台名称", Sample: "ZTONET"},
				{Name: "networkName", Label: "虚拟网络名称", Sample: "公司办公内网"},
				{Name: "nwid", Label: "16位网络 ID", Sample: "a1b2c3d4e5f60001"},
				{Name: "nodeId", Label: "10位设备节点 ID", Sample: "1234567890"},
				{Name: "physicalAddress", Label: "设备公网/物理地址", Sample: "203.0.113.10/9993"},
				{Name: "authorized", Label: "当前授权状态", Sample: "未授权"},
				{Name: "actionUrl", Label: "管理后台地址", Sample: "https://zt.example.com"},
			},
			Subject: "[{{siteName}}] 新设备 {{nodeId}} 加入网络 {{networkName}}",
			Title:   "新设备加入网络通知",
			BodyHTML: `<p>网络 <strong>{{networkName}}</strong> (<code>{{nwid}}</code>) 有新设备尝试加入：</p>
<ul>
  <li>节点 ID：<code>{{nodeId}}</code></li>
  <li>物理地址：{{physicalAddress}}</li>
  <li>当前授权状态：{{authorized}}</li>
</ul>`,
			ActionText: "前往管理后台",
		},
		{
			Key:             TplSMTPTest,
			Name:            "SMTP 测试邮件",
			Description:     "在「系统 · 邮件 · SSO」页面点击「发送测试邮件」时发送",
			HasActionButton: false,
			Variables: []TemplateVar{
				{Name: "siteName", Label: "网站 / 平台名称", Sample: "ZTONET"},
			},
			Subject:    "[{{siteName}}] SMTP 测试邮件",
			Title:      "SMTP 邮件配置测试",
			BodyHTML:   "<p>恭喜！这是一封来自 {{siteName}} 控制平台的测试邮件，说明您的 SMTP 服务已配置成功。</p>",
			ActionText: "",
		},
	}
}

// DefaultTemplate looks up a built-in email template definition by key.
func DefaultTemplate(key string) (TemplateDef, bool) {
	for _, t := range DefaultTemplates() {
		if t.Key == key {
			return t, true
		}
	}
	return TemplateDef{}, false
}

// Interpolate replaces {{varName}} placeholders in src with values from vars.
// When escapeValues is true, dynamic variable values are HTML-escaped so untrusted
// user input cannot inject markup while keeping admin-authored HTML tags intact.
func Interpolate(src string, vars map[string]string, escapeValues bool) string {
	out := src
	for k, v := range vars {
		val := v
		if escapeValues {
			val = html.EscapeString(v)
		}
		out = strings.ReplaceAll(out, "{{"+k+"}}", val)
	}
	return out
}

// RenderEmailTemplate renders subject and full HTML email body from customizable template fields.
// If the rendered BodyHTML already contains a complete HTML document (<!doctype or <html),
// it is returned directly; otherwise it is wrapped in the standard ZTONET HTML card layout.
func RenderEmailTemplate(content TemplateContent, siteName string, vars map[string]string, actionURL string) (string, string) {
	merged := make(map[string]string, len(vars)+2)
	for k, v := range vars {
		merged[k] = v
	}
	if _, ok := merged["siteName"]; !ok {
		merged["siteName"] = siteName
	}
	if actionURL != "" {
		if _, ok := merged["actionUrl"]; !ok {
			merged["actionUrl"] = actionURL
		}
	}

	subject := Interpolate(content.Subject, merged, false)
	title := Interpolate(content.Title, merged, false)
	actionText := Interpolate(content.ActionText, merged, false)
	bodyHTML := Interpolate(content.BodyHTML, merged, true)

	lowerBody := strings.ToLower(strings.TrimSpace(bodyHTML))
	if strings.HasPrefix(lowerBody, "<!doctype") || strings.Contains(lowerBody, "<html") {
		return subject, bodyHTML
	}
	return subject, RenderTemplate(siteName, title, bodyHTML, actionText, actionURL)
}
