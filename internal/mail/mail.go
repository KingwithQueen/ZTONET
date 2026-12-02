// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package mail

import (
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"time"
)

// Config defines SMTP delivery settings.
type Config struct {
	Host       string `json:"smtpHost"`
	Port       string `json:"smtpPort"`
	Encryption string `json:"smtpEncryption"` // NONE, STARTTLS, SSL
	UseAuth    bool   `json:"smtpUseAuth"`
	Username   string `json:"smtpUsername"`
	Password   string `json:"smtpPassword"`
	FromEmail  string `json:"smtpFromEmail"`
	FromName   string `json:"smtpFromName"`
}

// SendHTML delivers a UTF-8 HTML email over SMTP (supporting NONE, STARTTLS, and implicit SSL).
func SendHTML(cfg Config, to, subject, htmlBody string) error {
	if strings.TrimSpace(cfg.Host) == "" {
		return errors.New("未配置 SMTP 服务器地址")
	}
	port := strings.TrimSpace(cfg.Port)
	if port == "" {
		port = "587"
	}
	fromEmail := strings.TrimSpace(cfg.FromEmail)
	if fromEmail == "" {
		fromEmail = strings.TrimSpace(cfg.Username)
	}
	if fromEmail == "" {
		return errors.New("未配置发件人邮箱")
	}
	fromName := strings.TrimSpace(cfg.FromName)
	if fromName == "" {
		fromName = "ZTONET"
	}

	addr := net.JoinHostPort(strings.TrimSpace(cfg.Host), port)
	enc := strings.ToUpper(strings.TrimSpace(cfg.Encryption))

	var client *smtp.Client
	var err error
	dialer := &net.Dialer{Timeout: 10 * time.Second}

	if enc == "SSL" || enc == "TLS" {
		conn, derr := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
			ServerName: cfg.Host,
			MinVersion: tls.VersionTLS12,
		})
		if derr != nil {
			return fmt.Errorf("连接 SMTP SSL 失败: %w", derr)
		}
		client, err = smtp.NewClient(conn, cfg.Host)
		if err != nil {
			conn.Close()
			return fmt.Errorf("初始化 SMTP 客户端失败: %w", err)
		}
	} else {
		conn, derr := dialer.Dial("tcp", addr)
		if derr != nil {
			return fmt.Errorf("连接 SMTP 失败: %w", derr)
		}
		client, err = smtp.NewClient(conn, cfg.Host)
		if err != nil {
			conn.Close()
			return fmt.Errorf("初始化 SMTP 客户端失败: %w", err)
		}
		if enc == "STARTTLS" || enc == "" {
			if ok, _ := client.Extension("STARTTLS"); ok {
				if terr := client.StartTLS(&tls.Config{
					ServerName: cfg.Host,
					MinVersion: tls.VersionTLS12,
				}); terr != nil {
					client.Close()
					return fmt.Errorf("SMTP STARTTLS 握手失败: %w", terr)
				}
			}
		}
	}
	defer client.Quit()

	if cfg.UseAuth && cfg.Username != "" {
		auth := smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("SMTP 身份验证失败: %w", err)
		}
	}

	if err := client.Mail(fromEmail); err != nil {
		return fmt.Errorf("SMTP MAIL FROM 失败: %w", err)
	}
	if err := client.Rcpt(strings.TrimSpace(to)); err != nil {
		return fmt.Errorf("SMTP RCPT TO 失败: %w", err)
	}

	w, err := client.Data()
	if err != nil {
		return err
	}
	encSubject := "=?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte(subject)) + "?="
	encFromName := "=?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte(fromName)) + "?="

	msg := strings.Builder{}
	msg.WriteString(fmt.Sprintf("From: %s <%s>\r\n", encFromName, fromEmail))
	msg.WriteString(fmt.Sprintf("To: <%s>\r\n", strings.TrimSpace(to)))
	msg.WriteString(fmt.Sprintf("Subject: %s\r\n", encSubject))
	msg.WriteString("MIME-Version: 1.0\r\n")
	msg.WriteString("Content-Type: text/html; charset=UTF-8\r\n")
	msg.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
	msg.WriteString(base64.StdEncoding.EncodeToString([]byte(htmlBody)))
	msg.WriteString("\r\n")

	if _, err := w.Write([]byte(msg.String())); err != nil {
		return err
	}
	return w.Close()
}

// RenderTemplate builds a clean, readable Chinese HTML email wrapper.
func RenderTemplate(siteName, title, bodyHTML, actionText, actionURL string) string {
	escSite := htmlEscape(siteName)
	escTitle := htmlEscape(title)
	btn := ""
	if strings.TrimSpace(actionText) != "" && strings.TrimSpace(actionURL) != "" {
		btn = fmt.Sprintf(`<p style="margin:24px 0;"><a href="%s" style="display:inline-block;padding:10px 22px;background:#D97706;color:#ffffff;text-decoration:none;border-radius:6px;font-weight:600;">%s</a></p>`, htmlEscape(actionURL), htmlEscape(actionText))
	}
	return fmt.Sprintf(`<!doctype html><html lang="zh-CN"><body style="margin:0;padding:24px;background:#f8fafc;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;color:#1e293b;">
<div style="max-width:560px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;padding:28px;">
  <div style="font-size:14px;font-weight:700;color:#d97706;letter-spacing:0.5px;margin-bottom:12px;">%s</div>
  <h2 style="margin:0 0 16px;font-size:20px;color:#0f172a;">%s</h2>
  <div style="font-size:14px;line-height:1.7;color:#334155;">%s</div>
  %s
  <hr style="border:none;border-top:1px solid #e2e8f0;margin:24px 0 12px;" />
  <div style="font-size:12px;color:#94a3b8;">此邮件由 %s 自动发送，请勿直接回复。</div>
</div></body></html>`, escSite, escTitle, bodyHTML, btn, escSite)
}
