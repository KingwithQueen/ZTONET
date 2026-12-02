// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

import React, { useEffect, useState } from 'react';
import { Crown, KeyRound, Lock, Mail, ShieldCheck, UserPlus } from 'lucide-react';
import { ApiError, BootstrapInfo, User, api } from '../api/client';
import { useToast } from '../components/UI';

export function AuthScreen({
  bootstrap,
  mode,
  onNavigate,
  onLoggedIn,
}: {
  bootstrap: BootstrapInfo;
  mode: 'setup' | 'login' | 'register' | 'forgot' | 'reset';
  onNavigate: (path: string) => void;
  onLoggedIn: (u: User) => void;
}) {
  const { push } = useToast();
  const params = new URLSearchParams(window.location.search);
  const inviteParam = params.get('invite') || '';
  const resetTokenParam = params.get('token') || '';
  const ssoError = params.get('error') || '';

  const [username, setUsername] = useState('');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [siteName, setSiteName] = useState(bootstrap.siteName || 'ZTONET');
  const [inviteToken, setInviteToken] = useState(inviteParam);
  const [resetToken, setResetToken] = useState(resetTokenParam);
  const [challenge, setChallenge] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [err, setErr] = useState(ssoError);
  const [info, setInfo] = useState('');
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    setErr(ssoError);
    setInfo('');
  }, [mode, ssoError]);

  useEffect(() => {
    if (mode === 'register' && inviteParam) {
      api<{ email?: string }>(`/api/auth/invite/${encodeURIComponent(inviteParam)}`)
        .then((res) => {
          if (res.email) setEmail(res.email);
        })
        .catch((e) => setErr(e instanceof ApiError ? e.message : '邀请链接无效'));
    }
  }, [mode, inviteParam]);

  const handleSetup = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    setLoading(true);
    try {
      const res = await api<{ user: User }>('/api/auth/setup', {
        method: 'POST',
        body: { username, name, email, password, siteName },
      });
      push('超级管理员初始化成功，欢迎使用 ZTONET！', 'ok');
      onLoggedIn(res.user);
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : '初始化失败');
    } finally {
      setLoading(false);
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    setLoading(true);
    try {
      const res = await api<{ user?: User; requires2FA?: boolean; challenge?: string }>('/api/auth/login', {
        method: 'POST',
        body: { identifier: username, password },
      });
      if (res.requires2FA && res.challenge) {
        setChallenge(res.challenge);
        return;
      }
      if (res.user) {
        push('登录成功', 'ok');
        onLoggedIn(res.user);
      }
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : '登录失败');
    } finally {
      setLoading(false);
    }
  };

  const handle2FA = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    setLoading(true);
    try {
      const res = await api<{ user: User }>('/api/auth/login/2fa', {
        method: 'POST',
        body: { challenge, code: totpCode },
      });
      push('二次验证通过', 'ok');
      onLoggedIn(res.user);
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : '验证码无效');
    } finally {
      setLoading(false);
    }
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    setLoading(true);
    try {
      const res = await api<{ user: User }>('/api/auth/register', {
        method: 'POST',
        body: { username, name, email, password, inviteToken },
      });
      push('注册成功', 'ok');
      onLoggedIn(res.user);
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : '注册失败');
    } finally {
      setLoading(false);
    }
  };

  const handleForgot = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    setLoading(true);
    try {
      const res = await api<{ message: string }>('/api/auth/forgot-password', {
        method: 'POST',
        body: { email },
      });
      setInfo(res.message);
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : '发送失败');
    } finally {
      setLoading(false);
    }
  };

  const handleReset = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    setLoading(true);
    try {
      const res = await api<{ message: string }>('/api/auth/reset-password', {
        method: 'POST',
        body: { token: resetToken, newPassword: password },
      });
      push(res.message, 'ok');
      onNavigate('/login');
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : '重置失败');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="auth-screen">
      <div className="auth-card">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 20 }}>
          <div className="brand-mark">ZT</div>
          <div>
            <div style={{ fontWeight: 700, fontSize: 17 }}>{bootstrap.siteName || 'ZTONET'}</div>
            <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>ZeroTierOne 原生控制器管理平台</div>
          </div>
        </div>

        {bootstrap.welcomeMessageEnabled && mode === 'login' && bootstrap.welcomeMessageBody && (
          <div className="alert alert-info" style={{ flexDirection: 'column', gap: 2 }}>
            {bootstrap.welcomeMessageTitle && <strong>{bootstrap.welcomeMessageTitle}</strong>}
            <span>{bootstrap.welcomeMessageBody}</span>
          </div>
        )}

        {err && <div className="alert alert-danger">{err}</div>}
        {info && <div className="alert alert-ok">{info}</div>}

        {mode === 'setup' && (
          <form onSubmit={handleSetup}>
            <div className="alert alert-warn">
              <Crown size={16} style={{ flexShrink: 0, marginTop: 2 }} />
              <span>首次启动：请创建系统<strong>唯一超级管理员</strong>账号。超级管理员拥有最高权限，可指定或撤销其他管理员。</span>
            </div>
            <div className="field">
              <label>平台名称</label>
              <input className="input" value={siteName} onChange={(e) => setSiteName(e.target.value)} placeholder="ZTONET" />
            </div>
            <div className="field">
              <label>超级管理员用户名 *</label>
              <input className="input" required value={username} onChange={(e) => setUsername(e.target.value)} placeholder="admin" />
            </div>
            <div className="field">
              <label>显示名称</label>
              <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="系统所有者" />
            </div>
            <div className="field">
              <label>邮箱 *</label>
              <input className="input" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="admin@example.com" />
            </div>
            <div className="field">
              <label>密码（至少 8 位）*</label>
              <input className="input" type="password" required minLength={8} value={password} onChange={(e) => setPassword(e.target.value)} />
            </div>
            <button className="btn btn-primary" style={{ width: '100%' }} disabled={loading}>
              <Crown size={15} /> {loading ? '正在初始化...' : '创建唯一超级管理员并进入'}
            </button>
          </form>
        )}

        {mode === 'login' && !challenge && (
          <form onSubmit={handleLogin}>
            <h1 style={{ fontSize: 18, margin: '0 0 16px' }}>账号登录</h1>
            <div className="field">
              <label>用户名或邮箱</label>
              <input className="input" required autoFocus value={username} onChange={(e) => setUsername(e.target.value)} placeholder="请输入用户名或邮箱" />
            </div>
            <div className="field">
              <label>密码</label>
              <input className="input" type="password" required value={password} onChange={(e) => setPassword(e.target.value)} placeholder="请输入登录密码" />
            </div>
            <button className="btn btn-primary" style={{ width: '100%' }} disabled={loading}>
              <Lock size={14} /> {loading ? '登录中...' : '登录'}
            </button>

            {bootstrap.oidcEnabled && (
              <a
                href="/api/auth/oidc/login"
                className="btn"
                style={{ width: '100%', marginTop: 10, textDecoration: 'none' }}
              >
                <KeyRound size={14} /> 使用 {bootstrap.oidcProviderName || 'SSO'} 单点登录
              </a>
            )}

            <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 14, fontSize: 12.5 }}>
              <a href="/forgot-password" onClick={(e) => { e.preventDefault(); onNavigate('/forgot-password'); }}>忘记密码？</a>
              {bootstrap.enableRegistration && (
                <a href="/register" onClick={(e) => { e.preventDefault(); onNavigate('/register'); }}>注册新账号</a>
              )}
            </div>
          </form>
        )}

        {mode === 'login' && challenge && (
          <form onSubmit={handle2FA}>
            <h1 style={{ fontSize: 18, margin: '0 0 10px', display: 'flex', alignItems: 'center', gap: 8 }}>
              <ShieldCheck size={18} /> 二次身份验证 (2FA)
            </h1>
            <p style={{ fontSize: 13, color: 'var(--text-muted)', marginTop: 0 }}>
              请输入验证器 App 生成的 6 位动态码，或输入备用恢复码。
            </p>
            <div className="field">
              <label>验证码 / 恢复码</label>
              <input className="input mono" required autoFocus value={totpCode} onChange={(e) => setTotpCode(e.target.value)} placeholder="000000 或 XXXX-XXXX" />
            </div>
            <button className="btn btn-primary" style={{ width: '100%' }} disabled={loading}>
              {loading ? '验证中...' : '确认登录'}
            </button>
            <button type="button" className="btn btn-ghost" style={{ width: '100%', marginTop: 8 }} onClick={() => setChallenge('')}>
              返回密码登录
            </button>
          </form>
        )}

        {mode === 'register' && (
          <form onSubmit={handleRegister}>
            <h1 style={{ fontSize: 18, margin: '0 0 14px' }}>注册账号</h1>
            {inviteToken && (
              <div className="alert alert-ok">已识别邀请码，注册后将自动加入指定角色或组织。</div>
            )}
            <div className="field">
              <label>用户名 *</label>
              <input className="input" required value={username} onChange={(e) => setUsername(e.target.value)} />
            </div>
            <div className="field">
              <label>显示名称</label>
              <input className="input" value={name} onChange={(e) => setName(e.target.value)} />
            </div>
            <div className="field">
              <label>邮箱 *</label>
              <input className="input" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
            </div>
            <div className="field">
              <label>密码（至少 6 位）*</label>
              <input className="input" type="password" required minLength={6} value={password} onChange={(e) => setPassword(e.target.value)} />
            </div>
            {!bootstrap.enableRegistration && (
              <div className="field">
                <label>邀请码 *</label>
                <input className="input mono" required value={inviteToken} onChange={(e) => setInviteToken(e.target.value)} />
              </div>
            )}
            <button className="btn btn-primary" style={{ width: '100%' }} disabled={loading}>
              <UserPlus size={14} /> {loading ? '提交中...' : '完成注册'}
            </button>
            <div style={{ textAlign: 'center', marginTop: 14, fontSize: 12.5 }}>
              已有账号？<a href="/login" onClick={(e) => { e.preventDefault(); onNavigate('/login'); }}>返回登录</a>
            </div>
          </form>
        )}

        {mode === 'forgot' && (
          <form onSubmit={handleForgot}>
            <h1 style={{ fontSize: 18, margin: '0 0 14px' }}>找回密码</h1>
            <div className="field">
              <label>注册邮箱</label>
              <input className="input" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="请输入绑定邮箱" />
            </div>
            <button className="btn btn-primary" style={{ width: '100%' }} disabled={loading}>
              <Mail size={14} /> {loading ? '发送中...' : '发送密码重置邮件'}
            </button>
            <div style={{ textAlign: 'center', marginTop: 14, fontSize: 12.5 }}>
              <a href="/login" onClick={(e) => { e.preventDefault(); onNavigate('/login'); }}>返回登录</a>
            </div>
          </form>
        )}

        {mode === 'reset' && (
          <form onSubmit={handleReset}>
            <h1 style={{ fontSize: 18, margin: '0 0 14px' }}>设置新密码</h1>
            <div className="field">
              <label>重置令牌</label>
              <input className="input mono" required value={resetToken} onChange={(e) => setResetToken(e.target.value)} />
            </div>
            <div className="field">
              <label>新密码（至少 6 位）</label>
              <input className="input" type="password" required minLength={6} value={password} onChange={(e) => setPassword(e.target.value)} />
            </div>
            <button className="btn btn-primary" style={{ width: '100%' }} disabled={loading}>
              {loading ? '提交中...' : '重置密码'}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
