// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

import React, { useCallback, useEffect, useState } from 'react';
import { Key, Layout, Lock, Plus, ShieldCheck, Trash2, User as UserIcon } from 'lucide-react';
import { UILayout, UITheme, User, api, formatTimestamp } from '../api/client';
import { CopyMono, Modal, RoleBadge, useToast } from '../components/UI';

export function ProfilePage({
  user,
  layout,
  theme,
  onUserUpdated,
  onLayoutChange,
  onThemeChange,
}: {
  user: User;
  layout: UILayout;
  theme: UITheme;
  onUserUpdated: (u: User) => void;
  onLayoutChange: (l: UILayout) => void;
  onThemeChange: (t: UITheme) => void;
}) {
  const { push } = useToast();
  const [name, setName] = useState(user.name);
  const [email, setEmail] = useState(user.email);

  const [curPass, setCurPass] = useState('');
  const [newPass, setNewPass] = useState('');

  // 2FA state
  const [setup2FA, setSetup2FA] = useState<{ secret: string; otpauthUrl: string } | null>(null);
  const [code2FA, setCode2FA] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [disablePass, setDisablePass] = useState('');

  // API tokens
  const [tokens, setTokens] = useState<{ id: string; name: string; tokenPrefix: string; lastUsedAt: string; expiresAt: string; createdAt: string }[]>([]);
  const [tokName, setTokName] = useState('');
  const [tokDays, setTokDays] = useState(0);
  const [createdToken, setCreatedToken] = useState<string | null>(null);

  const loadTokens = useCallback(async () => {
    try {
      const res = await api<{ tokens: typeof tokens }>('/api/me/tokens');
      setTokens(res.tokens || []);
    } catch { /* ignore */ }
  }, []);

  useEffect(() => { loadTokens(); }, [loadTokens]);

  const saveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await api<{ user: User }>('/api/me', { method: 'PUT', body: { name, email } });
      onUserUpdated(res.user);
      push('个人资料已更新', 'ok');
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const savePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api('/api/me/password', { method: 'PUT', body: { currentPassword: curPass, newPassword: newPass } });
      setCurPass('');
      setNewPass('');
      push('登录密码修改成功', 'ok');
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const begin2FA = async () => {
    try {
      const res = await api<{ secret: string; otpauthUrl: string }>('/api/me/2fa/setup', { method: 'POST' });
      setSetup2FA(res);
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const enable2FA = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await api<{ recoveryCodes: string[] }>('/api/me/2fa/enable', { method: 'POST', body: { code: code2FA } });
      setSetup2FA(null);
      setCode2FA('');
      setRecoveryCodes(res.recoveryCodes);
      onUserUpdated({ ...user, twoFactorEnabled: true });
      push('二次验证已成功启用', 'ok');
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const disable2FA = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api('/api/me/2fa/disable', { method: 'POST', body: { password: disablePass } });
      setDisablePass('');
      onUserUpdated({ ...user, twoFactorEnabled: false });
      push('二次验证已关闭', 'ok');
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const createToken = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!tokName.trim()) return;
    try {
      const res = await api<{ token: string }>('/api/me/tokens', {
        method: 'POST',
        body: { name: tokName.trim(), expiresDays: Number(tokDays) || 0, scopes: ['PERSONAL'] },
      });
      setCreatedToken(res.token);
      setTokName('');
      loadTokens();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const deleteToken = async (id: string) => {
    await api(`/api/me/tokens/${id}`, { method: 'DELETE' });
    push('API Token 已吊销', 'ok');
    loadTokens();
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">个人设置与安全</h1>
          <p className="page-desc">管理账号信息、界面布局风格、二次身份验证 (2FA) 与自动化 REST API 令牌</p>
        </div>
        <RoleBadge role={user.role} />
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(360px, 1fr))', gap: 16 }}>
        {/* Interface Preferences */}
        <div className="card">
          <div className="card-header"><h2 className="card-title"><Layout size={15} /> 界面布局与主题偏好</h2></div>
          <div className="card-body">
            <div className="field">
              <label>控制台布局风格</label>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 4 }}>
                <label className="checkbox-row">
                  <input type="radio" name="ui-layout" checked={layout === 'modern'} onChange={() => onLayoutChange('modern')} />
                  <div>
                    <strong>新版 ZeroTier Central 风格（推荐）</strong>
                    <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>左侧导航栏 + 网络详情多标签页切换</div>
                  </div>
                </label>
                <label className="checkbox-row">
                  <input type="radio" name="ui-layout" checked={layout === 'classic'} onChange={() => onLayoutChange('classic')} />
                  <div>
                    <strong>经典旧版 ZeroTier Central (my.zerotier.com) 风格</strong>
                    <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>顶部水平导航 + 网络设置/成员/规则同页折叠展开</div>
                  </div>
                </label>
              </div>
            </div>

            <div className="field" style={{ marginTop: 14 }}>
              <label>外观主题</label>
              <div className="segmented">
                <button type="button" className={theme === 'light' ? 'active' : ''} onClick={() => onThemeChange('light')}>浅色</button>
                <button type="button" className={theme === 'dark' ? 'active' : ''} onClick={() => onThemeChange('dark')}>深色</button>
                <button type="button" className={theme === 'system' ? 'active' : ''} onClick={() => onThemeChange('system')}>跟随系统</button>
              </div>
            </div>
          </div>
        </div>

        {/* Profile */}
        <div className="card">
          <div className="card-header"><h2 className="card-title"><UserIcon size={15} /> 基本资料</h2></div>
          <div className="card-body">
            <form onSubmit={saveProfile}>
              <div className="field">
                <label>用户名（不可修改）</label>
                <input className="input mono" disabled value={user.username} />
              </div>
              <div className="field">
                <label>显示名称</label>
                <input className="input" required value={name} onChange={(e) => setName(e.target.value)} />
              </div>
              <div className="field">
                <label>邮箱</label>
                <input className="input" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
              </div>
              <button className="btn btn-primary btn-sm" type="submit">保存资料</button>
            </form>
          </div>
        </div>

        {/* Password */}
        <div className="card">
          <div className="card-header"><h2 className="card-title"><Lock size={15} /> 修改密码</h2></div>
          <div className="card-body">
            <form onSubmit={savePassword}>
              <div className="field">
                <label>当前密码</label>
                <input className="input" type="password" value={curPass} onChange={(e) => setCurPass(e.target.value)} />
              </div>
              <div className="field">
                <label>新密码（至少 6 位）</label>
                <input className="input" type="password" required minLength={6} value={newPass} onChange={(e) => setNewPass(e.target.value)} />
              </div>
              <button className="btn btn-primary btn-sm" type="submit">更新密码</button>
            </form>
          </div>
        </div>

        {/* 2FA TOTP */}
        <div className="card">
          <div className="card-header">
            <h2 className="card-title"><ShieldCheck size={15} /> 二次验证 (TOTP 2FA)</h2>
            <span className={`badge ${user.twoFactorEnabled ? 'badge-ok' : 'badge-off'}`}>
              {user.twoFactorEnabled ? '已启用' : '未启用'}
            </span>
          </div>
          <div className="card-body">
            {!user.twoFactorEnabled ? (
              !setup2FA ? (
                <div>
                  <p style={{ marginTop: 0, fontSize: 13, color: 'var(--text-secondary)' }}>
                    绑定 Google Authenticator、Microsoft Authenticator、Bitwarden 等验证器，大幅提升账号安全性。
                  </p>
                  <button className="btn btn-primary btn-sm" onClick={begin2FA}>开始绑定 2FA</button>
                </div>
              ) : (
                <form onSubmit={enable2FA}>
                  <div className="alert alert-info" style={{ flexDirection: 'column' }}>
                    <strong>1. 在验证器 App 中手动输入以下密钥（或导入 URI）：</strong>
                    <CopyMono value={setup2FA.secret} />
                    <div className="mono" style={{ fontSize: 11, wordBreak: 'break-all', opacity: 0.8 }}>{setup2FA.otpauthUrl}</div>
                  </div>
                  <div className="field">
                    <label>2. 输入验证器显示的 6 位动态码确认启用</label>
                    <input className="input mono" required value={code2FA} onChange={(e) => setCode2FA(e.target.value)} placeholder="000000" />
                  </div>
                  <div className="toolbar-group">
                    <button className="btn btn-primary btn-sm" type="submit">验证并启用</button>
                    <button className="btn btn-sm" type="button" onClick={() => setSetup2FA(null)}>取消</button>
                  </div>
                </form>
              )
            ) : (
              <form onSubmit={disable2FA}>
                <p style={{ marginTop: 0, fontSize: 13, color: 'var(--text-secondary)' }}>
                  您的账号当前受 TOTP 二次验证保护。如需关闭请输入当前登录密码：
                </p>
                <div className="field">
                  <input className="input" type="password" required placeholder="输入当前登录密码" value={disablePass} onChange={(e) => setDisablePass(e.target.value)} />
                </div>
                <button className="btn btn-danger btn-sm" type="submit">关闭 2FA</button>
              </form>
            )}
          </div>
        </div>
      </div>

      {/* API Tokens */}
      <div className="card" style={{ marginTop: 16 }}>
        <div className="card-header"><h2 className="card-title"><Key size={15} /> REST API 令牌 (/api/v1)</h2></div>
        <div className="card-body">
          <p style={{ marginTop: 0, fontSize: 13, color: 'var(--text-muted)' }}>
            调用示例：<code className="mono">curl -H "Authorization: Bearer &lt;TOKEN&gt;" {window.location.origin}/api/v1/network</code>
          </p>
          <form onSubmit={createToken} style={{ display: 'flex', gap: 8, marginBottom: 14, flexWrap: 'wrap' }}>
            <input className="input input-sm" style={{ width: 240 }} placeholder="令牌用途名称（如：自动化脚本）" value={tokName} onChange={(e) => setTokName(e.target.value)} />
            <select className="select input-sm" style={{ width: 150 }} value={tokDays} onChange={(e) => setTokDays(Number(e.target.value))}>
              <option value={0}>永不过期</option>
              <option value={30}>30 天后过期</option>
              <option value={90}>90 天后过期</option>
              <option value={365}>1 年后过期</option>
            </select>
            <button className="btn btn-primary btn-sm" type="submit"><Plus size={13} /> 生成新令牌</button>
          </form>

          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr><th>名称</th><th>前缀</th><th>最后使用</th><th>过期时间</th><th style={{ textAlign: 'right' }}>操作</th></tr>
              </thead>
              <tbody>
                {tokens.length === 0 ? (
                  <tr><td colSpan={5} style={{ textAlign: 'center', color: 'var(--text-muted)' }}>暂未创建 API Token</td></tr>
                ) : tokens.map((t) => (
                  <tr key={t.id}>
                    <td style={{ fontWeight: 600 }}>{t.name}</td>
                    <td className="mono">{t.tokenPrefix}</td>
                    <td className="mono" style={{ fontSize: 12 }}>{formatTimestamp(t.lastUsedAt)}</td>
                    <td className="mono" style={{ fontSize: 12 }}>{t.expiresAt ? formatTimestamp(t.expiresAt) : '永不过期'}</td>
                    <td style={{ textAlign: 'right' }}>
                      <button className="btn btn-ghost btn-sm" style={{ color: 'var(--danger)' }} onClick={() => deleteToken(t.id)}>
                        <Trash2 size={13} /> 吊销
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {createdToken && (
        <Modal title="请立即妥善保存您的新 API Token" onClose={() => setCreatedToken(null)}>
          <div className="alert alert-warn">此完整令牌仅显示一次，关闭弹窗后将无法再次查看。</div>
          <div style={{ padding: 12, background: 'var(--bg-subtle)', borderRadius: 8, wordBreak: 'break-all' }}>
            <CopyMono value={createdToken} />
          </div>
        </Modal>
      )}

      {recoveryCodes && (
        <Modal title="请保存您的 2FA 备用恢复码" onClose={() => setRecoveryCodes(null)}>
          <div className="alert alert-warn">当手机丢失时，每个恢复码可使用一次登录账号。请妥善离线保存！</div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
            {recoveryCodes.map((c) => (
              <div key={c} className="mono" style={{ padding: '6px 10px', background: 'var(--bg-subtle)', borderRadius: 6, textAlign: 'center', fontWeight: 600 }}>
                {c}
              </div>
            ))}
          </div>
        </Modal>
      )}
    </div>
  );
}
