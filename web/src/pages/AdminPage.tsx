// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  ArrowRightLeft,
  Crown,
  Database,
  Download,
  Globe,
  HardDrive,
  Mail,
  Plus,
  RefreshCw,
  Server,
  Settings,
  Shield,
  Trash2,
  Upload,
  Users,
} from 'lucide-react';
import {
  ConnectionStatus,
  ControllerHealth,
  STATUS_LABELS,
  User,
  UserRole,
  api,
  formatBytes,
  formatTimestamp,
} from '../api/client';
import { CopyMono, Modal, RoleBadge, useToast } from '../components/UI';

type AdminTab = 'users' | 'controller' | 'planet' | 'logs' | 'system' | 'backup';

export function AdminPage({ user, onUserRefresh }: { user: User; onUserRefresh: () => void }) {
  const isSuper = user.role === 'SUPER_ADMIN';
  const [tab, setTab] = useState<AdminTab>('users');

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">系统管理控制台</h1>
          <p className="page-desc">
            {isSuper
              ? '您当前为系统唯一超级管理员，拥有全部权限（含管理员任免、控制器核心配置、自定义 Planet 与数据恢复）'
              : '您当前为管理员，可管理普通用户、邀请链接、日志与备份（管理员任免及核心系统配置仅限超级管理员）'}
          </p>
        </div>
        <RoleBadge role={user.role} />
      </div>

      <div className="tabs">
        <button className={`tab-btn ${tab === 'users' ? 'active' : ''}`} onClick={() => setTab('users')}>
          <Users size={15} /> 用户与权限
        </button>
        <button className={`tab-btn ${tab === 'controller' ? 'active' : ''}`} onClick={() => setTab('controller')}>
          <Server size={15} /> 控制器配置
        </button>
        <button className={`tab-btn ${tab === 'planet' ? 'active' : ''}`} onClick={() => setTab('planet')}>
          <Globe size={15} /> Planet / Moon
        </button>
        <button className={`tab-btn ${tab === 'logs' ? 'active' : ''}`} onClick={() => setTab('logs')}>
          <Activity size={15} /> 状态与审计日志
        </button>
        <button className={`tab-btn ${tab === 'system' ? 'active' : ''}`} onClick={() => setTab('system')}>
          <Settings size={15} /> 系统 · 邮件 · SSO
        </button>
        <button className={`tab-btn ${tab === 'backup' ? 'active' : ''}`} onClick={() => setTab('backup')}>
          <HardDrive size={15} /> 备份与 ZTNET 迁移
        </button>
      </div>

      {tab === 'users' && <AdminUsersTab currentUser={user} isSuper={isSuper} onUserRefresh={onUserRefresh} />}
      {tab === 'controller' && <AdminControllerTab isSuper={isSuper} />}
      {tab === 'planet' && <AdminPlanetTab isSuper={isSuper} />}
      {tab === 'logs' && <AdminLogsTab isSuper={isSuper} />}
      {tab === 'system' && <AdminSystemTab isSuper={isSuper} onSettingsSaved={onUserRefresh} />}
      {tab === 'backup' && <AdminBackupTab isSuper={isSuper} />}
    </div>
  );
}

// ===== Tab 1: Users, Roles (Unique SuperAdmin -> Admin -> User), Groups & Invites =====
function AdminUsersTab({ currentUser, isSuper, onUserRefresh }: { currentUser: User; isSuper: boolean; onUserRefresh: () => void }) {
  const { push } = useToast();
  const [users, setUsers] = useState<{ id: string; username: string; name: string; email: string; role: UserRole; isActive: boolean; twoFactorEnabled: boolean; userGroupId?: number | null; userGroupName: string; networkCount: number; lastLoginAt: string; expiresAt: string }[]>([]);
  const [groups, setGroups] = useState<{ id: number; name: string; maxNetworks: number; isDefault: boolean; userCount: number }[]>([]);
  const [invites, setInvites] = useState<{ id: number; email: string; role: string; url: string; usedCount: number; maxUses: number; expiresAt: string }[]>([]);

  const [showCreate, setShowCreate] = useState(false);
  const [nu, setNu] = useState({ username: '', name: '', email: '', password: '', role: 'USER' });

  const [showTransfer, setShowTransfer] = useState(false);
  const [transferTarget, setTransferTarget] = useState('');
  const [transferPass, setTransferPass] = useState('');

  const [grpName, setGrpName] = useState('');
  const [grpMax, setGrpMax] = useState(10);

  const [invEmail, setInvEmail] = useState('');
  const [invRole, setInvRole] = useState('USER');
  const [invMax, setInvMax] = useState(1);
  const [invMail, setInvMail] = useState(false);

  const load = useCallback(async () => {
    try {
      const [uRes, gRes, iRes] = await Promise.all([
        api<{ users: typeof users }>('/api/admin/users'),
        api<{ groups: typeof groups }>('/api/admin/groups'),
        api<{ invites: typeof invites }>('/api/admin/invites'),
      ]);
      setUsers(uRes.users || []);
      setGroups(gRes.groups || []);
      setInvites(iRes.invites || []);
    } catch (e) {
      push((e as Error).message, 'err');
    }
  }, [push]);

  useEffect(() => { load(); }, [load]);

  const changeRole = async (id: string, uname: string, role: UserRole) => {
    const label = role === 'ADMIN' ? '管理员' : role === 'USER' ? '普通用户' : '只读用户';
    if (!window.confirm(`确定将用户「${uname}」的角色修改为「${label}」？`)) return;
    try {
      await api(`/api/admin/users/${id}/role`, { method: 'PUT', body: { role } });
      push(`已将 ${uname} 设为${label}`, 'ok');
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const toggleActive = async (id: string, active: boolean) => {
    try {
      await api(`/api/admin/users/${id}`, { method: 'PUT', body: { isActive: !active } });
      push(!active ? '账号已启用' : '账号已停用', 'ok');
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const resetUserPass = async (id: string, uname: string) => {
    const np = window.prompt(`为「${uname}」设置新密码（至少 6 位）：`);
    if (!np || np.length < 6) return;
    try {
      await api(`/api/admin/users/${id}`, { method: 'PUT', body: { newPassword: np } });
      push(`已重置 ${uname} 的登录密码`, 'ok');
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const deleteUser = async (id: string, uname: string) => {
    if (!window.confirm(`确定永久删除用户「${uname}」？`)) return;
    try {
      await api(`/api/admin/users/${id}`, { method: 'DELETE' });
      push('用户已删除', 'ok');
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const createUser = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api('/api/admin/users', { method: 'POST', body: nu });
      push('用户创建成功', 'ok');
      setShowCreate(false);
      setNu({ username: '', name: '', email: '', password: '', role: 'USER' });
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const doTransferSuper = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!window.confirm('确认将系统唯一超级管理员权限转让给目标用户？转让后您的账号将降级为普通管理员！')) return;
    try {
      await api('/api/admin/transfer-superadmin', {
        method: 'POST',
        body: { targetUserId: transferTarget, password: transferPass },
      });
      push('超级管理员所有权已转让', 'ok');
      setShowTransfer(false);
      setTransferPass('');
      onUserRefresh();
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const createGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!grpName.trim()) return;
    try {
      await api('/api/admin/groups', { method: 'POST', body: { name: grpName.trim(), maxNetworks: Number(grpMax) } });
      setGrpName('');
      push('用户组已创建', 'ok');
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const createInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api('/api/admin/invites', {
        method: 'POST',
        body: { email: invEmail, role: invRole, maxUses: Number(invMax) || 1, expiresDays: 7, sendMail: invMail },
      });
      setInvEmail('');
      push('注册邀请链接已生成', 'ok');
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="toolbar">
        <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>
          权限层级：<strong>唯一超级管理员</strong> &gt; <strong>管理员</strong> &gt; <strong>普通用户</strong> &gt; <strong>只读用户</strong>
        </div>
        <div className="toolbar-group">
          {isSuper && (
            <button className="btn btn-sm" onClick={() => setShowTransfer(true)}>
              <ArrowRightLeft size={13} /> 转让超级管理员
            </button>
          )}
          <button className="btn btn-primary btn-sm" onClick={() => setShowCreate(true)}>
            <Plus size={14} /> 新建用户
          </button>
        </div>
      </div>

      <div className="card">
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>用户</th>
                <th>角色</th>
                <th>状态 / 2FA</th>
                <th>个人网络</th>
                <th>最近登录</th>
                <th style={{ textAlign: 'right' }}>权限与管理操作</th>
              </tr>
            </thead>
            <tbody>
              {users.map((u) => {
                const isSelf = u.id === currentUser.id;
                const canEdit = !isSelf && (isSuper ? u.role !== 'SUPER_ADMIN' : (u.role === 'USER' || u.role === 'READ_ONLY'));
                return (
                  <tr key={u.id}>
                    <td>
                      <div style={{ fontWeight: 600 }}>
                        {u.name} {isSelf && <span style={{ fontSize: 11, color: 'var(--accent)' }}>(我)</span>}
                      </div>
                      <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>@{u.username} · {u.email}</div>
                    </td>
                    <td><RoleBadge role={u.role} /></td>
                    <td>
                      <span className={`badge ${u.isActive ? 'badge-ok' : 'badge-danger'}`}>{u.isActive ? '正常' : '已停用'}</span>
                      {u.twoFactorEnabled && <span className="badge badge-info" style={{ marginLeft: 5 }}>2FA</span>}
                    </td>
                    <td>{u.networkCount}</td>
                    <td className="mono" style={{ fontSize: 12 }}>{formatTimestamp(u.lastLoginAt)}</td>
                    <td style={{ textAlign: 'right' }}>
                      {canEdit ? (
                        <div style={{ display: 'inline-flex', gap: 4, flexWrap: 'wrap', justifyContent: 'flex-end' }}>
                          {isSuper && u.role !== 'ADMIN' && (
                            <button className="btn btn-sm" onClick={() => changeRole(u.id, u.name, 'ADMIN')} title="提升为管理员">
                              <Shield size={12} /> 设为管理员
                            </button>
                          )}
                          {isSuper && u.role === 'ADMIN' && (
                            <button className="btn btn-sm" onClick={() => changeRole(u.id, u.name, 'USER')} title="撤销管理员权限降回普通用户">
                              撤销管理员
                            </button>
                          )}
                          {u.role === 'USER' && (
                            <button className="btn btn-ghost btn-sm" onClick={() => changeRole(u.id, u.name, 'READ_ONLY')}>设为只读</button>
                          )}
                          {u.role === 'READ_ONLY' && (
                            <button className="btn btn-ghost btn-sm" onClick={() => changeRole(u.id, u.name, 'USER')}>恢复普通用户</button>
                          )}
                          <button className="btn btn-ghost btn-sm" onClick={() => resetUserPass(u.id, u.name)}>改密</button>
                          <button className="btn btn-ghost btn-sm" onClick={() => toggleActive(u.id, u.isActive)}>
                            {u.isActive ? '停用' : '启用'}
                          </button>
                          <button className="btn btn-ghost btn-icon" style={{ color: 'var(--danger)' }} onClick={() => deleteUser(u.id, u.name)}>
                            <Trash2 size={14} />
                          </button>
                        </div>
                      ) : (
                        <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                          {u.role === 'SUPER_ADMIN' ? '最高权限受保护' : isSelf ? '当前登录账号' : '仅超管可操作'}
                        </span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* User Groups & Invites */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(360px, 1fr))', gap: 16 }}>
        <div className="card">
          <div className="card-header"><h2 className="card-title">用户配额组</h2></div>
          <div className="card-body">
            <form onSubmit={createGroup} style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
              <input className="input input-sm" placeholder="组名称" value={grpName} onChange={(e) => setGrpName(e.target.value)} />
              <input className="input input-sm mono" style={{ width: 95 }} type="number" min={1} value={grpMax} onChange={(e) => setGrpMax(Number(e.target.value))} title="最大网络数" />
              <button className="btn btn-primary btn-sm" type="submit">添加</button>
            </form>
            <table className="table">
              <thead><tr><th>组名</th><th>个人网络上限</th><th>人数</th><th></th></tr></thead>
              <tbody>
                {groups.map((g) => (
                  <tr key={g.id}>
                    <td><strong>{g.name}</strong> {g.isDefault && <span className="badge badge-ok">默认</span>}</td>
                    <td className="mono">{g.maxNetworks}</td>
                    <td>{g.userCount}</td>
                    <td style={{ textAlign: 'right' }}>
                      {!g.isDefault && (
                        <button className="btn btn-ghost btn-sm" style={{ color: 'var(--danger)' }} onClick={async () => { await api(`/api/admin/groups/${g.id}`, { method: 'DELETE' }); load(); }}>删</button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card">
          <div className="card-header"><h2 className="card-title">系统注册邀请链接</h2></div>
          <div className="card-body">
            <form onSubmit={createInvite} style={{ display: 'grid', gridTemplateColumns: '1fr auto auto auto', gap: 6, marginBottom: 10 }}>
              <input className="input input-sm" placeholder="限定邮箱（可选）" value={invEmail} onChange={(e) => setInvEmail(e.target.value)} />
              <select className="select input-sm" value={invRole} onChange={(e) => setInvRole(e.target.value)}>
                <option value="USER">普通用户</option>
                <option value="READ_ONLY">只读</option>
              </select>
              <input className="input input-sm mono" style={{ width: 64 }} type="number" min={1} value={invMax} onChange={(e) => setInvMax(Number(e.target.value))} title="可用次数" />
              <button className="btn btn-primary btn-sm" type="submit">生成</button>
            </form>
            <label className="checkbox-row" style={{ marginBottom: 10, fontSize: 12 }}>
              <input type="checkbox" checked={invMail} onChange={(e) => setInvMail(e.target.checked)} />
              <span>同时发送 SMTP 邮件（需填写邮箱）</span>
            </label>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {invites.map((iv) => (
                <div key={iv.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: 12, padding: '5px 8px', background: 'var(--bg-subtle)', borderRadius: 6 }}>
                  <CopyMono value={iv.url} />
                  <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                    <span style={{ color: 'var(--text-muted)' }}>{iv.usedCount}/{iv.maxUses}</span>
                    <button className="btn btn-ghost btn-sm" style={{ color: 'var(--danger)' }} onClick={async () => { await api(`/api/admin/invites/${iv.id}`, { method: 'DELETE' }); load(); }}>删</button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {showCreate && (
        <Modal
          title="创建新用户"
          onClose={() => setShowCreate(false)}
          footer={
            <>
              <button className="btn" onClick={() => setShowCreate(false)}>取消</button>
              <button className="btn btn-primary" onClick={createUser}>创建</button>
            </>
          }
        >
          <form onSubmit={createUser}>
            <div className="field"><label>用户名 *</label><input className="input" required value={nu.username} onChange={(e) => setNu({ ...nu, username: e.target.value })} /></div>
            <div className="field"><label>显示名称</label><input className="input" value={nu.name} onChange={(e) => setNu({ ...nu, name: e.target.value })} /></div>
            <div className="field"><label>邮箱 *</label><input className="input" type="email" required value={nu.email} onChange={(e) => setNu({ ...nu, email: e.target.value })} /></div>
            <div className="field"><label>初始密码（至少 6 位）*</label><input className="input" type="password" required minLength={6} value={nu.password} onChange={(e) => setNu({ ...nu, password: e.target.value })} /></div>
            <div className="field">
              <label>用户角色</label>
              <select className="select" value={nu.role} onChange={(e) => setNu({ ...nu, role: e.target.value })}>
                <option value="USER">普通用户</option>
                <option value="READ_ONLY">只读用户</option>
                {isSuper && <option value="ADMIN">管理员（仅超级管理员可授予）</option>}
              </select>
            </div>
          </form>
        </Modal>
      )}

      {showTransfer && (
        <Modal
          title="转让唯一超级管理员所有权"
          onClose={() => setShowTransfer(false)}
          footer={
            <>
              <button className="btn" onClick={() => setShowTransfer(false)}>取消</button>
              <button className="btn btn-danger" onClick={doTransferSuper}>确认转让</button>
            </>
          }
        >
          <form onSubmit={doTransferSuper}>
            <div className="alert alert-warn">
              <Crown size={16} style={{ flexShrink: 0 }} />
              <span>系统严格保证唯一超级管理员。转让后目标用户将获得最高权限，您的账号将自动变为普通管理员。</span>
            </div>
            <div className="field">
              <label>选择接收用户</label>
              <select className="select" required value={transferTarget} onChange={(e) => setTransferTarget(e.target.value)}>
                <option value="">请选择活跃用户...</option>
                {users.filter((u) => u.id !== currentUser.id && u.isActive).map((u) => (
                  <option key={u.id} value={u.id}>{u.name} (@{u.username}) - {u.role}</option>
                ))}
              </select>
            </div>
            <div className="field">
              <label>验证当前超级管理员密码 *</label>
              <input className="input" type="password" required value={transferPass} onChange={(e) => setTransferPass(e.target.value)} />
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
}

// ===== Tab 2: Controller Configuration & Unlinked Network Adoption =====
function AdminControllerTab({ isSuper }: { isSuper: boolean }) {
  const { push } = useToast();
  const [url, setUrl] = useState('http://127.0.0.1:9993');
  const [secret, setSecret] = useState('');
  const [hasSecret, setHasSecret] = useState(false);
  const [ztHome, setZtHome] = useState('/var/lib/zerotier-one');
  const [health, setHealth] = useState<ControllerHealth | null>(null);
  const [unlinked, setUnlinked] = useState<{ nwid: string; name: string; private: boolean }[]>([]);

  const load = useCallback(async () => {
    try {
      const res = await api<{ localControllerUrl: string; hasSecret: boolean; ztHomeDir: string; health: ControllerHealth }>('/api/admin/controller');
      setUrl(res.localControllerUrl);
      setHasSecret(res.hasSecret);
      setZtHome(res.ztHomeDir);
      setHealth(res.health);
    } catch (e) {
      push((e as Error).message, 'err');
    }
    try {
      const uRes = await api<{ networks: typeof unlinked }>('/api/admin/controller/unlinked');
      setUnlinked(uRes.networks || []);
    } catch { /* controller may be unreachable */ }
  }, [push]);

  useEffect(() => { load(); }, [load]);

  const save = async (autoRead = false) => {
    try {
      const res = await api<{ health: ControllerHealth }>('/api/admin/controller', {
        method: 'PUT',
        body: { localControllerUrl: url, localControllerSecret: secret, ztHomeDir: ztHome, autoReadSecret: autoRead },
      });
      setHealth(res.health);
      setSecret('');
      push('控制器连接配置已更新并测试', 'ok');
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const adopt = async (nwid: string) => {
    try {
      await api('/api/admin/controller/adopt', { method: 'POST', body: { nwid } });
      push(`已接管网络 ${nwid}`, 'ok');
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="card">
        <div className="card-header">
          <h2 className="card-title"><Server size={15} /> ZeroTierOne 控制器连接</h2>
          <button className="btn btn-sm" onClick={async () => { const r = await api<{ health: ControllerHealth }>('/api/admin/controller/test', { method: 'POST' }); setHealth(r.health); push('已刷新控制器状态', 'ok'); }}>
            <RefreshCw size={13} /> 立即检测
          </button>
        </div>
        <div className="card-body">
          {health && (
            <div className={`alert ${health.reachable ? 'alert-ok' : 'alert-danger'}`}>
              <div>
                <strong>{health.reachable ? `已连接控制器 ${health.address}（ZeroTier ${health.version}）` : '控制器连接失败'}</strong>
                <div style={{ fontSize: 12, marginTop: 3 }}>
                  {health.reachable
                    ? `Peer 总数：${health.peerCount} · 心跳采集模式：${health.telemetryExtended ? '扩展心跳精确模式（直连与中继均按网络精确计时）' : '标准 ZeroTierOne 精确状态机（支持可选 patches/zerotier-one-telemetry.patch 升级中继按网络精确计时）'}`
                    : health.lastError}
                </div>
              </div>
            </div>
          )}

          <div className="form-grid">
            <div className="field">
              <label>控制器 HTTP 地址</label>
              <input className="input mono" disabled={!isSuper} value={url} onChange={(e) => setUrl(e.target.value)} />
            </div>
            <div className="field">
              <label>ZeroTier 工作目录</label>
              <input className="input mono" disabled={!isSuper} value={ztHome} onChange={(e) => setZtHome(e.target.value)} />
            </div>
            <div className="field">
              <label>Auth Token（{hasSecret ? '已配置，留空保持不变' : '未配置'}）</label>
              <input className="input mono" type="password" disabled={!isSuper} placeholder="输入 authtoken.secret 内容" value={secret} onChange={(e) => setSecret(e.target.value)} />
            </div>
          </div>

          {isSuper && (
            <div className="toolbar-group">
              <button className="btn btn-primary btn-sm" onClick={() => save(false)}>保存配置</button>
              <button className="btn btn-sm" onClick={() => save(true)}>从本地目录自动读取 authtoken.secret</button>
            </div>
          )}
        </div>
      </div>

      {/* Unlinked controller networks */}
      <div className="card">
        <div className="card-header"><h2 className="card-title">未归属网络接管 ({unlinked.length})</h2></div>
        <div className="table-wrap">
          {unlinked.length === 0 ? (
            <div className="empty-state">控制器中的所有网络均已纳入 ZTONET 管理。</div>
          ) : (
            <table className="table">
              <thead><tr><th>Network ID</th><th>控制器内名称</th><th>类型</th><th style={{ textAlign: 'right' }}>操作</th></tr></thead>
              <tbody>
                {unlinked.map((n) => (
                  <tr key={n.nwid}>
                    <td><CopyMono value={n.nwid} /></td>
                    <td>{n.name || '未命名'}</td>
                    <td>{n.private ? '私有' : '公开'}</td>
                    <td style={{ textAlign: 'right' }}>
                      <button className="btn btn-primary btn-sm" onClick={() => adopt(n.nwid)}>一键接管</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}

// ===== Tab 3: Custom Planet / Moon Builder (Pure-Go mkworld) =====
function AdminPlanetTab({ isSuper }: { isSuper: boolean }) {
  const { push } = useToast();
  const [localId, setLocalId] = useState('');
  const [hasBackup, setHasBackup] = useState(false);
  const [configs, setConfigs] = useState<{ id: number; worldType: string; worldId: number; worldIdHex: string; name: string; isActive: boolean; roots: { identity: string; endpoints: string[] }[]; createdAt: string }[]>([]);

  const [worldType, setWorldType] = useState<'PLANET' | 'MOON'>('PLANET');
  const [wName, setWName] = useState('');
  const [roots, setRoots] = useState<{ identity: string; endpointsText: string; comments: string }[]>([
    { identity: '', endpointsText: '', comments: '主根服务器' },
  ]);

  const load = useCallback(async () => {
    try {
      const res = await api<{ localIdentity: string; hasBackup: boolean; configs: typeof configs }>('/api/admin/planet');
      setLocalId(res.localIdentity || '');
      setHasBackup(res.hasBackup);
      setConfigs(res.configs || []);
      if (res.localIdentity) {
        setRoots((prev) => (prev.length === 1 && !prev[0].identity ? [{ ...prev[0], identity: res.localIdentity }] : prev));
      }
    } catch (e) {
      push((e as Error).message, 'err');
    }
  }, [push]);

  useEffect(() => { load(); }, [load]);

  const buildWorld = async (e: React.FormEvent) => {
    e.preventDefault();
    const parsedRoots = roots.map((r) => ({
      identity: r.identity.trim(),
      endpoints: r.endpointsText.split(/[\n,; ]+/).map((s) => s.trim()).filter(Boolean),
      comments: r.comments.trim(),
    }));
    try {
      await api('/api/admin/planet/build', {
        method: 'POST',
        body: { worldType, name: wName, roots: parsedRoots },
      });
      push(`${worldType === 'PLANET' ? '自定义 Planet' : 'Moon'} 二进制生成成功！`, 'ok');
      setWName('');
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const applyWorld = async (id: number, wtype: string) => {
    if (!window.confirm(`确定将此 ${wtype} 写入本地 ZeroTier 目录？（首次覆盖 planet 会自动备份原文件）`)) return;
    try {
      const res = await api<{ message: string }>(`/api/admin/planet/${id}/apply`, { method: 'POST' });
      push(res.message, 'ok');
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const resetPlanet = async () => {
    if (!window.confirm('确定从备份恢复原始 planet 文件？')) return;
    try {
      const res = await api<{ message: string }>('/api/admin/planet/reset', { method: 'POST' });
      push(res.message, 'ok');
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="card">
        <div className="card-header">
          <h2 className="card-title"><Globe size={15} /> 在线构建自定义 Planet / Moon（内置纯 Go 签名器）</h2>
          {isSuper && hasBackup && (
            <button className="btn btn-sm" onClick={resetPlanet}>恢复原始 Planet 备份</button>
          )}
        </div>
        <div className="card-body">
          {localId && (
            <div className="alert alert-info" style={{ flexDirection: 'column', gap: 4 }}>
              <strong>本机控制器 identity.public：</strong>
              <span className="mono" style={{ fontSize: 11.5, wordBreak: 'break-all' }}>{localId}</span>
            </div>
          )}

          {isSuper ? (
            <form onSubmit={buildWorld}>
              <div className="form-grid">
                <div className="field">
                  <label>构建类型</label>
                  <select className="select" value={worldType} onChange={(e) => setWorldType(e.target.value as 'PLANET' | 'MOON')}>
                    <option value="PLANET">自定义 Planet（完全私有根服务器）</option>
                    <option value="MOON">自定义 Moon（私有卫星节点 .moon）</option>
                  </select>
                </div>
                <div className="field">
                  <label>配置名称</label>
                  <input className="input" value={wName} onChange={(e) => setWName(e.target.value)} placeholder="例如：JVN 生产根节点" />
                </div>
              </div>

              {roots.map((r, idx) => (
                <div key={idx} style={{ padding: 12, background: 'var(--bg-subtle)', borderRadius: 8, marginBottom: 10 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 8 }}>
                    <strong>根服务器 #{idx + 1}</strong>
                    {roots.length > 1 && (
                      <button type="button" className="btn btn-ghost btn-sm" style={{ color: 'var(--danger)' }} onClick={() => setRoots(roots.filter((_, i) => i !== idx))}>移除</button>
                    )}
                  </div>
                  <div className="field">
                    <label>节点公钥 (identity.public) *</label>
                    <input className="input mono" required value={r.identity} onChange={(e) => setRoots(roots.map((x, i) => i === idx ? { ...x, identity: e.target.value } : x))} placeholder="节点ID:0:128位公钥十六进制" />
                  </div>
                  <div className="field" style={{ marginBottom: 0 }}>
                    <label>公网 UDP 端点（格式 IP/端口，每行一个，支持 IPv4 与 IPv6）*</label>
                    <textarea className="textarea mono" style={{ minHeight: 58 }} required value={r.endpointsText} onChange={(e) => setRoots(roots.map((x, i) => i === idx ? { ...x, endpointsText: e.target.value } : x))} placeholder={'1.2.3.4/9993\n2402:4e00::1/9993'} />
                  </div>
                </div>
              ))}

              <div className="toolbar-group">
                {roots.length < 4 && (
                  <button type="button" className="btn btn-sm" onClick={() => setRoots([...roots, { identity: '', endpointsText: '', comments: '' }])}>
                    <Plus size={13} /> 添加备用根服务器
                  </button>
                )}
                <button type="submit" className="btn btn-primary btn-sm">生成并签名二进制文件</button>
              </div>
            </form>
          ) : (
            <div className="alert alert-warn">构建与应用自定义 Planet/Moon 仅限唯一超级管理员操作。</div>
          )}
        </div>
      </div>

      <div className="card">
        <div className="card-header"><h2 className="card-title">已生成的 Planet / Moon 历史版本</h2></div>
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>名称</th><th>类型</th><th>World ID</th><th>根端点</th><th>创建时间</th><th style={{ textAlign: 'right' }}>操作</th></tr></thead>
            <tbody>
              {configs.length === 0 ? (
                <tr><td colSpan={6} style={{ textAlign: 'center', color: 'var(--text-muted)' }}>暂未生成记录</td></tr>
              ) : configs.map((c) => (
                <tr key={c.id}>
                  <td><strong>{c.name}</strong> {c.isActive && <span className="badge badge-ok">当前已应用</span>}</td>
                  <td><span className="badge badge-info">{c.worldType}</span></td>
                  <td className="mono" style={{ fontSize: 12 }}>{c.worldType === 'MOON' ? c.worldIdHex : c.worldId}</td>
                  <td className="mono" style={{ fontSize: 11.5 }}>{c.roots?.flatMap((r) => r.endpoints).join(', ')}</td>
                  <td className="mono" style={{ fontSize: 12 }}>{formatTimestamp(c.createdAt)}</td>
                  <td style={{ textAlign: 'right' }}>
                    <div style={{ display: 'inline-flex', gap: 6 }}>
                      <a className="btn btn-sm" href={`/api/admin/planet/${c.id}/download`} style={{ textDecoration: 'none' }}>
                        <Download size={13} /> 下载
                      </a>
                      {isSuper && (
                        <button className="btn btn-primary btn-sm" onClick={() => applyWorld(c.id, c.worldType)}>应用到本机</button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

// ===== Tab 4: Status Events & Audit Logs =====
function AdminLogsTab({ isSuper }: { isSuper: boolean }) {
  const { push } = useToast();
  const [sub, setSub] = useState<'status' | 'audit'>('status');
  const [events, setEvents] = useState<{ id: number; nwid: string; networkName: string; nodeId: string; memberName: string; fromStatus: ConnectionStatus; toStatus: ConnectionStatus; physicalAddress: string; latency: number; createdAt: string }[]>([]);
  const [audits, setAudits] = useState<{ id: number; actorName: string; action: string; target: string; ipAddress: string; createdAt: string }[]>([]);

  const load = useCallback(async () => {
    const [eRes, aRes] = await Promise.all([
      api<{ events: typeof events }>('/api/admin/status-events?limit=150'),
      api<{ logs: typeof audits }>('/api/admin/audit-logs?limit=150'),
    ]);
    setEvents(eRes.events || []);
    setAudits(aRes.logs || []);
  }, []);

  useEffect(() => { load(); }, [load]);

  return (
    <div>
      <div className="toolbar">
        <div className="segmented">
          <button className={sub === 'status' ? 'active' : ''} onClick={() => setSub('status')}>设备上下线历史 ({events.length})</button>
          <button className={sub === 'audit' ? 'active' : ''} onClick={() => setSub('audit')}>系统操作审计 ({audits.length})</button>
        </div>
        <div className="toolbar-group">
          <button className="btn btn-sm" onClick={load}><RefreshCw size={13} /> 刷新</button>
          {sub === 'status' && isSuper && (
            <button className="btn btn-danger btn-sm" onClick={async () => { if (!window.confirm('清空全部设备状态历史记录？')) return; await api('/api/admin/status-events', { method: 'DELETE' }); push('已清空', 'ok'); load(); }}>
              清空历史
            </button>
          )}
        </div>
      </div>

      <div className="card">
        <div className="table-wrap">
          {sub === 'status' ? (
            <table className="table">
              <thead><tr><th>时间</th><th>网络</th><th>设备</th><th>状态变化</th><th>物理地址</th><th>延迟</th></tr></thead>
              <tbody>
                {events.length === 0 ? (
                  <tr><td colSpan={6} style={{ textAlign: 'center', color: 'var(--text-muted)' }}>暂无记录</td></tr>
                ) : events.map((ev) => (
                  <tr key={ev.id}>
                    <td className="mono" style={{ fontSize: 12 }}>{formatTimestamp(ev.createdAt)}</td>
                    <td>{ev.networkName || ev.nwid}</td>
                    <td><strong>{ev.memberName || ev.nodeId}</strong> <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{ev.nodeId}</span></td>
                    <td>
                      <span className={`badge ${STATUS_LABELS[ev.fromStatus]?.cls || 'badge-off'}`}>{STATUS_LABELS[ev.fromStatus]?.label || ev.fromStatus}</span>
                      {' → '}
                      <span className={`badge ${STATUS_LABELS[ev.toStatus]?.cls || 'badge-off'}`}>{STATUS_LABELS[ev.toStatus]?.label || ev.toStatus}</span>
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>{ev.physicalAddress || '—'}</td>
                    <td className="mono" style={{ fontSize: 12 }}>{ev.latency >= 0 ? `${ev.latency} ms` : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <table className="table">
              <thead><tr><th>时间</th><th>操作人</th><th>动作</th><th>对象</th><th>来源 IP</th></tr></thead>
              <tbody>
                {audits.map((a) => (
                  <tr key={a.id}>
                    <td className="mono" style={{ fontSize: 12 }}>{formatTimestamp(a.createdAt)}</td>
                    <td style={{ fontWeight: 600 }}>{a.actorName}</td>
                    <td><span className="badge badge-off">{a.action}</span></td>
                    <td className="mono" style={{ fontSize: 12 }}>{a.target}</td>
                    <td className="mono" style={{ fontSize: 12 }}>{a.ipAddress}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}

// ===== Tab 5: Global Settings, SMTP Mail & OIDC SSO =====
function AdminSystemTab({ isSuper, onSettingsSaved }: { isSuper: boolean; onSettingsSaved: () => void }) {
  const { push } = useToast();
  const [cfg, setCfg] = useState<Record<string, any>>({});
  const [smtpPass, setSmtpPass] = useState('');
  const [testTo, setTestTo] = useState('');
  const [oidc, setOidc] = useState<Record<string, any>>({});
  const [oidcSecret, setOidcSecret] = useState('');

  useEffect(() => {
    api<Record<string, any>>('/api/admin/settings').then(setCfg).catch(() => {});
    if (isSuper) {
      api<Record<string, any>>('/api/admin/oidc').then(setOidc).catch(() => {});
    }
  }, [isSuper]);

  const saveGlobal = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await api<{ siteName?: string }>('/api/admin/settings', { method: 'PUT', body: cfg });
      if (res.siteName) {
        setCfg((prev) => ({ ...prev, siteName: res.siteName }));
      }
      onSettingsSaved();
      push('系统全局设置已保存并立即生效', 'ok');
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const saveMail = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api('/api/admin/mail', {
        method: 'PUT',
        body: {
          smtpHost: cfg.smtpHost, smtpPort: cfg.smtpPort, smtpEncryption: cfg.smtpEncryption,
          smtpUseAuth: cfg.smtpUseAuth, smtpUsername: cfg.smtpUsername, smtpPassword: smtpPass,
          smtpFromEmail: cfg.smtpFromEmail, smtpFromName: cfg.smtpFromName,
        },
      });
      setSmtpPass('');
      push('SMTP 邮件配置已保存', 'ok');
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const sendTest = async () => {
    try {
      const r = await api<{ message: string }>('/api/admin/mail/test', { method: 'POST', body: { to: testTo } });
      push(r.message, 'ok');
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const saveOIDC = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api('/api/admin/oidc', { method: 'PUT', body: { ...oidc, clientSecret: oidcSecret } });
      setOidcSecret('');
      push('OIDC / SSO 配置已保存', 'ok');
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {/* Global Options */}
      <div className="card">
        <div className="card-header"><h2 className="card-title"><Settings size={15} /> 平台与采集参数</h2></div>
        <div className="card-body">
          <form onSubmit={saveGlobal}>
            <div className="form-grid">
              <div className="field">
                <label>网站 / 平台名称（显示于左上角与浏览器标题）</label>
                <input
                  className="input"
                  disabled={!isSuper}
                  placeholder="ZTONET"
                  value={cfg.siteName || ''}
                  onChange={(e) => setCfg({ ...cfg, siteName: e.target.value })}
                />
                <div className="field-hint">仅超级管理员可修改，留空保存将恢复默认名称 ZTONET</div>
              </div>
              <div className="field"><label>后台状态轮询间隔（秒，建议 10-15）</label><input className="input mono" type="number" min={5} max={120} disabled={!isSuper} value={cfg.memberStatusLogSampleInterval || 15} onChange={(e) => setCfg({ ...cfg, memberStatusLogSampleInterval: Number(e.target.value) })} /></div>
              <div className="field"><label>上下线日志保留天数</label><input className="input mono" type="number" min={1} disabled={!isSuper} value={cfg.memberStatusLogRetentionDays || 30} onChange={(e) => setCfg({ ...cfg, memberStatusLogRetentionDays: Number(e.target.value) })} /></div>
              <div className="field"><label>审计日志保留天数</label><input className="input mono" type="number" min={1} disabled={!isSuper} value={cfg.activityLogRetentionDays || 90} onChange={(e) => setCfg({ ...cfg, activityLogRetentionDays: Number(e.target.value) })} /></div>
            </div>
            <div style={{ display: 'flex', gap: 18, flexWrap: 'wrap', marginBottom: 14 }}>
              <label className="checkbox-row"><input type="checkbox" disabled={!isSuper} checked={!!cfg.enableRegistration} onChange={(e) => setCfg({ ...cfg, enableRegistration: e.target.checked })} /><span>允许公开注册</span></label>
              <label className="checkbox-row"><input type="checkbox" disabled={!isSuper} checked={!!cfg.enablePersonalNetworks} onChange={(e) => setCfg({ ...cfg, enablePersonalNetworks: e.target.checked })} /><span>允许普通用户创建个人网络</span></label>
              <label className="checkbox-row"><input type="checkbox" disabled={!isSuper} checked={!!cfg.memberStatusLogEnabled} onChange={(e) => setCfg({ ...cfg, memberStatusLogEnabled: e.target.checked })} /><span>记录设备上下线历史</span></label>
              <label className="checkbox-row"><input type="checkbox" disabled={!isSuper} checked={!!cfg.memberStatusLogConnectionChanges} onChange={(e) => setCfg({ ...cfg, memberStatusLogConnectionChanges: e.target.checked })} /><span>同时记录直连 ⇄ 中继切换</span></label>
              <label className="checkbox-row"><input type="checkbox" disabled={!isSuper} checked={!!cfg.notifyNewMember} onChange={(e) => setCfg({ ...cfg, notifyNewMember: e.target.checked })} /><span>新设备加入时邮件通知网络所有者</span></label>
            </div>
            {isSuper && <button className="btn btn-primary btn-sm" type="submit">保存全局设置</button>}
          </form>
        </div>
      </div>

      {/* SMTP */}
      <div className="card">
        <div className="card-header"><h2 className="card-title"><Mail size={15} /> SMTP 邮件服务配置</h2></div>
        <div className="card-body">
          <form onSubmit={saveMail}>
            <div className="form-grid">
              <div className="field"><label>SMTP 主机</label><input className="input mono" placeholder="smtp.example.com" value={cfg.smtpHost || ''} onChange={(e) => setCfg({ ...cfg, smtpHost: e.target.value })} /></div>
              <div className="field"><label>端口</label><input className="input mono" value={cfg.smtpPort || '587'} onChange={(e) => setCfg({ ...cfg, smtpPort: e.target.value })} /></div>
              <div className="field">
                <label>加密方式</label>
                <select className="select" value={cfg.smtpEncryption || 'STARTTLS'} onChange={(e) => setCfg({ ...cfg, smtpEncryption: e.target.value })}>
                  <option value="STARTTLS">STARTTLS (587)</option>
                  <option value="SSL">SSL/TLS (465)</option>
                  <option value="NONE">无加密 (25)</option>
                </select>
              </div>
              <div className="field"><label>发件人邮箱</label><input className="input" value={cfg.smtpFromEmail || ''} onChange={(e) => setCfg({ ...cfg, smtpFromEmail: e.target.value })} /></div>
              <div className="field"><label>SMTP 用户名</label><input className="input" value={cfg.smtpUsername || ''} onChange={(e) => setCfg({ ...cfg, smtpUsername: e.target.value })} /></div>
              <div className="field"><label>SMTP 密码（{cfg.hasSmtpPassword ? '已保存，留空不变' : '未设置'}）</label><input className="input" type="password" value={smtpPass} onChange={(e) => setSmtpPass(e.target.value)} /></div>
            </div>
            <div className="toolbar" style={{ marginBottom: 0 }}>
              <button className="btn btn-primary btn-sm" type="submit">保存邮件配置</button>
              <div className="toolbar-group">
                <input className="input input-sm" style={{ width: 220 }} placeholder="测试收件人邮箱" value={testTo} onChange={(e) => setTestTo(e.target.value)} />
                <button className="btn btn-sm" type="button" onClick={sendTest}>发送测试邮件</button>
              </div>
            </div>
          </form>
        </div>
      </div>

      {/* OIDC / SSO (SuperAdmin Only) */}
      {isSuper && (
        <div className="card">
          <div className="card-header"><h2 className="card-title">OIDC / SSO 单点登录（仅超级管理员）</h2></div>
          <div className="card-body">
            <form onSubmit={saveOIDC}>
              <div style={{ marginBottom: 12 }}>
                <label className="checkbox-row">
                  <input type="checkbox" checked={!!oidc.enabled} onChange={(e) => setOidc({ ...oidc, enabled: e.target.checked })} />
                  <span>启用 OIDC 单点登录（兼容 Authelia / Authentik / Keycloak / Casdoor / GitLab 等）</span>
                </label>
              </div>
              <div className="form-grid">
                <div className="field"><label>按钮显示名称</label><input className="input" value={oidc.providerName || ''} onChange={(e) => setOidc({ ...oidc, providerName: e.target.value })} /></div>
                <div className="field"><label>Issuer URL（支持 .well-known 自动发现）</label><input className="input mono" placeholder="https://auth.example.com" value={oidc.issuerUrl || ''} onChange={(e) => setOidc({ ...oidc, issuerUrl: e.target.value })} /></div>
                <div className="field"><label>Client ID</label><input className="input mono" value={oidc.clientId || ''} onChange={(e) => setOidc({ ...oidc, clientId: e.target.value })} /></div>
                <div className="field"><label>Client Secret（{oidc.hasClientSecret ? '已保存' : '未设置'}）</label><input className="input" type="password" value={oidcSecret} onChange={(e) => setOidcSecret(e.target.value)} /></div>
                <div className="field">
                  <label>回调地址 (Redirect URI)</label>
                  <input className="input mono" placeholder={oidc.defaultCallback} value={oidc.redirectUrl || ''} onChange={(e) => setOidc({ ...oidc, redirectUrl: e.target.value })} />
                  <div className="field-hint">默认回调：{oidc.defaultCallback}</div>
                </div>
                <div className="field"><label>Scopes</label><input className="input mono" value={oidc.scopes || 'openid profile email'} onChange={(e) => setOidc({ ...oidc, scopes: e.target.value })} /></div>
              </div>
              <div style={{ marginBottom: 12 }}>
                <label className="checkbox-row">
                  <input type="checkbox" checked={!!oidc.autoRegister} onChange={(e) => setOidc({ ...oidc, autoRegister: e.target.checked })} />
                  <span>首次 SSO 登录时自动注册普通用户账号</span>
                </label>
              </div>
              <button className="btn btn-primary btn-sm" type="submit">保存 SSO 配置</button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

// ===== Tab 6: Backup & Restore + ZTNET PostgreSQL Migration =====
function AdminBackupTab({ isSuper }: { isSuper: boolean }) {
  const { push } = useToast();
  const [backups, setBackups] = useState<{ filename: string; size: number; createdAt: string }[]>([]);
  const [incCtrl, setIncCtrl] = useState(true);
  const [pgDSN, setPgDSN] = useState('');
  const [preview, setPreview] = useState<Record<string, any> | null>(null);
  const [migrating, setMigrating] = useState(false);

  const load = useCallback(async () => {
    try {
      const r = await api<{ backups: typeof backups }>('/api/admin/backups');
      setBackups(r.backups || []);
    } catch { /* ignore */ }
  }, []);

  useEffect(() => { load(); }, [load]);

  const createBackup = async () => {
    try {
      await api('/api/admin/backups', { method: 'POST', body: { includeController: incCtrl } });
      push('备份创建成功', 'ok');
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const restoreByName = async (filename: string) => {
    if (!window.confirm(`确定从 ${filename} 恢复数据库？系统会自动先备份当前数据，重启服务后生效。`)) return;
    try {
      const r = await api<{ message: string }>('/api/admin/backups/restore', { method: 'POST', body: { filename } });
      push(r.message, 'ok');
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const uploadRestore = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const fd = new FormData();
    fd.append('file', file);
    try {
      const r = await api<{ message: string }>('/api/admin/backups/restore', { method: 'POST', body: fd, isFormData: true });
      push(r.message, 'ok');
      load();
    } catch (err) {
      push((err as Error).message, 'err');
    }
  };

  const doPreview = async () => {
    setMigrating(true);
    try {
      const r = await api<{ preview: Record<string, any> }>('/api/admin/migrate/ztnet/preview', { method: 'POST', body: { dsn: pgDSN } });
      setPreview(r.preview);
      push('连接 ztnet 数据库成功，请核对预览数量', 'ok');
    } catch (e) {
      push((e as Error).message, 'err');
    } finally {
      setMigrating(false);
    }
  };

  const doImport = async () => {
    if (!window.confirm('确认从 ztnet PostgreSQL 导入用户、组织、网络、成员名称/备注/标签及路由信息？（操作幂等，保留原用户 bcrypt 密码）')) return;
    setMigrating(true);
    try {
      const r = await api<{ report: Record<string, any> }>('/api/admin/migrate/ztnet/import', { method: 'POST', body: { dsn: pgDSN } });
      setPreview(r.report);
      push(`导入完成！用户 ${r.report.users}、网络 ${r.report.networks}、成员 ${r.report.members}`, 'ok');
    } catch (e) {
      push((e as Error).message, 'err');
    } finally {
      setMigrating(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="card">
        <div className="card-header">
          <h2 className="card-title"><HardDrive size={15} /> 一键备份与恢复</h2>
          <div className="toolbar-group">
            <label className="checkbox-row" style={{ fontSize: 12.5 }}>
              <input type="checkbox" checked={incCtrl} onChange={(e) => setIncCtrl(e.target.checked)} />
              <span>同时打包 controller.d</span>
            </label>
            <button className="btn btn-primary btn-sm" onClick={createBackup}>立即创建备份</button>
            {isSuper && (
              <label className="btn btn-sm" style={{ cursor: 'pointer' }}>
                <Upload size={13} /> 上传恢复
                <input type="file" accept=".tar.gz" style={{ display: 'none' }} onChange={uploadRestore} />
              </label>
            )}
          </div>
        </div>
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>备份文件名</th><th>大小</th><th>创建时间</th><th style={{ textAlign: 'right' }}>操作</th></tr></thead>
            <tbody>
              {backups.length === 0 ? (
                <tr><td colSpan={4} style={{ textAlign: 'center', color: 'var(--text-muted)' }}>暂无备份文件</td></tr>
              ) : backups.map((b) => (
                <tr key={b.filename}>
                  <td className="mono">{b.filename}</td>
                  <td className="mono">{formatBytes(b.size)}</td>
                  <td className="mono" style={{ fontSize: 12 }}>{formatTimestamp(b.createdAt)}</td>
                  <td style={{ textAlign: 'right' }}>
                    <div style={{ display: 'inline-flex', gap: 6 }}>
                      <a className="btn btn-sm" href={`/api/admin/backups/${encodeURIComponent(b.filename)}`} style={{ textDecoration: 'none' }}>
                        <Download size={13} /> 下载
                      </a>
                      {isSuper && (
                        <>
                          <button className="btn btn-sm" onClick={() => restoreByName(b.filename)}>恢复</button>
                          <button className="btn btn-ghost btn-icon" style={{ color: 'var(--danger)' }} onClick={async () => { await api(`/api/admin/backups/${encodeURIComponent(b.filename)}`, { method: 'DELETE' }); load(); }}>
                            <Trash2 size={14} />
                          </button>
                        </>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {isSuper && (
        <div className="card">
          <div className="card-header"><h2 className="card-title"><Database size={15} /> 从现有 ZTNET (PostgreSQL) 无缝迁移</h2></div>
          <div className="card-body">
            <p style={{ marginTop: 0, fontSize: 13, color: 'var(--text-secondary)' }}>
              直接读取现有 <code>ztnet</code> 的 PostgreSQL 数据库，无缝导入用户（完整保留原 bcrypt 登录密码，无需重置）、用户组、组织、网络、流量规则、路由备注、成员名称/描述/私密备注及自定义标签。亦可直接在终端运行 <code className="mono">ztonet migrate-ztnet --dsn ...</code>。
            </p>
            <div className="field">
              <label>ZTNET PostgreSQL 连接串 (DSN)</label>
              <input
                className="input mono"
                placeholder="postgres://postgres:password@127.0.0.1:5432/ztnet?sslmode=disable"
                value={pgDSN}
                onChange={(e) => setPgDSN(e.target.value)}
              />
            </div>
            <div className="toolbar-group">
              <button className="btn btn-sm" disabled={migrating || !pgDSN} onClick={doPreview}>测试连接并预览数量</button>
              <button className="btn btn-primary btn-sm" disabled={migrating || !pgDSN} onClick={doImport}>开始导入数据</button>
            </div>
            {preview && (
              <div className="alert alert-ok" style={{ marginTop: 14, flexDirection: 'column', gap: 4 }}>
                <strong>数据统计：</strong>
                <span>用户 {preview.users} · 用户组 {preview.userGroups} · 组织 {preview.organizations} · 网络 {preview.networks} · 成员 {preview.members} · 路由备注 {preview.routes} · 标签 {preview.notations} · Webhook {preview.webhooks}</span>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
