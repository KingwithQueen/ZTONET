// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  ArrowRightLeft,
  Crown,
  Database,
  Download,
  Eye,
  Globe,
  HardDrive,
  Mail,
  Network as NetworkIcon,
  Pencil,
  Plus,
  RefreshCw,
  RotateCcw,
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
  MailTemplateItem,
  NetworkBrief,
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
  const hasGlobalScope = isSuper || user.adminNetworkScope !== 'SELECTED';
  const [tab, setTab] = useState<AdminTab>('users');

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">系统管理控制台</h1>
          <p className="page-desc">
            {isSuper
              ? '您当前为系统唯一超级管理员，拥有全部权限（含管理员任免、管理员管辖网络范围、控制器核心配置、自定义 Planet 与数据恢复）'
              : hasGlobalScope
                ? '您当前为全局管理员，可管理全部虚拟网络、普通用户、配额组、邮件模板、日志与备份（管理员任免及核心系统配置仅限超级管理员）'
                : '您当前为指定网络范围的受限管理员，仅可管辖超级管理员为您分配的虚拟网络以及普通用户与配额组'}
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
      {tab === 'controller' && <AdminControllerTab isSuper={isSuper} hasGlobalScope={hasGlobalScope} />}
      {tab === 'planet' && <AdminPlanetTab isSuper={isSuper} />}
      {tab === 'logs' && <AdminLogsTab isSuper={isSuper} />}
      {tab === 'system' && <AdminSystemTab isSuper={isSuper} hasGlobalScope={hasGlobalScope} onSettingsSaved={onUserRefresh} />}
      {tab === 'backup' && <AdminBackupTab isSuper={isSuper} hasGlobalScope={hasGlobalScope} />}
    </div>
  );
}

interface AdminUserRow {
  id: string;
  username: string;
  name: string;
  email: string;
  role: UserRole;
  adminNetworkScope: 'ALL' | 'SELECTED';
  managedNetworkIds: string[];
  isActive: boolean;
  twoFactorEnabled: boolean;
  userGroupId?: number | null;
  userGroupName: string;
  networkCount: number;
  lastLoginAt: string;
  expiresAt: string;
}

interface AdminGroupRow {
  id: number;
  name: string;
  description: string;
  maxNetworks: number;
  unlimited?: boolean;
  isDefault: boolean;
  userCount: number;
}

// ===== Tab 1: Users, Roles (Unique SuperAdmin -> Admin -> User), Groups & Invites =====
function AdminUsersTab({ currentUser, isSuper, onUserRefresh }: { currentUser: User; isSuper: boolean; onUserRefresh: () => void }) {
  const { push } = useToast();
  const [users, setUsers] = useState<AdminUserRow[]>([]);
  const [groups, setGroups] = useState<AdminGroupRow[]>([]);
  const [invites, setInvites] = useState<{ id: number; email: string; role: string; userGroupName?: string; url: string; usedCount: number; maxUses: number; expiresAt: string }[]>([]);
  const [allNetworks, setAllNetworks] = useState<NetworkBrief[]>([]);

  const [showCreate, setShowCreate] = useState(false);
  const [nu, setNu] = useState<{
    username: string;
    name: string;
    email: string;
    password: string;
    role: UserRole;
    userGroupId: string;
    adminNetworkScope: 'ALL' | 'SELECTED';
    managedNetworkIds: string[];
  }>({
    username: '',
    name: '',
    email: '',
    password: '',
    role: 'USER',
    userGroupId: '',
    adminNetworkScope: 'ALL',
    managedNetworkIds: [],
  });

  // Admin network scope modal (SuperAdmin only)
  const [scopeUser, setScopeUser] = useState<AdminUserRow | null>(null);
  const [scopeMode, setScopeMode] = useState<'ALL' | 'SELECTED'>('ALL');
  const [scopeSelected, setScopeSelected] = useState<string[]>([]);
  const [scopeQuery, setScopeQuery] = useState('');

  // Edit user group modal
  const [editGrp, setEditGrp] = useState<{ id: number; name: string; description: string; maxNetworks: number; isDefault: boolean } | null>(null);

  const [showTransfer, setShowTransfer] = useState(false);
  const [transferTarget, setTransferTarget] = useState('');
  const [transferPass, setTransferPass] = useState('');

  const [grpName, setGrpName] = useState('');
  const [grpMax, setGrpMax] = useState<number>(10);

  const [invEmail, setInvEmail] = useState('');
  const [invRole, setInvRole] = useState('USER');
  const [invGroupId, setInvGroupId] = useState('');
  const [invMax, setInvMax] = useState(1);
  const [invMail, setInvMail] = useState(false);

  const load = useCallback(async () => {
    try {
      const reqs: Promise<any>[] = [
        api<{ users: AdminUserRow[] }>('/api/admin/users'),
        api<{ groups: AdminGroupRow[] }>('/api/admin/groups'),
        api<{ invites: typeof invites }>('/api/admin/invites'),
      ];
      if (isSuper) {
        reqs.push(api<{ networks: NetworkBrief[] }>('/api/admin/networks-summary'));
      }
      const results = await Promise.all(reqs);
      setUsers(results[0].users || []);
      setGroups(results[1].groups || []);
      setInvites(results[2].invites || []);
      if (isSuper && results[3]) {
        setAllNetworks(results[3].networks || []);
      }
    } catch (e) {
      push((e as Error).message, 'err');
    }
  }, [isSuper, push]);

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

  const changeUserGroup = async (id: string, groupIdStr: string) => {
    const gid = groupIdStr ? Number(groupIdStr) : 0;
    try {
      await api(`/api/admin/users/${id}`, { method: 'PUT', body: { userGroupId: gid } });
      push('用户所属配额组已更新', 'ok');
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const openScopeModal = (u: AdminUserRow) => {
    setScopeUser(u);
    setScopeMode(u.adminNetworkScope === 'SELECTED' ? 'SELECTED' : 'ALL');
    setScopeSelected(u.managedNetworkIds || []);
    setScopeQuery('');
  };

  const toggleScopeNet = (nwid: string) => {
    setScopeSelected((prev) => (prev.includes(nwid) ? prev.filter((x) => x !== nwid) : [...prev, nwid]));
  };

  const saveNetworkScope = async () => {
    if (!scopeUser) return;
    try {
      await api(`/api/admin/users/${scopeUser.id}/network-scope`, {
        method: 'PUT',
        body: { scope: scopeMode, networkIds: scopeMode === 'SELECTED' ? scopeSelected : [] },
      });
      push(
        scopeMode === 'ALL'
          ? `已将管理员「${scopeUser.name}」设为管辖全部虚拟网络`
          : `已更新管理员「${scopeUser.name}」的管辖范围（${scopeSelected.length} 个虚拟网络）`,
        'ok',
      );
      setScopeUser(null);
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
      const payload: Record<string, any> = {
        username: nu.username,
        name: nu.name,
        email: nu.email,
        password: nu.password,
        role: nu.role,
      };
      if ((nu.role === 'USER' || nu.role === 'READ_ONLY') && nu.userGroupId) {
        payload.userGroupId = Number(nu.userGroupId);
      }
      if (isSuper && nu.role === 'ADMIN') {
        payload.adminNetworkScope = nu.adminNetworkScope;
        payload.managedNetworkIds = nu.adminNetworkScope === 'SELECTED' ? nu.managedNetworkIds : [];
      }
      await api('/api/admin/users', { method: 'POST', body: payload });
      push('用户创建成功', 'ok');
      setShowCreate(false);
      setNu({ username: '', name: '', email: '', password: '', role: 'USER', userGroupId: '', adminNetworkScope: 'ALL', managedNetworkIds: [] });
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
    const maxVal = Number.isFinite(Number(grpMax)) ? Math.max(0, Math.floor(Number(grpMax))) : 0;
    try {
      await api('/api/admin/groups', { method: 'POST', body: { name: grpName.trim(), maxNetworks: maxVal } });
      setGrpName('');
      push(maxVal === 0 ? '无限制用户组已创建' : '用户组已创建', 'ok');
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const saveEditGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editGrp || !editGrp.name.trim()) return;
    const maxVal = Number.isFinite(Number(editGrp.maxNetworks)) ? Math.max(0, Math.floor(Number(editGrp.maxNetworks))) : 0;
    try {
      await api(`/api/admin/groups/${editGrp.id}`, {
        method: 'PUT',
        body: {
          name: editGrp.name.trim(),
          description: editGrp.description.trim(),
          maxNetworks: maxVal,
          isDefault: editGrp.isDefault,
        },
      });
      push('用户组已更新', 'ok');
      setEditGrp(null);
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
        body: {
          email: invEmail,
          role: invRole,
          userGroupId: invGroupId ? Number(invGroupId) : null,
          maxUses: Number(invMax) || 1,
          expiresDays: 7,
          sendMail: invMail,
        },
      });
      setInvEmail('');
      push('注册邀请链接已生成', 'ok');
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const filteredScopeNetworks = useMemo(() => {
    const q = scopeQuery.trim().toLowerCase();
    if (!q) return allNetworks;
    return allNetworks.filter(
      (n) => n.name.toLowerCase().includes(q) || n.nwid.toLowerCase().includes(q) || n.orgName.toLowerCase().includes(q),
    );
  }, [allNetworks, scopeQuery]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="toolbar">
        <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>
          权限层级：<strong>唯一超级管理员</strong> &gt; <strong>管理员（可限管辖网络）</strong> &gt; <strong>普通用户</strong> &gt; <strong>只读用户</strong>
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
                <th>配额组 / 管辖网络范围</th>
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
                      {u.role === 'SUPER_ADMIN' ? (
                        <span className="badge badge-warn">全部虚拟网络（不受限）</span>
                      ) : u.role === 'ADMIN' ? (
                        <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                          {u.adminNetworkScope === 'SELECTED' ? (
                            <span className="badge badge-warn">指定 {u.managedNetworkIds?.length || 0} 个网络</span>
                          ) : (
                            <span className="badge badge-info">全部虚拟网络</span>
                          )}
                          {isSuper && (
                            <button className="btn btn-ghost btn-sm" style={{ padding: '2px 7px', fontSize: 12 }} onClick={() => openScopeModal(u)}>
                              <NetworkIcon size={12} /> 配置
                            </button>
                          )}
                        </div>
                      ) : canEdit ? (
                        <select
                          className="select input-sm"
                          style={{ maxWidth: 185 }}
                          value={u.userGroupId ?? ''}
                          onChange={(e) => changeUserGroup(u.id, e.target.value)}
                          title="修改用户配额组"
                        >
                          <option value="">未分组（不限）</option>
                          {groups.map((g) => (
                            <option key={g.id} value={g.id}>
                              {g.name}（{g.maxNetworks <= 0 ? '无限制' : `上限 ${g.maxNetworks}`}）
                            </option>
                          ))}
                        </select>
                      ) : (
                        <span style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>{u.userGroupName || '未分组'}</span>
                      )}
                    </td>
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
            <form onSubmit={createGroup} style={{ display: 'flex', gap: 8, marginBottom: 6 }}>
              <input className="input input-sm" placeholder="组名称（如 VIP 无限制组）" value={grpName} onChange={(e) => setGrpName(e.target.value)} />
              <input
                className="input input-sm mono"
                style={{ width: 110 }}
                type="number"
                min={0}
                value={grpMax}
                onChange={(e) => setGrpMax(Number(e.target.value))}
                title="个人网络数量上限，填 0 表示无限制"
                placeholder="0=无限制"
              />
              <button className="btn btn-primary btn-sm" type="submit">添加</button>
            </form>
            <div className="field-hint" style={{ marginBottom: 12 }}>
              个人网络数量上限设为 <code className="mono">0</code> 表示<strong>无限制</strong>（允许该组普通用户创建任意数量个人网络）。
            </div>
            <table className="table">
              <thead><tr><th>组名</th><th>个人网络上限</th><th>人数</th><th style={{ textAlign: 'right' }}>操作</th></tr></thead>
              <tbody>
                {groups.map((g) => (
                  <tr key={g.id}>
                    <td>
                      <strong>{g.name}</strong> {g.isDefault && <span className="badge badge-ok">默认</span>}
                    </td>
                    <td>
                      {g.maxNetworks <= 0 ? (
                        <span className="badge badge-ok">无限制 (0)</span>
                      ) : (
                        <span className="mono">{g.maxNetworks}</span>
                      )}
                    </td>
                    <td>{g.userCount}</td>
                    <td style={{ textAlign: 'right' }}>
                      <div style={{ display: 'inline-flex', gap: 4 }}>
                        <button
                          className="btn btn-ghost btn-sm"
                          onClick={() => setEditGrp({ id: g.id, name: g.name, description: g.description || '', maxNetworks: g.maxNetworks, isDefault: g.isDefault })}
                        >
                          <Pencil size={12} /> 编辑
                        </button>
                        {!g.isDefault && (
                          <button
                            className="btn btn-ghost btn-sm"
                            style={{ color: 'var(--danger)' }}
                            onClick={async () => {
                              try {
                                await api(`/api/admin/groups/${g.id}`, { method: 'DELETE' });
                                push('用户组已删除', 'ok');
                                load();
                              } catch (err) {
                                push((err as Error).message, 'err');
                              }
                            }}
                          >
                            删
                          </button>
                        )}
                      </div>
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
            <form onSubmit={createInvite} style={{ display: 'flex', flexDirection: 'column', gap: 8, marginBottom: 10 }}>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr auto auto', gap: 6 }}>
                <input className="input input-sm" placeholder="限定邮箱（可选）" value={invEmail} onChange={(e) => setInvEmail(e.target.value)} />
                <select className="select input-sm" value={invRole} onChange={(e) => setInvRole(e.target.value)}>
                  <option value="USER">普通用户</option>
                  <option value="READ_ONLY">只读</option>
                </select>
                <input className="input input-sm mono" style={{ width: 64 }} type="number" min={1} value={invMax} onChange={(e) => setInvMax(Number(e.target.value))} title="可用次数" />
              </div>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap' }}>
                <select className="select input-sm" style={{ flex: 1, minWidth: 160 }} value={invGroupId} onChange={(e) => setInvGroupId(e.target.value)}>
                  <option value="">用户组：跟随默认配额组</option>
                  {groups.map((g) => (
                    <option key={g.id} value={g.id}>
                      {g.name}（{g.maxNetworks <= 0 ? '无限制' : `上限 ${g.maxNetworks}`}）
                    </option>
                  ))}
                </select>
                <button className="btn btn-primary btn-sm" type="submit">生成邀请</button>
              </div>
            </form>
            <label className="checkbox-row" style={{ marginBottom: 10, fontSize: 12 }}>
              <input type="checkbox" checked={invMail} onChange={(e) => setInvMail(e.target.checked)} />
              <span>同时发送 SMTP 邮件（需填写邮箱，使用自定义邮件模板）</span>
            </label>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {invites.map((iv) => (
                <div key={iv.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: 12, padding: '5px 8px', background: 'var(--bg-subtle)', borderRadius: 6, gap: 8 }}>
                  <CopyMono value={iv.url} />
                  <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexShrink: 0 }}>
                    {iv.userGroupName && <span className="badge badge-info">{iv.userGroupName}</span>}
                    <span style={{ color: 'var(--text-muted)' }}>{iv.usedCount}/{iv.maxUses}</span>
                    <button className="btn btn-ghost btn-sm" style={{ color: 'var(--danger)' }} onClick={async () => { await api(`/api/admin/invites/${iv.id}`, { method: 'DELETE' }); load(); }}>删</button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Create User Modal */}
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
              <select className="select" value={nu.role} onChange={(e) => setNu({ ...nu, role: e.target.value as UserRole })}>
                <option value="USER">普通用户</option>
                <option value="READ_ONLY">只读用户</option>
                {isSuper && <option value="ADMIN">管理员（仅超级管理员可授予）</option>}
              </select>
            </div>
            {(nu.role === 'USER' || nu.role === 'READ_ONLY') && (
              <div className="field">
                <label>所属用户配额组</label>
                <select className="select" value={nu.userGroupId} onChange={(e) => setNu({ ...nu, userGroupId: e.target.value })}>
                  <option value="">跟随默认用户组</option>
                  {groups.map((g) => (
                    <option key={g.id} value={g.id}>
                      {g.name}（{g.maxNetworks <= 0 ? '个人网络无限制' : `上限 ${g.maxNetworks} 个`}）
                    </option>
                  ))}
                </select>
              </div>
            )}
            {isSuper && nu.role === 'ADMIN' && (
              <div className="field">
                <label>管理员可管辖的虚拟网络范围</label>
                <div style={{ display: 'flex', gap: 14, marginBottom: 8 }}>
                  <label className="checkbox-row">
                    <input type="radio" name="nu_scope" checked={nu.adminNetworkScope === 'ALL'} onChange={() => setNu({ ...nu, adminNetworkScope: 'ALL' })} />
                    <span>全部虚拟网络</span>
                  </label>
                  <label className="checkbox-row">
                    <input type="radio" name="nu_scope" checked={nu.adminNetworkScope === 'SELECTED'} onChange={() => setNu({ ...nu, adminNetworkScope: 'SELECTED' })} />
                    <span>仅指定虚拟网络</span>
                  </label>
                </div>
                {nu.adminNetworkScope === 'SELECTED' && (
                  <div style={{ maxHeight: 180, overflowY: 'auto', border: '1px solid var(--border)', borderRadius: 6, padding: 8, display: 'flex', flexDirection: 'column', gap: 6 }}>
                    {allNetworks.length === 0 ? (
                      <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>当前暂无虚拟网络，可创建后再为其配置范围</div>
                    ) : allNetworks.map((n) => (
                      <label key={n.nwid} className="checkbox-row" style={{ fontSize: 12.5 }}>
                        <input
                          type="checkbox"
                          checked={nu.managedNetworkIds.includes(n.nwid)}
                          onChange={() =>
                            setNu((prev) => ({
                              ...prev,
                              managedNetworkIds: prev.managedNetworkIds.includes(n.nwid)
                                ? prev.managedNetworkIds.filter((x) => x !== n.nwid)
                                : [...prev.managedNetworkIds, n.nwid],
                            }))
                          }
                        />
                        <span><strong>{n.name || '未命名'}</strong> <code className="mono" style={{ fontSize: 11 }}>{n.nwid}</code></span>
                      </label>
                    ))}
                  </div>
                )}
              </div>
            )}
          </form>
        </Modal>
      )}

      {/* Edit User Group Modal */}
      {editGrp && (
        <Modal
          title={`编辑用户配额组 — ${editGrp.name}`}
          onClose={() => setEditGrp(null)}
          footer={
            <>
              <button className="btn" onClick={() => setEditGrp(null)}>取消</button>
              <button className="btn btn-primary" onClick={saveEditGroup}>保存修改</button>
            </>
          }
        >
          <form onSubmit={saveEditGroup}>
            <div className="field">
              <label>用户组名称 *</label>
              <input className="input" required value={editGrp.name} onChange={(e) => setEditGrp({ ...editGrp, name: e.target.value })} />
            </div>
            <div className="field">
              <label>说明</label>
              <input className="input" value={editGrp.description} onChange={(e) => setEditGrp({ ...editGrp, description: e.target.value })} placeholder="可选备注说明" />
            </div>
            <div className="field">
              <label>个人网络数量上限</label>
              <input
                className="input mono"
                type="number"
                min={0}
                value={editGrp.maxNetworks}
                onChange={(e) => setEditGrp({ ...editGrp, maxNetworks: Math.max(0, Number(e.target.value)) })}
              />
              <div className="field-hint">设置为 <code className="mono">0</code> 表示无限制；正整数表示允许每个组内成员最多创建的个人虚拟网络数。</div>
            </div>
            <label className="checkbox-row">
              <input type="checkbox" checked={editGrp.isDefault} onChange={(e) => setEditGrp({ ...editGrp, isDefault: e.target.checked })} />
              <span>设为新注册用户的默认用户组</span>
            </label>
          </form>
        </Modal>
      )}

      {/* Admin Network Scope Modal (SuperAdmin Only) */}
      {scopeUser && (
        <Modal
          title={`配置管理员管辖网络范围 — ${scopeUser.name}`}
          onClose={() => setScopeUser(null)}
          footer={
            <>
              <button className="btn" onClick={() => setScopeUser(null)}>取消</button>
              <button className="btn btn-primary" onClick={saveNetworkScope}>保存管辖范围</button>
            </>
          }
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>
              账号：<strong className="mono">@{scopeUser.username}</strong>（{scopeUser.email}）
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <label className="checkbox-row" style={{ padding: '10px 12px', border: `1px solid ${scopeMode === 'ALL' ? 'var(--accent)' : 'var(--border)'}`, borderRadius: 8, cursor: 'pointer' }}>
                <input type="radio" name="admin_scope" checked={scopeMode === 'ALL'} onChange={() => setScopeMode('ALL')} />
                <div>
                  <div style={{ fontWeight: 600 }}>全部虚拟网络</div>
                  <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>可查看并管理平台内的全部个人网络、组织网络、全库备份与邮件模板。</div>
                </div>
              </label>

              <label className="checkbox-row" style={{ padding: '10px 12px', border: `1px solid ${scopeMode === 'SELECTED' ? 'var(--accent)' : 'var(--border)'}`, borderRadius: 8, cursor: 'pointer' }}>
                <input type="radio" name="admin_scope" checked={scopeMode === 'SELECTED'} onChange={() => setScopeMode('SELECTED')} />
                <div>
                  <div style={{ fontWeight: 600 }}>仅指定的虚拟网络</div>
                  <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>仅可管辖下方勾选的虚拟网络（其本人创建的个人网络或已加入的组织网络仍可访问）；日志与概览也将自动按范围隔离。</div>
                </div>
              </label>
            </div>

            {scopeMode === 'SELECTED' && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                  <input
                    className="input input-sm"
                    placeholder="搜索网络名称、NWID 或组织名..."
                    value={scopeQuery}
                    onChange={(e) => setScopeQuery(e.target.value)}
                  />
                  <button className="btn btn-sm" type="button" onClick={() => setScopeSelected(allNetworks.map((n) => n.nwid))}>全选</button>
                  <button className="btn btn-sm" type="button" onClick={() => setScopeSelected([])}>清空</button>
                </div>

                <div style={{ maxHeight: 260, overflowY: 'auto', border: '1px solid var(--border)', borderRadius: 8, padding: 8, display: 'flex', flexDirection: 'column', gap: 6 }}>
                  {filteredScopeNetworks.length === 0 ? (
                    <div style={{ textAlign: 'center', padding: 16, fontSize: 12.5, color: 'var(--text-muted)' }}>
                      {allNetworks.length === 0 ? '平台尚未创建任何虚拟网络' : '未匹配到符合条件的虚拟网络'}
                    </div>
                  ) : filteredScopeNetworks.map((n) => (
                    <label
                      key={n.nwid}
                      className="checkbox-row"
                      style={{
                        padding: '6px 8px',
                        borderRadius: 6,
                        background: scopeSelected.includes(n.nwid) ? 'var(--bg-subtle)' : 'transparent',
                        justifyContent: 'space-between',
                      }}
                    >
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                        <input
                          type="checkbox"
                          checked={scopeSelected.includes(n.nwid)}
                          onChange={() => toggleScopeNet(n.nwid)}
                        />
                        <span>
                          <strong>{n.name || '未命名网络'}</strong>{' '}
                          <code className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{n.nwid}</code>
                        </span>
                      </span>
                      <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                        {n.orgName ? `组织：${n.orgName}` : n.authorName ? `个人：${n.authorName}` : '未归属'}
                      </span>
                    </label>
                  ))}
                </div>

                <div className="field-hint">
                  已勾选 <strong>{scopeSelected.length}</strong> / {allNetworks.length} 个虚拟网络。
                  {scopeSelected.length === 0 && '（未勾选任何网络时，该管理员无法管辖其他用户的虚拟网络）'}
                </div>
              </div>
            )}
          </div>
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
function AdminControllerTab({ isSuper, hasGlobalScope }: { isSuper: boolean; hasGlobalScope: boolean }) {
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
    if (hasGlobalScope) {
      try {
        const uRes = await api<{ networks: typeof unlinked }>('/api/admin/controller/unlinked');
        setUnlinked(uRes.networks || []);
      } catch { /* controller may be unreachable */ }
    }
  }, [hasGlobalScope, push]);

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
          {!hasGlobalScope ? (
            <div className="empty-state">您当前为指定网络范围的受限管理员，仅超级管理员或全局管理员可接管控制器中未归属的网络。</div>
          ) : unlinked.length === 0 ? (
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

// ===== Tab 5: Global Settings, SMTP Mail, Mail Templates & OIDC SSO =====
function buildClientMailPreview(tpl: MailTemplateItem, siteName: string): { subject: string; html: string } {
  const esc = (s: string) =>
    s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const vars: Record<string, string> = { siteName: siteName || 'ZTONET' };
  for (const v of tpl.variables || []) {
    vars[v.name] = v.name === 'siteName' ? (siteName || 'ZTONET') : v.sample;
  }
  const interp = (src: string, htmlEsc: boolean) => {
    let out = src || '';
    for (const [k, v] of Object.entries(vars)) {
      out = out.split(`{{${k}}}`).join(htmlEsc ? esc(v) : v);
    }
    return out;
  };
  const subject = interp(tpl.subject, false);
  const title = interp(tpl.title, false);
  const actionText = interp(tpl.actionText, false);
  const bodyHtml = interp(tpl.bodyHtml, true);
  const actionUrl = vars.actionUrl || 'https://zt.example.com';

  const lower = bodyHtml.trim().toLowerCase();
  if (lower.startsWith('<!doctype') || lower.includes('<html')) {
    return { subject, html: bodyHtml };
  }
  const btn = tpl.hasActionButton && actionText.trim()
    ? `<p style="margin:24px 0;"><a href="${esc(actionUrl)}" style="display:inline-block;padding:10px 22px;background:#D97706;color:#ffffff;text-decoration:none;border-radius:6px;font-weight:600;">${esc(actionText)}</a></p>`
    : '';
  const escSite = esc(siteName || 'ZTONET');
  const html = `<!doctype html><html lang="zh-CN"><body style="margin:0;padding:18px;background:#f8fafc;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;color:#1e293b;">
<div style="max-width:560px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;padding:24px;">
  <div style="font-size:14px;font-weight:700;color:#d97706;letter-spacing:0.5px;margin-bottom:10px;">${escSite}</div>
  <h2 style="margin:0 0 14px;font-size:19px;color:#0f172a;">${esc(title)}</h2>
  <div style="font-size:14px;line-height:1.7;color:#334155;">${bodyHtml}</div>
  ${btn}
  <hr style="border:none;border-top:1px solid #e2e8f0;margin:20px 0 10px;" />
  <div style="font-size:12px;color:#94a3b8;">此邮件由 ${escSite} 自动发送，请勿直接回复。</div>
</div></body></html>`;
  return { subject, html };
}

function AdminSystemTab({ isSuper, hasGlobalScope, onSettingsSaved }: { isSuper: boolean; hasGlobalScope: boolean; onSettingsSaved: () => void }) {
  const { push } = useToast();
  const [cfg, setCfg] = useState<Record<string, any>>({});
  const [smtpPass, setSmtpPass] = useState('');
  const [testTo, setTestTo] = useState('');
  const [oidc, setOidc] = useState<Record<string, any>>({});
  const [oidcSecret, setOidcSecret] = useState('');

  // Customizable Mail Templates state
  const [templates, setTemplates] = useState<MailTemplateItem[]>([]);
  const [tplSiteName, setTplSiteName] = useState('ZTONET');
  const [activeTplKey, setActiveTplKey] = useState('invite_register');
  const [showTplPreview, setShowTplPreview] = useState(true);

  const loadTemplates = useCallback(async () => {
    try {
      const r = await api<{ siteName: string; templates: MailTemplateItem[] }>('/api/admin/mail/templates');
      setTplSiteName(r.siteName || 'ZTONET');
      setTemplates(r.templates || []);
      if (r.templates?.length && !r.templates.some((t) => t.key === activeTplKey)) {
        setActiveTplKey(r.templates[0].key);
      }
    } catch { /* ignore */ }
  }, [activeTplKey]);

  useEffect(() => {
    api<Record<string, any>>('/api/admin/settings').then(setCfg).catch(() => {});
    loadTemplates();
    if (isSuper) {
      api<Record<string, any>>('/api/admin/oidc').then(setOidc).catch(() => {});
    }
  }, [isSuper, loadTemplates]);

  const activeTpl = useMemo(
    () => templates.find((t) => t.key === activeTplKey) || templates[0] || null,
    [templates, activeTplKey],
  );

  const anyTplCustomized = useMemo(() => templates.some((t) => t.isCustomized), [templates]);

  const updateActiveTplField = (field: 'subject' | 'title' | 'bodyHtml' | 'actionText', value: string) => {
    if (!activeTpl) return;
    setTemplates((prev) => prev.map((t) => (t.key === activeTpl.key ? { ...t, [field]: value } : t)));
  };

  const insertTplVar = (varName: string) => {
    if (!activeTpl || !hasGlobalScope) return;
    const token = `{{${varName}}}`;
    updateActiveTplField('bodyHtml', (activeTpl.bodyHtml || '') + token);
    push(`已向正文插入变量 ${token}`, 'info');
  };

  const saveMailTemplate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeTpl) return;
    try {
      const res = await api<{ isCustomized: boolean; updatedAt?: string }>(`/api/admin/mail/templates/${encodeURIComponent(activeTpl.key)}`, {
        method: 'PUT',
        body: {
          subject: activeTpl.subject,
          title: activeTpl.title,
          bodyHtml: activeTpl.bodyHtml,
          actionText: activeTpl.actionText,
        },
      });
      setTemplates((prev) =>
        prev.map((t) => (t.key === activeTpl.key ? { ...t, isCustomized: res.isCustomized, updatedAt: res.updatedAt || '' } : t)),
      );
      push(`邮件模板「${activeTpl.name}」已保存`, 'ok');
    } catch (err) {
      push((err as Error).message, 'err');
    }
  };

  const resetMailTemplate = async () => {
    if (!activeTpl) return;
    if (!window.confirm(`确定将「${activeTpl.name}」恢复为系统默认模板？`)) return;
    try {
      const res = await api<{ subject: string; title: string; bodyHtml: string; actionText: string }>(
        `/api/admin/mail/templates/${encodeURIComponent(activeTpl.key)}/reset`,
        { method: 'POST' },
      );
      setTemplates((prev) =>
        prev.map((t) =>
          t.key === activeTpl.key
            ? { ...t, subject: res.subject, title: res.title, bodyHtml: res.bodyHtml, actionText: res.actionText, isCustomized: false, updatedAt: '' }
            : t,
        ),
      );
      push(`已恢复「${activeTpl.name}」为默认模板`, 'ok');
    } catch (err) {
      push((err as Error).message, 'err');
    }
  };

  const resetAllMailTemplates = async () => {
    if (!window.confirm('确定将所有邮件模板全部恢复为系统默认模板？')) return;
    try {
      await api('/api/admin/mail/templates/reset-all', { method: 'POST' });
      push('所有邮件模板已恢复默认', 'ok');
      loadTemplates();
    } catch (err) {
      push((err as Error).message, 'err');
    }
  };

  const tplPreview = useMemo(() => {
    if (!activeTpl) return null;
    return buildClientMailPreview(activeTpl, cfg.siteName || tplSiteName);
  }, [activeTpl, cfg.siteName, tplSiteName]);

  const saveGlobal = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await api<{ siteName?: string }>('/api/admin/settings', { method: 'PUT', body: cfg });
      if (res.siteName) {
        setCfg((prev) => ({ ...prev, siteName: res.siteName }));
        setTplSiteName(res.siteName);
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
              <div className="field"><label>SMTP 主机</label><input className="input mono" disabled={!hasGlobalScope} placeholder="smtp.example.com" value={cfg.smtpHost || ''} onChange={(e) => setCfg({ ...cfg, smtpHost: e.target.value })} /></div>
              <div className="field"><label>端口</label><input className="input mono" disabled={!hasGlobalScope} value={cfg.smtpPort || '587'} onChange={(e) => setCfg({ ...cfg, smtpPort: e.target.value })} /></div>
              <div className="field">
                <label>加密方式</label>
                <select className="select" disabled={!hasGlobalScope} value={cfg.smtpEncryption || 'STARTTLS'} onChange={(e) => setCfg({ ...cfg, smtpEncryption: e.target.value })}>
                  <option value="STARTTLS">STARTTLS (587)</option>
                  <option value="SSL">SSL/TLS (465)</option>
                  <option value="NONE">无加密 (25)</option>
                </select>
              </div>
              <div className="field"><label>发件人邮箱</label><input className="input" disabled={!hasGlobalScope} value={cfg.smtpFromEmail || ''} onChange={(e) => setCfg({ ...cfg, smtpFromEmail: e.target.value })} /></div>
              <div className="field"><label>SMTP 用户名</label><input className="input" disabled={!hasGlobalScope} value={cfg.smtpUsername || ''} onChange={(e) => setCfg({ ...cfg, smtpUsername: e.target.value })} /></div>
              <div className="field"><label>SMTP 密码（{cfg.hasSmtpPassword ? '已保存，留空不变' : '未设置'}）</label><input className="input" type="password" disabled={!hasGlobalScope} value={smtpPass} onChange={(e) => setSmtpPass(e.target.value)} /></div>
            </div>
            <div className="toolbar" style={{ marginBottom: 0 }}>
              {hasGlobalScope ? (
                <button className="btn btn-primary btn-sm" type="submit">保存邮件配置</button>
              ) : (
                <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>仅超级管理员或全局管理员可修改 SMTP 配置</span>
              )}
              <div className="toolbar-group">
                <input className="input input-sm" style={{ width: 220 }} placeholder="测试收件人邮箱" value={testTo} onChange={(e) => setTestTo(e.target.value)} />
                <button className="btn btn-sm" type="button" onClick={sendTest}>发送测试邮件</button>
              </div>
            </div>
          </form>
        </div>
      </div>

      {/* Customizable Mail Templates */}
      <div className="card">
        <div className="card-header">
          <h2 className="card-title"><Mail size={15} /> 邮件模板自定义</h2>
          <div className="toolbar-group">
            <button className="btn btn-sm" type="button" onClick={() => setShowTplPreview((v) => !v)}>
              <Eye size={13} /> {showTplPreview ? '隐藏预览' : '显示预览'}
            </button>
            {hasGlobalScope && anyTplCustomized && (
              <button className="btn btn-ghost btn-sm" type="button" onClick={resetAllMailTemplates}>
                <RotateCcw size={13} /> 恢复全部默认
              </button>
            )}
          </div>
        </div>
        <div className="card-body">
          {/* Template Selector Tabs */}
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 14 }}>
            {templates.map((t) => (
              <button
                key={t.key}
                type="button"
                className={`btn btn-sm ${activeTpl?.key === t.key ? 'btn-primary' : ''}`}
                onClick={() => setActiveTplKey(t.key)}
              >
                {t.name}
                {t.isCustomized && (
                  <span
                    style={{
                      fontSize: 10.5,
                      padding: '1px 5px',
                      borderRadius: 99,
                      background: activeTpl?.key === t.key ? 'rgba(255,255,255,0.22)' : 'var(--accent-soft)',
                      color: activeTpl?.key === t.key ? '#fff' : 'var(--accent)',
                    }}
                  >
                    已自定义
                  </span>
                )}
              </button>
            ))}
          </div>

          {activeTpl && (
            <div style={{ display: 'grid', gridTemplateColumns: showTplPreview ? 'repeat(auto-fit, minmax(360px, 1fr))' : '1fr', gap: 18 }}>
              <form onSubmit={saveMailTemplate} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div style={{ fontSize: 12.5, color: 'var(--text-secondary)', padding: '8px 10px', background: 'var(--bg-subtle)', borderRadius: 6 }}>
                  <strong>触发场景：</strong>{activeTpl.description}
                </div>

                <div className="field" style={{ marginBottom: 0 }}>
                  <label>邮件主题 (Subject) *</label>
                  <input
                    className="input"
                    required
                    disabled={!hasGlobalScope}
                    value={activeTpl.subject}
                    onChange={(e) => updateActiveTplField('subject', e.target.value)}
                  />
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: activeTpl.hasActionButton ? '1fr 1fr' : '1fr', gap: 10 }}>
                  <div className="field" style={{ marginBottom: 0 }}>
                    <label>邮件内页主标题 (Title)</label>
                    <input
                      className="input"
                      disabled={!hasGlobalScope}
                      value={activeTpl.title}
                      onChange={(e) => updateActiveTplField('title', e.target.value)}
                    />
                  </div>
                  {activeTpl.hasActionButton && (
                    <div className="field" style={{ marginBottom: 0 }}>
                      <label>操作按钮文字（留空隐藏按钮）</label>
                      <input
                        className="input"
                        disabled={!hasGlobalScope}
                        value={activeTpl.actionText}
                        onChange={(e) => updateActiveTplField('actionText', e.target.value)}
                      />
                    </div>
                  )}
                </div>

                <div className="field" style={{ marginBottom: 0 }}>
                  <label>可用变量（点击插入正文模板）</label>
                  <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                    {activeTpl.variables.map((v) => (
                      <button
                        key={v.name}
                        type="button"
                        className="btn btn-sm"
                        style={{ padding: '2px 8px', fontSize: 11.5 }}
                        disabled={!hasGlobalScope}
                        title={`${v.label}（示例：${v.sample}）`}
                        onClick={() => insertTplVar(v.name)}
                      >
                        <code className="mono">{`{{${v.name}}}`}</code>
                        <span style={{ color: 'var(--text-muted)' }}>· {v.label}</span>
                      </button>
                    ))}
                  </div>
                </div>

                <div className="field" style={{ marginBottom: 0 }}>
                  <label>正文 HTML 模板 *</label>
                  <textarea
                    className="input mono"
                    rows={7}
                    required
                    disabled={!hasGlobalScope}
                    style={{ fontSize: 12.5, lineHeight: 1.55 }}
                    value={activeTpl.bodyHtml}
                    onChange={(e) => updateActiveTplField('bodyHtml', e.target.value)}
                  />
                  <div className="field-hint">
                    支持常见 HTML 标签片段（自动套用平台卡片外框），也可直接粘贴完整 <code>&lt;!doctype html&gt;</code> 自定义邮件页面；动态变量值在渲染时会自动安全转义。
                  </div>
                </div>

                <div className="toolbar-group" style={{ marginTop: 4 }}>
                  {hasGlobalScope ? (
                    <>
                      <button className="btn btn-primary btn-sm" type="submit">保存当前模板</button>
                      <button className="btn btn-sm" type="button" onClick={resetMailTemplate}>
                        <RotateCcw size={13} /> 恢复默认模板
                      </button>
                    </>
                  ) : (
                    <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>仅超级管理员或全局管理员可修改邮件模板</span>
                  )}
                </div>
              </form>

              {showTplPreview && tplPreview && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  <div style={{ fontSize: 12.5, color: 'var(--text-secondary)', padding: '8px 10px', background: 'var(--bg-subtle)', borderRadius: 6 }}>
                    <strong>预览主题：</strong>{tplPreview.subject}
                  </div>
                  <iframe
                    title="邮件模板实时预览"
                    sandbox=""
                    srcDoc={tplPreview.html}
                    style={{
                      width: '100%',
                      minHeight: 340,
                      border: '1px solid var(--border)',
                      borderRadius: 8,
                      background: '#f8fafc',
                    }}
                  />
                </div>
              )}
            </div>
          )}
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
function AdminBackupTab({ isSuper, hasGlobalScope }: { isSuper: boolean; hasGlobalScope: boolean }) {
  const { push } = useToast();
  const [backups, setBackups] = useState<{ filename: string; size: number; createdAt: string }[]>([]);
  const [incCtrl, setIncCtrl] = useState(true);
  const [pgDSN, setPgDSN] = useState('');
  const [preview, setPreview] = useState<Record<string, any> | null>(null);
  const [migrating, setMigrating] = useState(false);

  const load = useCallback(async () => {
    if (!hasGlobalScope) return;
    try {
      const r = await api<{ backups: typeof backups }>('/api/admin/backups');
      setBackups(r.backups || []);
    } catch { /* ignore */ }
  }, [hasGlobalScope]);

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

  if (!hasGlobalScope) {
    return (
      <div className="card">
        <div className="card-header"><h2 className="card-title"><HardDrive size={15} /> 全库备份与恢复</h2></div>
        <div className="card-body">
          <div className="alert alert-warn" style={{ marginBottom: 0 }}>
            您当前为指定网络范围的受限管理员，全库备份与恢复包含平台全部网络与用户数据，仅限超级管理员或全局管辖范围的管理员操作。
          </div>
        </div>
      </div>
    );
  }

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
