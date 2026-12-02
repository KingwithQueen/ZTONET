// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

import React, { useCallback, useEffect, useState } from 'react';
import { ArrowLeft, Building2, Plus, Trash2, UserPlus } from 'lucide-react';
import { NetworkSummary, ORG_ROLE_LABELS, User, api, formatTimestamp } from '../api/client';
import { CopyMono, Modal, useToast } from '../components/UI';

interface OrgItem {
  id: string;
  name: string;
  description: string;
  ownerId: string;
  ownerName: string;
  myRole: string;
  memberCount: number;
  networkCount: number;
  maxNetworks?: number | null;
  createdAt: string;
}

export function OrganizationsPage({
  user,
  onOpenNetwork,
}: {
  user: User;
  onOpenNetwork: (nwid: string) => void;
}) {
  const { push } = useToast();
  const [orgs, setOrgs] = useState<OrgItem[]>([]);
  const [selectedOrgId, setSelectedOrgId] = useState<string | null>(null);
  const [showCreate, setShowCreate] = useState(false);
  const [name, setName] = useState('');
  const [desc, setDesc] = useState('');

  const load = useCallback(async () => {
    try {
      const res = await api<{ organizations: OrgItem[] }>('/api/orgs');
      setOrgs(res.organizations || []);
    } catch (e) {
      push((e as Error).message, 'err');
    }
  }, [push]);

  useEffect(() => { load(); }, [load]);

  const createOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await api<{ id: string }>('/api/orgs', { method: 'POST', body: { name, description: desc } });
      push('组织创建成功', 'ok');
      setShowCreate(false);
      setName('');
      setDesc('');
      load();
      setSelectedOrgId(res.id);
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  if (selectedOrgId) {
    return (
      <OrgDetailView
        orgId={selectedOrgId}
        user={user}
        onBack={() => { setSelectedOrgId(null); load(); }}
        onOpenNetwork={onOpenNetwork}
      />
    );
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">组织与团队协作</h1>
          <p className="page-desc">通过组织共享管理 ZeroTier 网络，支持组织内分层角色权限与成员邀请</p>
        </div>
        {user.role !== 'READ_ONLY' && (
          <button className="btn btn-primary" onClick={() => setShowCreate(true)}>
            <Plus size={14} /> 创建组织
          </button>
        )}
      </div>

      <div className="card">
        <div className="table-wrap">
          {orgs.length === 0 ? (
            <div className="empty-state">
              <p>您尚未加入任何组织</p>
              {user.role !== 'READ_ONLY' && (
                <button className="btn btn-primary" onClick={() => setShowCreate(true)}>
                  <Building2 size={14} /> 创建第一个组织
                </button>
              )}
            </div>
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>组织名称</th>
                  <th>我的角色</th>
                  <th>成员数</th>
                  <th>网络数</th>
                  <th>所有者</th>
                  <th>创建时间</th>
                </tr>
              </thead>
              <tbody>
                {orgs.map((o) => (
                  <tr key={o.id} style={{ cursor: 'pointer' }} onClick={() => setSelectedOrgId(o.id)}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{o.name}</div>
                      {o.description && <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>{o.description}</div>}
                    </td>
                    <td><span className="badge badge-info">{ORG_ROLE_LABELS[o.myRole] || o.myRole}</span></td>
                    <td>{o.memberCount}</td>
                    <td>{o.networkCount}{o.maxNetworks ? ` / ${o.maxNetworks}` : ''}</td>
                    <td>{o.ownerName}</td>
                    <td className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>{formatTimestamp(o.createdAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {showCreate && (
        <Modal
          title="创建协作组织"
          onClose={() => setShowCreate(false)}
          footer={
            <>
              <button className="btn" onClick={() => setShowCreate(false)}>取消</button>
              <button className="btn btn-primary" onClick={createOrg}>创建</button>
            </>
          }
        >
          <form onSubmit={createOrg}>
            <div className="field">
              <label>组织名称 *</label>
              <input className="input" required autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder="例如：运维团队 / 研发部" />
            </div>
            <div className="field">
              <label>描述</label>
              <input className="input" value={desc} onChange={(e) => setDesc(e.target.value)} placeholder="可选说明" />
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
}

function OrgDetailView({
  orgId,
  user,
  onBack,
  onOpenNetwork,
}: {
  orgId: string;
  user: User;
  onBack: () => void;
  onOpenNetwork: (nwid: string) => void;
}) {
  const { push } = useToast();
  const [org, setOrg] = useState<OrgItem | null>(null);
  const [members, setMembers] = useState<{ userId: string; username: string; name: string; email: string; role: string; joinedAt: string }[]>([]);
  const [invites, setInvites] = useState<{ id: number; email: string; orgRole: string; url: string; usedCount: number; maxUses: number; expiresAt: string }[]>([]);
  const [networks, setNetworks] = useState<NetworkSummary[]>([]);
  const [logs, setLogs] = useState<{ id: number; actorName: string; action: string; target: string; createdAt: string }[]>([]);
  const [tab, setTab] = useState<'networks' | 'members' | 'logs'>('networks');

  const [addIdent, setAddIdent] = useState('');
  const [addRole, setAddRole] = useState('USER');
  const [invEmail, setInvEmail] = useState('');
  const [invRole, setInvRole] = useState('USER');
  const [invSendMail, setInvSendMail] = useState(false);

  const load = useCallback(async () => {
    try {
      const [oRes, nRes, lRes] = await Promise.all([
        api<{ organization: OrgItem; members: typeof members; invites: typeof invites }>(`/api/orgs/${orgId}`),
        api<{ networks: NetworkSummary[] }>(`/api/networks?orgId=${orgId}`),
        api<{ logs: typeof logs }>(`/api/orgs/${orgId}/audit-logs`),
      ]);
      setOrg(oRes.organization);
      setMembers(oRes.members || []);
      setInvites(oRes.invites || []);
      setNetworks(nRes.networks || []);
      setLogs(lRes.logs || []);
    } catch (e) {
      push((e as Error).message, 'err');
    }
  }, [orgId, push]);

  useEffect(() => { load(); }, [load]);

  const canManage = org?.myRole === 'OWNER' || org?.myRole === 'ADMIN' || user.role === 'SUPER_ADMIN' || user.role === 'ADMIN';

  const addExistingUser = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api(`/api/orgs/${orgId}/members`, { method: 'POST', body: { identifier: addIdent, role: addRole } });
      push('成员已加入组织', 'ok');
      setAddIdent('');
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const changeOrgRole = async (uid: string, role: string) => {
    try {
      await api(`/api/orgs/${orgId}/members/${uid}`, { method: 'PUT', body: { role } });
      push('角色已更新', 'ok');
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const removeMember = async (uid: string, uname: string) => {
    if (!window.confirm(`确定将 ${uname} 移出组织？`)) return;
    try {
      await api(`/api/orgs/${orgId}/members/${uid}`, { method: 'DELETE' });
      push('已移除组织成员', 'ok');
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const createInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api(`/api/orgs/${orgId}/invites`, {
        method: 'POST',
        body: { email: invEmail, orgRole: invRole, maxUses: 1, expiresDays: 7, sendMail: invSendMail },
      });
      push('邀请链接已生成', 'ok');
      setInvEmail('');
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const createOrgNet = async () => {
    const netName = window.prompt('输入新建组织网络名称：');
    if (!netName) return;
    try {
      const res = await api<{ nwid: string }>('/api/networks', {
        method: 'POST',
        body: { name: netName, organizationId: orgId },
      });
      push('组织网络创建成功', 'ok');
      onOpenNetwork(res.nwid);
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const deleteOrg = async () => {
    if (!window.confirm(`确定解散组织「${org?.name}」？（需先清空组织下所有网络）`)) return;
    try {
      await api(`/api/orgs/${orgId}`, { method: 'DELETE' });
      push('组织已解散', 'ok');
      onBack();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  if (!org) return <div className="empty-state">加载组织信息...</div>;

  return (
    <div>
      <div className="page-header">
        <div>
          <button className="btn btn-ghost btn-sm" onClick={onBack} style={{ paddingLeft: 4, marginBottom: 6 }}>
            <ArrowLeft size={14} /> 返回组织列表
          </button>
          <h1 className="page-title">{org.name}</h1>
          {org.description && <p className="page-desc">{org.description}</p>}
        </div>
        <div className="toolbar-group">
          {org.myRole !== 'READ_ONLY' && (
            <button className="btn btn-primary btn-sm" onClick={createOrgNet}><Plus size={14} /> 新建组织网络</button>
          )}
          {(org.myRole === 'OWNER' || user.role === 'SUPER_ADMIN') && (
            <button className="btn btn-danger btn-sm" onClick={deleteOrg}><Trash2 size={14} /> 解散组织</button>
          )}
        </div>
      </div>

      <div className="tabs">
        <button className={`tab-btn ${tab === 'networks' ? 'active' : ''}`} onClick={() => setTab('networks')}>组织网络 ({networks.length})</button>
        <button className={`tab-btn ${tab === 'members' ? 'active' : ''}`} onClick={() => setTab('members')}>成员与邀请 ({members.length})</button>
        <button className={`tab-btn ${tab === 'logs' ? 'active' : ''}`} onClick={() => setTab('logs')}>组织审计日志</button>
      </div>

      {tab === 'networks' && (
        <div className="card">
          <div className="table-wrap">
            {networks.length === 0 ? (
              <div className="empty-state">该组织暂无网络</div>
            ) : (
              <table className="table">
                <thead>
                  <tr><th>Network ID</th><th>网络名称</th><th>在线 / 总成员</th></tr>
                </thead>
                <tbody>
                  {networks.map((n) => (
                    <tr key={n.nwid} style={{ cursor: 'pointer' }} onClick={() => onOpenNetwork(n.nwid)}>
                      <td><CopyMono value={n.nwid} /></td>
                      <td style={{ fontWeight: 600 }}>{n.name}</td>
                      <td><span style={{ color: 'var(--ok)', fontWeight: 600 }}>{n.onlineCount}</span> / {n.totalMembers}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {tab === 'members' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div className="card">
            <div className="card-header"><h2 className="card-title">组织成员</h2></div>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr><th>用户</th><th>邮箱</th><th>组织角色</th><th>加入时间</th>{canManage && <th style={{ textAlign: 'right' }}>操作</th>}</tr>
                </thead>
                <tbody>
                  {members.map((m) => (
                    <tr key={m.userId}>
                      <td><strong>{m.name}</strong> <span style={{ color: 'var(--text-muted)', fontSize: 12 }}>@{m.username}</span></td>
                      <td>{m.email}</td>
                      <td>
                        {canManage && m.role !== 'OWNER' ? (
                          <select className="select input-sm" style={{ width: 130 }} value={m.role} onChange={(e) => changeOrgRole(m.userId, e.target.value)}>
                            <option value="ADMIN">组织管理员</option>
                            <option value="USER">成员</option>
                            <option value="READ_ONLY">只读</option>
                          </select>
                        ) : (
                          <span className="badge badge-gold">{ORG_ROLE_LABELS[m.role] || m.role}</span>
                        )}
                      </td>
                      <td className="mono" style={{ fontSize: 12 }}>{formatTimestamp(m.joinedAt)}</td>
                      {canManage && (
                        <td style={{ textAlign: 'right' }}>
                          {m.role !== 'OWNER' && (
                            <button className="btn btn-ghost btn-sm" style={{ color: 'var(--danger)' }} onClick={() => removeMember(m.userId, m.name)}>移除</button>
                          )}
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {canManage && (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: 16 }}>
              <div className="card">
                <div className="card-header"><h2 className="card-title"><UserPlus size={15} /> 添加现有用户</h2></div>
                <div className="card-body">
                  <form onSubmit={addExistingUser}>
                    <div className="field">
                      <label>用户名或邮箱</label>
                      <input className="input" required value={addIdent} onChange={(e) => setAddIdent(e.target.value)} />
                    </div>
                    <div className="field">
                      <label>组织角色</label>
                      <select className="select" value={addRole} onChange={(e) => setAddRole(e.target.value)}>
                        <option value="USER">成员（可管理网络）</option>
                        <option value="ADMIN">组织管理员（可管理成员与网络）</option>
                        <option value="READ_ONLY">只读</option>
                      </select>
                    </div>
                    <button className="btn btn-primary btn-sm" type="submit">加入组织</button>
                  </form>
                </div>
              </div>

              <div className="card">
                <div className="card-header"><h2 className="card-title">生成组织邀请链接</h2></div>
                <div className="card-body">
                  <form onSubmit={createInvite}>
                    <div className="field">
                      <label>限定邮箱（可选）</label>
                      <input className="input" type="email" value={invEmail} onChange={(e) => setInvEmail(e.target.value)} placeholder="留空则不限制邮箱" />
                    </div>
                    <div className="field">
                      <label>加入后角色</label>
                      <select className="select" value={invRole} onChange={(e) => setInvRole(e.target.value)}>
                        <option value="USER">成员</option>
                        <option value="ADMIN">组织管理员</option>
                        <option value="READ_ONLY">只读</option>
                      </select>
                    </div>
                    <label className="checkbox-row" style={{ marginBottom: 12 }}>
                      <input type="checkbox" checked={invSendMail} onChange={(e) => setInvSendMail(e.target.checked)} />
                      <span>同时发送 SMTP 邀请邮件</span>
                    </label>
                    <button className="btn btn-primary btn-sm" type="submit">生成邀请</button>
                  </form>
                  {invites.length > 0 && (
                    <div style={{ marginTop: 14, borderTop: '1px solid var(--border)', paddingTop: 10, display: 'flex', flexDirection: 'column', gap: 6 }}>
                      {invites.map((iv) => (
                        <div key={iv.id} style={{ fontSize: 12, display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                          <CopyMono value={iv.url} title="点击复制邀请链接" />
                          <span style={{ color: 'var(--text-muted)' }}>{iv.usedCount}/{iv.maxUses}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {tab === 'logs' && (
        <div className="card">
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>时间</th><th>操作人</th><th>动作</th><th>对象</th></tr></thead>
              <tbody>
                {logs.length === 0 ? (
                  <tr><td colSpan={4} style={{ textAlign: 'center', color: 'var(--text-muted)' }}>暂无日志</td></tr>
                ) : logs.map((l) => (
                  <tr key={l.id}>
                    <td className="mono" style={{ fontSize: 12 }}>{formatTimestamp(l.createdAt)}</td>
                    <td>{l.actorName}</td>
                    <td><span className="badge badge-off">{l.action}</span></td>
                    <td className="mono" style={{ fontSize: 12 }}>{l.target}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
