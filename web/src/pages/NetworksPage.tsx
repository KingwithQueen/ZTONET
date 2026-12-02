// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

import React, { useCallback, useEffect, useState } from 'react';
import { Globe, Lock, Plus, RefreshCw, Search, Trash2 } from 'lucide-react';
import { EASY_IPV4_CIDRS, NetworkSummary, User, api } from '../api/client';
import { CopyMono, Modal, useToast } from '../components/UI';

export function NetworksPage({
  user,
  onOpenNetwork,
}: {
  user: User;
  onOpenNetwork: (nwid: string) => void;
}) {
  const { push } = useToast();
  const [networks, setNetworks] = useState<NetworkSummary[]>([]);
  const [orgs, setOrgs] = useState<{ id: string; name: string }[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [scope, setScope] = useState<'all' | 'personal'>('all');
  const [showCreate, setShowCreate] = useState(() => new URLSearchParams(window.location.search).get('create') === '1');

  // Create form state
  const [cName, setCName] = useState('');
  const [cDesc, setCDesc] = useState('');
  const [cCidr, setCCidr] = useState('10.147.20.0/24');
  const [cOrg, setCOrg] = useState('');
  const [cPrivate, setCPrivate] = useState(true);
  const [creating, setCreating] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [nRes, oRes] = await Promise.all([
        api<{ networks: NetworkSummary[] }>(`/api/networks?scope=${scope}`),
        api<{ organizations: { id: string; name: string }[] }>('/api/orgs'),
      ]);
      setNetworks(nRes.networks || []);
      setOrgs(oRes.organizations || []);
    } catch (e) {
      push((e as Error).message, 'err');
    } finally {
      setLoading(false);
    }
  }, [scope, push]);

  useEffect(() => {
    load();
  }, [load]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    try {
      const res = await api<{ nwid: string }>('/api/networks', {
        method: 'POST',
        body: { name: cName, description: cDesc, cidr: cCidr, organizationId: cOrg, private: cPrivate },
      });
      push('网络创建成功', 'ok');
      setShowCreate(false);
      setCName('');
      setCDesc('');
      onOpenNetwork(res.nwid);
    } catch (e) {
      push((e as Error).message, 'err');
    } finally {
      setCreating(false);
    }
  };

  const handleDelete = async (e: React.MouseEvent, nwid: string, name: string) => {
    e.stopPropagation();
    if (!window.confirm(`确定永久删除网络「${name || nwid}」(${nwid})？此操作不可撤销！`)) return;
    try {
      await api(`/api/networks/${nwid}`, { method: 'DELETE' });
      push('网络已删除', 'ok');
      load();
    } catch (err) {
      push((err as Error).message, 'err');
    }
  };

  const filtered = networks.filter((n) => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      n.nwid.toLowerCase().includes(q) ||
      (n.name || '').toLowerCase().includes(q) ||
      (n.description || '').toLowerCase().includes(q) ||
      (n.orgName || '').toLowerCase().includes(q)
    );
  });

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">虚拟网络列表</h1>
          <p className="page-desc">点击任意网络进入详情页配置成员授权、路由、IPv4/IPv6 与流量规则</p>
        </div>
        <div className="toolbar-group">
          <button className="btn" onClick={load}><RefreshCw size={14} /> 刷新</button>
          {user.role !== 'READ_ONLY' && (
            <button className="btn btn-primary" onClick={() => setShowCreate(true)}>
              <Plus size={14} /> 创建网络
            </button>
          )}
        </div>
      </div>

      <div className="toolbar">
        <div className="toolbar-group">
          <div style={{ position: 'relative', width: 280 }}>
            <Search size={14} style={{ position: 'absolute', left: 10, top: 10, color: 'var(--text-muted)' }} />
            <input
              className="input"
              style={{ paddingLeft: 32 }}
              placeholder="搜索网络名称、Network ID 或组织..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <div className="filter-pills">
            <button className={`filter-pill ${scope === 'all' ? 'active' : ''}`} onClick={() => setScope('all')}>全部可见</button>
            <button className={`filter-pill ${scope === 'personal' ? 'active' : ''}`} onClick={() => setScope('personal')}>仅个人网络</button>
          </div>
        </div>
        <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>共 {filtered.length} 个网络</div>
      </div>

      <div className="card">
        <div className="table-wrap">
          {loading ? (
            <div className="empty-state">加载中...</div>
          ) : filtered.length === 0 ? (
            <div className="empty-state">
              <p>暂无匹配的虚拟网络</p>
              {user.role !== 'READ_ONLY' && (
                <button className="btn btn-primary" onClick={() => setShowCreate(true)}>
                  <Plus size={14} /> 立即创建第一个网络
                </button>
              )}
            </div>
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>Network ID</th>
                  <th>名称与描述</th>
                  <th>子网 / 访问</th>
                  <th>归属</th>
                  <th>在线 / 已授权 / 总设备</th>
                  <th style={{ textAlign: 'right' }}>操作</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((n) => (
                  <tr key={n.nwid} style={{ cursor: 'pointer' }} onClick={() => onOpenNetwork(n.nwid)}>
                    <td><CopyMono value={n.nwid} /></td>
                    <td>
                      <div style={{ fontWeight: 600 }}>{n.name || '未命名网络'}</div>
                      {n.description && <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>{n.description}</div>}
                    </td>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                        {n.cidr && <span className="ip-chip">{n.cidr}</span>}
                        <span className={`badge ${n.private ? 'badge-off' : 'badge-relay'}`}>
                          {n.private ? <><Lock size={11} /> 私有</> : <><Globe size={11} /> 公开</>}
                        </span>
                      </div>
                    </td>
                    <td>
                      {n.orgName ? (
                        <span className="badge badge-info">{n.orgName}</span>
                      ) : (
                        <span style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>{n.authorName || '个人'}</span>
                      )}
                    </td>
                    <td>
                      <span style={{ color: 'var(--ok)', fontWeight: 600 }}>{n.onlineCount}</span>
                      <span style={{ color: 'var(--text-muted)' }}> / {n.authorizedCount} / {n.totalMembers}</span>
                      {n.pendingCount > 0 && (
                        <span className="badge badge-relay" style={{ marginLeft: 8 }}>{n.pendingCount} 待审</span>
                      )}
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <button
                        className="btn btn-ghost btn-sm"
                        style={{ color: 'var(--danger)' }}
                        onClick={(e) => handleDelete(e, n.nwid, n.name)}
                        title="删除网络"
                      >
                        <Trash2 size={14} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {showCreate && (
        <Modal
          title="创建 ZeroTier 虚拟网络"
          onClose={() => setShowCreate(false)}
          footer={
            <>
              <button className="btn" onClick={() => setShowCreate(false)}>取消</button>
              <button className="btn btn-primary" onClick={handleCreate} disabled={creating}>
                {creating ? '创建中...' : '立即创建'}
              </button>
            </>
          }
        >
          <form onSubmit={handleCreate}>
            <div className="field">
              <label>网络名称 *</label>
              <input className="input" required autoFocus value={cName} onChange={(e) => setCName(e.target.value)} placeholder="例如：公司办公网 / 家庭内网" />
            </div>
            <div className="field">
              <label>备注描述</label>
              <input className="input" value={cDesc} onChange={(e) => setCDesc(e.target.value)} placeholder="可选说明" />
            </div>
            <div className="field">
              <label>初始 IPv4 网段 (CIDR)</label>
              <input className="input mono" value={cCidr} onChange={(e) => setCCidr(e.target.value)} placeholder="10.147.20.0/24" />
              <div className="cidr-grid" style={{ marginTop: 8 }}>
                {EASY_IPV4_CIDRS.slice(0, 6).map((c) => (
                  <button type="button" key={c} className={`cidr-card ${cCidr === c ? 'active' : ''}`} onClick={() => setCCidr(c)}>
                    {c}
                  </button>
                ))}
              </div>
            </div>
            {orgs.length > 0 && (
              <div className="field">
                <label>归属范围</label>
                <select className="select" value={cOrg} onChange={(e) => setCOrg(e.target.value)}>
                  <option value="">个人网络</option>
                  {orgs.map((o) => (
                    <option key={o.id} value={o.id}>组织：{o.name}</option>
                  ))}
                </select>
              </div>
            )}
            <label className="checkbox-row">
              <input type="checkbox" checked={cPrivate} onChange={(e) => setCPrivate(e.target.checked)} />
              <span>设为私有网络（新设备需管理员勾选授权后才可通信，推荐）</span>
            </label>
          </form>
        </Modal>
      )}
    </div>
  );
}
