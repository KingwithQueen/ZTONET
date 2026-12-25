// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Archive,
  ArrowDown,
  ArrowDownWideNarrow,
  ArrowUp,
  ArrowUpDown,
  ArrowUpNarrowWide,
  Download,
  History,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  Sparkles,
  Trash2,
  Wrench,
  X,
} from 'lucide-react';
import {
  ConnectionStatus,
  MemberItem,
  NetworkDetail,
  STATUS_LABELS,
  api,
  formatOfflineDuration,
  formatTimestamp,
} from '../../api/client';
import { CopyMono, MemberStatusCell, Modal, useToast } from '../../components/UI';

type StatusFilter = 'all' | 'online' | 'direct' | 'relay' | 'offline' | 'pending' | 'stashed';
type MemberSortBy = 'nodeId' | 'name';
type SortDir = 'asc' | 'desc';

interface MemberSortPrefs {
  sortBy: MemberSortBy;
  sortDir: SortDir;
  onlineFirst: boolean;
}

const MEMBER_SORT_STORAGE_KEY = 'ztonet.memberSort.v1';

function loadSortPrefs(): MemberSortPrefs {
  try {
    const raw = localStorage.getItem(MEMBER_SORT_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as Partial<MemberSortPrefs>;
      const sortBy: MemberSortBy = parsed.sortBy === 'name' ? 'name' : 'nodeId';
      const sortDir: SortDir = parsed.sortDir === 'desc' ? 'desc' : 'asc';
      const onlineFirst = typeof parsed.onlineFirst === 'boolean' ? parsed.onlineFirst : true;
      return { sortBy, sortDir, onlineFirst };
    }
  } catch {
    // ignore storage errors
  }
  return { sortBy: 'nodeId', sortDir: 'asc', onlineFirst: true };
}

function getStatusSortRank(status: ConnectionStatus): number {
  switch (status) {
    case 'CONTROLLER':
    case 'DIRECT_LAN':
    case 'DIRECT_WAN':
      return 0; // 在线（直连 / 控制器本机）
    case 'RELAY':
      return 1; // 中继
    case 'OFFLINE':
    default:
      return 2; // 离线
  }
}

export function MembersSection({
  network,
  sseTick,
}: {
  network: NetworkDetail;
  sseTick: number;
}) {
  const { push } = useToast();
  const [members, setMembers] = useState<MemberItem[]>([]);
  const [summary, setSummary] = useState({ total: 0, online: 0, offline: 0, direct: 0, relay: 0, authorized: 0, pending: 0, stashed: 0 });
  const [telemetryExtended, setTelemetryExtended] = useState(false);
  const [nowMs, setNowMs] = useState(Date.now());
  const [loading, setLoading] = useState(true);

  const [filter, setFilter] = useState<StatusFilter>('all');
  const [search, setSearch] = useState('');
  const [sortPrefs, setSortPrefs] = useState<MemberSortPrefs>(loadSortPrefs);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [addIpFor, setAddIpFor] = useState<string | null>(null);
  const [newIpVal, setNewIpVal] = useState('');
  const [showAddMember, setShowAddMember] = useState(false);
  const [addNodeId, setAddNodeId] = useState('');
  const [addNodeName, setAddNodeName] = useState('');
  const [addNodeAuth, setAddNodeAuth] = useState(true);

  // Per-member status history modal
  const [historyNode, setHistoryNode] = useState<MemberItem | null>(null);
  const [historyEvents, setHistoryEvents] = useState<{ id: number; fromStatus: ConnectionStatus; toStatus: ConnectionStatus; physicalAddress: string; latency: number; createdAt: string }[]>([]);

  const updateSortPrefs = useCallback((patch: Partial<MemberSortPrefs>) => {
    setSortPrefs((prev) => {
      const next = { ...prev, ...patch };
      try {
        localStorage.setItem(MEMBER_SORT_STORAGE_KEY, JSON.stringify(next));
      } catch {
        // ignore storage errors
      }
      return next;
    });
  }, []);

  const toggleColumnSort = useCallback((col: MemberSortBy) => {
    setSortPrefs((prev) => {
      const next: MemberSortPrefs =
        prev.sortBy === col
          ? { ...prev, sortDir: prev.sortDir === 'asc' ? 'desc' : 'asc' }
          : { ...prev, sortBy: col, sortDir: 'asc' };
      try {
        localStorage.setItem(MEMBER_SORT_STORAGE_KEY, JSON.stringify(next));
      } catch {
        // ignore storage errors
      }
      return next;
    });
  }, []);

  const load = useCallback(async (sync = false) => {
    try {
      const stashed = filter === 'stashed' ? '1' : '0';
      const res = await api<{
        members: MemberItem[];
        serverNowMs: number;
        telemetryExtended: boolean;
        summary: typeof summary;
      }>(`/api/networks/${network.nwid}/members?stashed=${stashed}${sync ? '&sync=1' : ''}`);
      setMembers(res.members || []);
      setSummary(res.summary);
      setTelemetryExtended(res.telemetryExtended);
      setNowMs(res.serverNowMs || Date.now());
    } catch (e) {
      push((e as Error).message, 'err');
    } finally {
      setLoading(false);
    }
  }, [network.nwid, filter, push]);

  useEffect(() => {
    load(false);
  }, [load, sseTick]);

  // Smoothly tick local clock every 15s so offline durations stay live without hitting backend
  useEffect(() => {
    const id = setInterval(() => setNowMs((prev) => prev + 15_000), 15_000);
    return () => clearInterval(id);
  }, []);

  const updateMember = async (nodeId: string, patch: Record<string, unknown>, toastMsg?: string) => {
    try {
      await api(`/api/networks/${network.nwid}/members/${nodeId}`, {
        method: 'PUT',
        body: patch,
      });
      if (toastMsg) push(toastMsg, 'ok');
      load(false);
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const handleAddMember = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api(`/api/networks/${network.nwid}/members`, {
        method: 'POST',
        body: { nodeId: addNodeId, name: addNodeName, authorized: addNodeAuth },
      });
      push(`节点 ${addNodeId} 已添加到网络`, 'ok');
      setShowAddMember(false);
      setAddNodeId('');
      setAddNodeName('');
      load(true);
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const handleAddIP = async (m: MemberItem) => {
    const ip = newIpVal.trim();
    if (!ip) return;
    await updateMember(m.nodeId, { ipAssignments: [...m.ipAssignments, ip] }, `已为 ${m.name || m.nodeId} 分配 IP ${ip}`);
    setAddIpFor(null);
    setNewIpVal('');
  };

  const handleRemoveIP = async (m: MemberItem, ipToRemove: string) => {
    await updateMember(
      m.nodeId,
      { ipAssignments: m.ipAssignments.filter((x) => x !== ipToRemove) },
      `已移除 IP ${ipToRemove}`,
    );
  };

  const handleStash = async (m: MemberItem) => {
    if (!window.confirm(`隐藏成员「${m.name || m.nodeId}」？隐藏后将同时取消授权，稍后可在“已隐藏”列表中恢复。`)) return;
    try {
      await api(`/api/networks/${network.nwid}/members/${m.nodeId}/stash`, { method: 'POST' });
      push('成员已隐藏', 'ok');
      load(false);
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const handleRestore = async (m: MemberItem) => {
    try {
      await api(`/api/networks/${network.nwid}/members/${m.nodeId}/restore`, { method: 'POST' });
      push('成员已恢复', 'ok');
      load(false);
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const handleDeletePermanent = async (m: MemberItem) => {
    if (!window.confirm(`彻底删除成员「${m.name || m.nodeId}」？这将从 ZeroTier 控制器和数据库中永久清除该节点记录！`)) return;
    try {
      await api(`/api/networks/${network.nwid}/members/${m.nodeId}`, { method: 'DELETE' });
      push('成员已永久删除', 'ok');
      setExpandedId(null);
      load(false);
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const openHistory = async (m: MemberItem) => {
    setHistoryNode(m);
    try {
      const res = await api<{ events: typeof historyEvents }>(`/api/networks/${network.nwid}/members/${m.nodeId}/events`);
      setHistoryEvents(res.events || []);
    } catch {
      setHistoryEvents([]);
    }
  };

  const exportCSV = () => {
    const header = ['节点ID', '名称', '描述', '已授权', '连接状态', '延迟(ms)', '最后在线时间', '离线时长', '托管IP', '物理地址', '客户端版本'];
    const rows = filtered.map((m) => [
      m.nodeId,
      m.name,
      m.description,
      m.authorized ? '是' : '否',
      STATUS_LABELS[m.conStatus]?.label || m.conStatus,
      m.latency >= 0 ? String(m.latency) : '',
      formatTimestamp(m.lastSeenMs),
      m.online ? '在线' : formatOfflineDuration(m.lastSeenMs, nowMs),
      m.ipAssignments.join('; '),
      m.physicalAddress,
      m.version,
    ]);
    const csv = '\uFEFF' + [header, ...rows].map((r) => r.map((c) => `"${String(c).replace(/"/g, '""')}"`).join(',')).join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ztonet-${network.nwid}-members.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = members.filter((m) => {
      if (filter === 'online' && !m.online) return false;
      if (filter === 'direct' && !(m.conStatus === 'DIRECT_LAN' || m.conStatus === 'DIRECT_WAN' || m.conStatus === 'CONTROLLER')) return false;
      if (filter === 'relay' && m.conStatus !== 'RELAY') return false;
      if (filter === 'offline' && m.online) return false;
      if (filter === 'pending' && m.authorized) return false;
      if (!q) return true;
      return (
        m.nodeId.toLowerCase().includes(q) ||
        m.name.toLowerCase().includes(q) ||
        m.description.toLowerCase().includes(q) ||
        m.notes.toLowerCase().includes(q) ||
        m.physicalAddress.toLowerCase().includes(q) ||
        m.ipAssignments.some((ip) => ip.toLowerCase().includes(q))
      );
    });

    const dir = sortPrefs.sortDir === 'desc' ? -1 : 1;
    const compareText = (a: string, b: string) =>
      a.localeCompare(b, 'zh-CN', { numeric: true, sensitivity: 'base' });

    return [...list].sort((a, b) => {
      if (sortPrefs.onlineFirst) {
        const ra = getStatusSortRank(a.conStatus);
        const rb = getStatusSortRank(b.conStatus);
        if (ra !== rb) return ra - rb;
      }

      if (sortPrefs.sortBy === 'name') {
        const nameA = a.name.trim();
        const nameB = b.name.trim();
        const descA = a.description.trim();
        const descB = b.description.trim();
        const primaryA = nameA || descA;
        const primaryB = nameB || descB;
        // Keep completely unnamed nodes at the bottom regardless of asc/desc
        if (!primaryA && primaryB) return 1;
        if (primaryA && !primaryB) return -1;
        if (primaryA && primaryB) {
          const cmpPrimary = compareText(primaryA, primaryB);
          if (cmpPrimary !== 0) return cmpPrimary * dir;
          if (descA !== descB) {
            const cmpDesc = compareText(descA, descB);
            if (cmpDesc !== 0) return cmpDesc * dir;
          }
        }
        return a.nodeId.localeCompare(b.nodeId);
      }

      const cmpNode = a.nodeId.localeCompare(b.nodeId);
      return cmpNode * dir;
    });
  }, [members, filter, search, sortPrefs]);

  const canWrite = network.permissions.canWrite;
  const tagDefs = Object.entries(network.tagsByName || {});
  const capDefs = Object.entries(network.capabilitiesByName || {});

  const renderSortIcon = (col: MemberSortBy) => {
    if (sortPrefs.sortBy !== col) {
      return <ArrowUpDown size={12} style={{ opacity: 0.45 }} />;
    }
    return sortPrefs.sortDir === 'asc' ? <ArrowUp size={12} /> : <ArrowDown size={12} />;
  };

  return (
    <div>
      {/* Toolbar & Filters */}
      <div className="toolbar">
        <div className="toolbar-group">
          <div style={{ position: 'relative', width: 250 }}>
            <Search size={14} style={{ position: 'absolute', left: 10, top: 10, color: 'var(--text-muted)' }} />
            <input
              className="input"
              style={{ paddingLeft: 32 }}
              placeholder="搜索节点 ID、名称、IP、备注..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>

          <div className="filter-pills">
            <button className={`filter-pill ${filter === 'all' ? 'active' : ''}`} onClick={() => setFilter('all')}>
              全部 ({summary.total})
            </button>
            <button className={`filter-pill ${filter === 'online' ? 'active' : ''}`} onClick={() => setFilter('online')}>
              在线 ({summary.online})
            </button>
            <button className={`filter-pill ${filter === 'direct' ? 'active' : ''}`} onClick={() => setFilter('direct')}>
              直连 ({summary.direct})
            </button>
            <button className={`filter-pill ${filter === 'relay' ? 'active' : ''}`} onClick={() => setFilter('relay')}>
              中继 ({summary.relay})
            </button>
            <button className={`filter-pill ${filter === 'offline' ? 'active' : ''}`} onClick={() => setFilter('offline')}>
              离线 ({summary.offline})
            </button>
            {summary.pending > 0 && (
              <button className={`filter-pill ${filter === 'pending' ? 'active' : ''}`} onClick={() => setFilter('pending')}>
                待授权 ({summary.pending})
              </button>
            )}
            <button className={`filter-pill ${filter === 'stashed' ? 'active' : ''}`} onClick={() => setFilter('stashed')}>
              已隐藏 ({summary.stashed})
            </button>
          </div>
        </div>

        <div className="toolbar-group">
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <select
              className="select input-sm"
              style={{ width: 'auto', minWidth: 128 }}
              aria-label="成员排序方式"
              value={sortPrefs.sortBy}
              onChange={(e) => updateSortPrefs({ sortBy: e.target.value as MemberSortBy })}
            >
              <option value="nodeId">按节点地址排序</option>
              <option value="name">按名称 / 描述排序</option>
            </select>
            <button
              className="btn btn-sm"
              type="button"
              onClick={() => updateSortPrefs({ sortDir: sortPrefs.sortDir === 'asc' ? 'desc' : 'asc' })}
              title={sortPrefs.sortDir === 'asc' ? '当前升序，点击切换为降序' : '当前降序，点击切换为升序'}
            >
              {sortPrefs.sortDir === 'asc' ? <ArrowUpNarrowWide size={13} /> : <ArrowDownWideNarrow size={13} />}
              {sortPrefs.sortDir === 'asc' ? '升序' : '降序'}
            </button>
            <button
              type="button"
              className={`filter-pill ${sortPrefs.onlineFirst ? 'active' : ''}`}
              onClick={() => updateSortPrefs({ onlineFirst: !sortPrefs.onlineFirst })}
              title="开启后将直连在线节点置于最上方，中继次之，离线在最下方；同状态内按所选字段稳定排序"
            >
              在线置顶
            </button>
          </div>
          <span
            className={`badge ${telemetryExtended ? 'badge-ok' : 'badge-off'}`}
            title={
              telemetryExtended
                ? '已检测到控制器扩展心跳接口，直连与中继设备均按网络精确计时'
                : '标准 ZeroTierOne 兼容模式：直连基于 path.lastReceive 精确追踪并自动过滤 243–500s 离线僵尸状态'
            }
          >
            {telemetryExtended ? '扩展心跳精确模式' : '标准精确状态机'}
          </span>
          <button className="btn btn-sm" onClick={() => load(true)} title="立即与控制器同步">
            <RefreshCw size={13} /> 同步
          </button>
          <button className="btn btn-sm" onClick={exportCSV} title="导出 CSV">
            <Download size={13} /> 导出
          </button>
          {canWrite && (
            <button className="btn btn-primary btn-sm" onClick={() => setShowAddMember(true)}>
              <Plus size={13} /> 添加节点
            </button>
          )}
        </div>
      </div>

      {/* Member Table */}
      <div className="card">
        <div className="table-wrap">
          {loading ? (
            <div className="empty-state">正在同步成员列表...</div>
          ) : filtered.length === 0 ? (
            <div className="empty-state">
              <p>当前筛选条件下暂无设备成员。</p>
              <p style={{ fontSize: 12.5 }}>
                在客户端执行 <code className="mono">zerotier-cli join {network.nwid}</code> 后将自动出现在此列表。
              </p>
            </div>
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th style={{ width: 52, textAlign: 'center' }}>授权</th>
                  <th style={{ width: 124 }}>
                    <button
                      type="button"
                      className={`th-sort-btn ${sortPrefs.sortBy === 'nodeId' ? 'active' : ''}`}
                      onClick={() => toggleColumnSort('nodeId')}
                      title="点击按节点地址排序或切换升降序"
                    >
                      <span>节点地址</span>
                      {renderSortIcon('nodeId')}
                    </button>
                  </th>
                  <th style={{ minWidth: 200 }}>
                    <button
                      type="button"
                      className={`th-sort-btn ${sortPrefs.sortBy === 'name' ? 'active' : ''}`}
                      onClick={() => toggleColumnSort('name')}
                      title="点击按名称 / 描述排序或切换升降序"
                    >
                      <span>名称 / 描述</span>
                      {renderSortIcon('name')}
                    </button>
                  </th>
                  <th style={{ minWidth: 165 }}>状态 / 离线时长</th>
                  <th style={{ minWidth: 185 }}>托管 IP</th>
                  <th style={{ minWidth: 150 }}>物理 IP / 版本</th>
                  <th style={{ width: 105, textAlign: 'right' }}>操作</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((m) => {
                  const expanded = expandedId === m.nodeId;
                  return (
                    <React.Fragment key={m.nodeId}>
                      <tr className={!m.authorized && !m.deleted ? 'row-unauth' : ''}>
                        <td style={{ textAlign: 'center' }}>
                          {!m.deleted ? (
                            <input
                              type="checkbox"
                              checked={m.authorized}
                              disabled={!canWrite}
                              onChange={(e) =>
                                updateMember(m.nodeId, { authorized: e.target.checked }, e.target.checked ? `已授权 ${m.name || m.nodeId}` : `已取消授权 ${m.name || m.nodeId}`)
                              }
                              style={{ width: 17, height: 17, accentColor: 'var(--accent)', cursor: canWrite ? 'pointer' : 'not-allowed' }}
                              title={m.authorized ? '点击取消授权' : '点击授权加入网络'}
                            />
                          ) : (
                            <span className="badge badge-off">隐藏</span>
                          )}
                        </td>

                        <td>
                          <CopyMono value={m.nodeId} />
                          {m.activeBridge && (
                            <div style={{ marginTop: 3 }}>
                              <span className="badge badge-info" style={{ fontSize: 10.5 }}>网桥</span>
                            </div>
                          )}
                        </td>

                        <td>
                          <InlineMemberField
                            value={m.name}
                            placeholder="点击设置设备名称"
                            bold
                            disabled={!canWrite}
                            onSave={(val) => updateMember(m.nodeId, { name: val }, '名称已保存')}
                          />
                          <InlineMemberField
                            value={m.description}
                            placeholder="添加简短描述..."
                            disabled={!canWrite}
                            onSave={(val) => updateMember(m.nodeId, { description: val }, '描述已保存')}
                          />
                          {m.notations.length > 0 && (
                            <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', marginTop: 4 }}>
                              {m.notations.map((nt) => (
                                <span
                                  key={nt.id}
                                  style={{
                                    fontSize: 11,
                                    padding: '1px 6px',
                                    borderRadius: 4,
                                    background: nt.color + '22',
                                    color: nt.color,
                                    border: `1px solid ${nt.color}55`,
                                    fontWeight: 600,
                                  }}
                                >
                                  {nt.name}
                                </span>
                              ))}
                            </div>
                          )}
                        </td>

                        <td>
                          <MemberStatusCell
                            status={m.conStatus}
                            latency={m.latency}
                            lastSeenMs={m.lastSeenMs}
                            nowMs={nowMs}
                          />
                        </td>

                        <td>
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4, alignItems: 'center' }}>
                            {m.ipAssignments.map((ip) => (
                              <span key={ip} className="ip-chip">
                                {ip}
                                {canWrite && (
                                  <button onClick={() => handleRemoveIP(m, ip)} title="移除此 IP">
                                    <X size={11} />
                                  </button>
                                )}
                              </span>
                            ))}
                            {canWrite && addIpFor === m.nodeId ? (
                              <span style={{ display: 'inline-flex', gap: 4, alignItems: 'center' }}>
                                <input
                                  className="input input-sm mono"
                                  style={{ width: 120 }}
                                  autoFocus
                                  placeholder="10.x.x.x"
                                  value={newIpVal}
                                  onChange={(e) => setNewIpVal(e.target.value)}
                                  onKeyDown={(e) => {
                                    if (e.key === 'Enter') handleAddIP(m);
                                    if (e.key === 'Escape') setAddIpFor(null);
                                  }}
                                />
                                <button className="btn btn-primary btn-sm" onClick={() => handleAddIP(m)}>加</button>
                                <button className="btn btn-ghost btn-sm" onClick={() => setAddIpFor(null)}>×</button>
                              </span>
                            ) : canWrite ? (
                              <span style={{ display: 'inline-flex', gap: 2 }}>
                                <button
                                  className="btn btn-ghost btn-sm"
                                  style={{ padding: '2px 6px' }}
                                  onClick={() => { setAddIpFor(m.nodeId); setNewIpVal(''); }}
                                  title="手动添加静态 IP"
                                >
                                  <Plus size={12} />
                                </button>
                                <button
                                  className="btn btn-ghost btn-sm"
                                  style={{ padding: '2px 6px' }}
                                  onClick={() => updateMember(m.nodeId, { autoAssignNewIp: true }, '已从地址池自动分配 IP')}
                                  title="从地址池自动分配一个空闲 IPv4"
                                >
                                  <Sparkles size={12} />
                                </button>
                              </span>
                            ) : null}
                          </div>
                        </td>

                        <td>
                          <div className="mono" style={{ fontSize: 12 }}>{m.physicalAddress || '—'}</div>
                          <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                            {m.version ? `v${m.version}` : '版本未知'}
                          </div>
                        </td>

                        <td style={{ textAlign: 'right' }}>
                          <div style={{ display: 'inline-flex', gap: 3 }}>
                            <button
                              className={`btn btn-ghost btn-icon ${expanded ? 'active' : ''}`}
                              style={expanded ? { background: 'var(--bg-active)', color: 'var(--accent-text)' } : undefined}
                              onClick={() => setExpandedId(expanded ? null : m.nodeId)}
                              title="高级设备设置（网桥 / 标签 / 权限组 / 备注）"
                            >
                              <Wrench size={14} />
                            </button>
                            <button
                              className="btn btn-ghost btn-icon"
                              onClick={() => openHistory(m)}
                              title="查看上下线历史记录"
                            >
                              <History size={14} />
                            </button>
                            {canWrite && !m.deleted && (
                              <button className="btn btn-ghost btn-icon" onClick={() => handleStash(m)} title="隐藏设备">
                                <Archive size={14} />
                              </button>
                            )}
                            {canWrite && m.deleted && (
                              <button className="btn btn-ghost btn-icon" onClick={() => handleRestore(m)} title="恢复设备">
                                <RotateCcw size={14} />
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>

                      {/* Classic ZeroTier Central Wrench Expandable Drawer */}
                      {expanded && (
                        <tr className="row-expanded">
                          <td colSpan={7}>
                            <MemberAdvancedDrawer
                              member={m}
                              canWrite={canWrite}
                              notations={network.notations}
                              tagDefs={tagDefs}
                              capDefs={capDefs}
                              onUpdate={(patch, msg) => updateMember(m.nodeId, patch, msg)}
                              onDeletePermanent={() => handleDeletePermanent(m)}
                            />
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Add Member Modal */}
      {showAddMember && (
        <Modal
          title="手动预添加 / 授权节点"
          onClose={() => setShowAddMember(false)}
          footer={
            <>
              <button className="btn" onClick={() => setShowAddMember(false)}>取消</button>
              <button className="btn btn-primary" onClick={handleAddMember}>添加节点</button>
            </>
          }
        >
          <form onSubmit={handleAddMember}>
            <div className="field">
              <label>ZeroTier 节点 ID（10 位十六进制）*</label>
              <input
                className="input mono"
                required
                maxLength={10}
                autoFocus
                placeholder="例如：8056c2e21c"
                value={addNodeId}
                onChange={(e) => setAddNodeId(e.target.value)}
              />
            </div>
            <div className="field">
              <label>设备名称（可选）</label>
              <input className="input" placeholder="例如：北京机房-主节点" value={addNodeName} onChange={(e) => setAddNodeName(e.target.value)} />
            </div>
            <label className="checkbox-row">
              <input type="checkbox" checked={addNodeAuth} onChange={(e) => setAddNodeAuth(e.target.checked)} />
              <span>添加时立即授予入网权限</span>
            </label>
          </form>
        </Modal>
      )}

      {/* Member Status History Modal */}
      {historyNode && (
        <Modal
          title={`上下线状态记录 — ${historyNode.name || historyNode.nodeId}`}
          onClose={() => setHistoryNode(null)}
          large
        >
          <div style={{ marginBottom: 12, fontSize: 12.5, color: 'var(--text-muted)', display: 'flex', gap: 16, flexWrap: 'wrap' }}>
            <span>节点 ID：<code className="mono">{historyNode.nodeId}</code></span>
            <span>最后在线：{formatTimestamp(historyNode.lastSeenMs)}</span>
            <span>创建时间：{formatTimestamp(historyNode.creationTimeMs)}</span>
          </div>
          {historyEvents.length === 0 ? (
            <div className="empty-state">暂无该设备的状态变更记录。</div>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>时间</th>
                    <th>状态变化</th>
                    <th>物理地址</th>
                    <th>延迟</th>
                  </tr>
                </thead>
                <tbody>
                  {historyEvents.map((ev) => {
                    const fm = STATUS_LABELS[ev.fromStatus] || STATUS_LABELS.OFFLINE;
                    const tm = STATUS_LABELS[ev.toStatus] || STATUS_LABELS.OFFLINE;
                    return (
                      <tr key={ev.id}>
                        <td className="mono" style={{ fontSize: 12 }}>{formatTimestamp(ev.createdAt)}</td>
                        <td>
                          <span className={`badge ${fm.cls}`}>{fm.label}</span>
                          <span style={{ margin: '0 6px', color: 'var(--text-muted)' }}>→</span>
                          <span className={`badge ${tm.cls}`}>{tm.label}</span>
                        </td>
                        <td className="mono" style={{ fontSize: 12 }}>{ev.physicalAddress || '—'}</td>
                        <td className="mono" style={{ fontSize: 12 }}>{ev.latency >= 0 ? `${ev.latency} ms` : '—'}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Modal>
      )}
    </div>
  );
}

function InlineMemberField({
  value,
  placeholder,
  bold,
  disabled,
  onSave,
}: {
  value: string;
  placeholder: string;
  bold?: boolean;
  disabled?: boolean;
  onSave: (v: string) => void;
}) {
  const [val, setVal] = useState(value);
  useEffect(() => setVal(value), [value]);

  const commit = () => {
    if (val.trim() !== value.trim()) {
      onSave(val.trim());
    }
  };

  return (
    <input
      className="inline-edit-input"
      style={{
        fontWeight: bold ? 600 : 400,
        fontSize: bold ? 13.5 : 12,
        color: bold ? 'var(--text-primary)' : 'var(--text-muted)',
      }}
      disabled={disabled}
      value={val}
      placeholder={placeholder}
      onChange={(e) => setVal(e.target.value)}
      onBlur={commit}
      onKeyDown={(e) => {
        if (e.key === 'Enter') (e.target as HTMLInputElement).blur();
      }}
    />
  );
}

function MemberAdvancedDrawer({
  member,
  canWrite,
  notations,
  tagDefs,
  capDefs,
  onUpdate,
  onDeletePermanent,
}: {
  member: MemberItem;
  canWrite: boolean;
  notations: { id: number; name: string; color: string }[];
  tagDefs: [string, { id: number; default: number | null; enums: Record<string, number>; flags: Record<string, number> }][];
  capDefs: [string, { id: number; default: boolean }][];
  onUpdate: (patch: Record<string, unknown>, msg?: string) => void;
  onDeletePermanent: () => void;
}) {
  const [notes, setNotes] = useState(member.notes || '');
  useEffect(() => setNotes(member.notes || ''), [member.notes]);

  const assignedNotationIds = new Set(member.notations.map((n) => n.id));
  const assignedCaps = new Set(member.capabilities || []);
  const tagMap = new Map<number, number>(member.tags || []);

  const toggleNotation = (id: number) => {
    const next = new Set(assignedNotationIds);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    onUpdate({ notationIds: Array.from(next) }, '标签已更新');
  };

  const toggleCap = (capId: number) => {
    const next = new Set(assignedCaps);
    if (next.has(capId)) next.delete(capId);
    else next.add(capId);
    onUpdate({ capabilities: Array.from(next) }, '流量规则权限组已更新');
  };

  const setTagValue = (tagId: number, val: number) => {
    const next = new Map(tagMap);
    next.set(tagId, val);
    onUpdate({ tags: Array.from(next.entries()) }, '流量规则 Tag 已更新');
  };

  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 18 }}>
      <div>
        <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 10 }}>ZeroTier 节点属性</div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
          <label className="checkbox-row">
            <input
              type="checkbox"
              disabled={!canWrite}
              checked={member.activeBridge}
              onChange={(e) => onUpdate({ activeBridge: e.target.checked }, '网桥配置已更新')}
            />
            <span>允许以太网桥接 (Allow Ethernet Bridging)</span>
          </label>
          <label className="checkbox-row">
            <input
              type="checkbox"
              disabled={!canWrite}
              checked={member.noAutoAssignIps}
              onChange={(e) => onUpdate({ noAutoAssignIps: e.target.checked }, '自动分配设置已更新')}
            />
            <span>禁止自动分配 IP (Do Not Auto-Assign IPs)</span>
          </label>
          <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 4 }}>
            <div>最后在线：{formatTimestamp(member.lastSeenMs)}</div>
            <div>最后授权：{formatTimestamp(member.lastAuthorizedTimeMs)}</div>
            <div>加入时间：{formatTimestamp(member.creationTimeMs)} · 修订号 #{member.revision}</div>
          </div>
        </div>
      </div>

      <div>
        <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 10 }}>分组标签与流量规则权限</div>
        {notations.length > 0 && (
          <div style={{ marginBottom: 10 }}>
            <div style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 5 }}>自定义彩色标签</div>
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              {notations.map((nt) => {
                const active = assignedNotationIds.has(nt.id);
                return (
                  <button
                    key={nt.id}
                    type="button"
                    disabled={!canWrite}
                    onClick={() => toggleNotation(nt.id)}
                    style={{
                      padding: '3px 9px',
                      borderRadius: 999,
                      fontSize: 12,
                      cursor: 'pointer',
                      border: `1px solid ${active ? nt.color : 'var(--border-strong)'}`,
                      background: active ? nt.color + '26' : 'var(--bg-surface)',
                      color: active ? nt.color : 'var(--text-secondary)',
                      fontWeight: active ? 600 : 400,
                    }}
                  >
                    {nt.name}
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {capDefs.length > 0 && (
          <div style={{ marginBottom: 10 }}>
            <div style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 5 }}>Flow Rules 权限组 (Capabilities)</div>
            <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
              {capDefs.map(([cName, c]) => (
                <label key={c.id} className="checkbox-row" style={{ fontSize: 12.5 }}>
                  <input type="checkbox" disabled={!canWrite} checked={assignedCaps.has(c.id)} onChange={() => toggleCap(c.id)} />
                  <span className="mono">{cName} (#{c.id})</span>
                </label>
              ))}
            </div>
          </div>
        )}

        {tagDefs.length > 0 && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>Flow Rules 标签 (Tags)</div>
            {tagDefs.map(([tName, t]) => {
              const cur = tagMap.get(t.id) ?? t.default ?? 0;
              const enumEntries = Object.entries(t.enums || {});
              return (
                <div key={t.id} style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span className="mono" style={{ fontSize: 12, minWidth: 90 }}>{tName}</span>
                  {enumEntries.length > 0 ? (
                    <select
                      className="select input-sm"
                      disabled={!canWrite}
                      value={cur}
                      onChange={(e) => setTagValue(t.id, Number(e.target.value))}
                    >
                      <option value={0}>0 (默认/无)</option>
                      {enumEntries.map(([eName, eVal]) => (
                        <option key={eName} value={eVal}>{eName} ({eVal})</option>
                      ))}
                    </select>
                  ) : (
                    <input
                      className="input input-sm mono"
                      type="number"
                      disabled={!canWrite}
                      defaultValue={cur}
                      onBlur={(e) => setTagValue(t.id, Number(e.target.value) || 0)}
                    />
                  )}
                </div>
              );
            })}
          </div>
        )}

        {notations.length === 0 && capDefs.length === 0 && tagDefs.length === 0 && (
          <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            可在「高级设置」中创建自定义标签，或在「流量规则」中定义 `tag` / `cap`。
          </div>
        )}
      </div>

      <div>
        <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 8 }}>管理员私密备注</div>
        <textarea
          className="textarea"
          style={{ minHeight: 72, fontSize: 12.5 }}
          disabled={!canWrite}
          placeholder="记录设备物理位置、机柜编号、责任人等信息（仅平台可见）..."
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
        />
        <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 8 }}>
          {canWrite && (
            <button className="btn btn-sm btn-primary" onClick={() => onUpdate({ notes }, '备注已保存')}>
              保存备注
            </button>
          )}
          {canWrite && (
            <button className="btn btn-sm btn-ghost" style={{ color: 'var(--danger)' }} onClick={onDeletePermanent}>
              <Trash2 size={13} /> 永久删除节点
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
