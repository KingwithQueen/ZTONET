// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertCircle,
  CheckCircle2,
  Cpu,
  Network as NetworkIcon,
  Plus,
  RefreshCw,
  Server,
  ShieldAlert,
} from 'lucide-react';
import {
  ConnectionStatus,
  ControllerHealth,
  NetworkSummary,
  STATUS_LABELS,
  api,
  formatTimestamp,
} from '../api/client';
import { CopyMono, useToast } from '../components/UI';

interface DashboardData {
  controller: ControllerHealth;
  stats: {
    totalNetworks: number;
    totalMembers: number;
    onlineMembers: number;
    offlineMembers: number;
    directMembers: number;
    relayMembers: number;
    pendingMembers: number;
  };
  networks: NetworkSummary[];
  pendingDevices: {
    nwid: string;
    networkName: string;
    nodeId: string;
    name: string;
    physicalAddress: string;
    conStatus: ConnectionStatus;
    creationTimeMs: number;
  }[];
  recentEvents: {
    id: number;
    nwid: string;
    networkName: string;
    nodeId: string;
    memberName: string;
    fromStatus: ConnectionStatus;
    toStatus: ConnectionStatus;
    physicalAddress: string;
    latency: number;
    createdAt: string;
  }[];
}

export function DashboardPage({
  onOpenNetwork,
  onNavigate,
  sseTick,
}: {
  onOpenNetwork: (nwid: string) => void;
  onNavigate: (path: string) => void;
  sseTick: number;
}) {
  const { push } = useToast();
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    try {
      const res = await api<DashboardData>('/api/dashboard');
      setData(res);
    } catch {
      // handled silently on background refresh
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load, sseTick]);

  const quickAuthorize = async (nwid: string, nodeId: string) => {
    try {
      await api(`/api/networks/${nwid}/members/${nodeId}`, {
        method: 'PUT',
        body: { authorized: true },
      });
      push(`已授权节点 ${nodeId}`, 'ok');
      load();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  if (loading && !data) {
    return <div className="empty-state">正在加载控制器概览...</div>;
  }

  const ctrl = data?.controller;
  const stats = data?.stats;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">控制器概览</h1>
          <p className="page-desc">实时监控 ZeroTierOne 控制器运行状态、在线设备拓扑与待授权请求</p>
        </div>
        <div className="toolbar-group">
          <button className="btn" onClick={load}>
            <RefreshCw size={14} /> 刷新
          </button>
          <button className="btn btn-primary" onClick={() => onNavigate('/networks?create=1')}>
            <Plus size={14} /> 创建网络
          </button>
        </div>
      </div>

      {ctrl && !ctrl.reachable && (
        <div className="alert alert-danger">
          <AlertCircle size={16} style={{ flexShrink: 0, marginTop: 2 }} />
          <div>
            <strong>无法连接到 ZeroTierOne 控制器</strong>：{ctrl.lastError || '请检查 zerotier-one 服务及控制器密钥配置。'}
          </div>
        </div>
      )}

      <div className="metrics-grid">
        <div className="metric-card">
          <div className="metric-label">
            <span>控制器状态</span>
            <Server size={14} />
          </div>
          <div className="metric-value" style={{ fontSize: 18, display: 'flex', alignItems: 'center', gap: 8 }}>
            <span className={`badge ${ctrl?.reachable ? 'badge-ok' : 'badge-danger'}`}>
              <span className="badge-dot" />
              {ctrl?.reachable ? '运行正常' : '连接中断'}
            </span>
          </div>
          <div className="metric-sub mono">
            {ctrl?.reachable
              ? `ID: ${ctrl.address} · v${ctrl.version}`
              : '请检查本地 9993 端口'}
          </div>
        </div>

        <div className="metric-card">
          <div className="metric-label">
            <span>虚拟网络总数</span>
            <NetworkIcon size={14} />
          </div>
          <div className="metric-value">{stats?.totalNetworks ?? 0}</div>
          <div className="metric-sub">已登记总节点 {stats?.totalMembers ?? 0} 台</div>
        </div>

        <div className="metric-card">
          <div className="metric-label">
            <span>在线设备</span>
            <Activity size={14} />
          </div>
          <div className="metric-value" style={{ color: 'var(--ok)' }}>
            {stats?.onlineMembers ?? 0}
          </div>
          <div className="metric-sub">
            直连 {stats?.directMembers ?? 0} · 中继 {stats?.relayMembers ?? 0} · 离线 {stats?.offlineMembers ?? 0}
          </div>
        </div>

        <div className="metric-card">
          <div className="metric-label">
            <span>待授权设备</span>
            <ShieldAlert size={14} />
          </div>
          <div className="metric-value" style={{ color: (stats?.pendingMembers ?? 0) > 0 ? 'var(--accent)' : 'var(--text-primary)' }}>
            {stats?.pendingMembers ?? 0}
          </div>
          <div className="metric-sub">
            {ctrl?.telemetryExtended ? '采集模式：扩展心跳精确模式' : '采集模式：标准精确状态机'}
          </div>
        </div>
      </div>

      {/* Pending Authorizations Quick Queue */}
      {data && data.pendingDevices.length > 0 && (
        <div className="card" style={{ marginBottom: 18 }}>
          <div className="card-header">
            <h2 className="card-title">
              <ShieldAlert size={16} style={{ color: 'var(--accent)' }} />
              待授权设备 ({data.pendingDevices.length})
            </h2>
          </div>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>节点 ID</th>
                  <th>所属网络</th>
                  <th>名称</th>
                  <th>物理地址</th>
                  <th>发现时间</th>
                  <th style={{ textAlign: 'right' }}>快速操作</th>
                </tr>
              </thead>
              <tbody>
                {data.pendingDevices.map((d) => (
                  <tr key={`${d.nwid}-${d.nodeId}`} className="row-unauth">
                    <td><CopyMono value={d.nodeId} /></td>
                    <td>
                      <a href={`/networks/${d.nwid}`} onClick={(e) => { e.preventDefault(); onOpenNetwork(d.nwid); }}>
                        {d.networkName || d.nwid}
                      </a>
                    </td>
                    <td>{d.name || <span style={{ color: 'var(--text-muted)' }}>未命名</span>}</td>
                    <td className="mono">{d.physicalAddress || '—'}</td>
                    <td className="mono" style={{ fontSize: 12 }}>{formatTimestamp(d.creationTimeMs)}</td>
                    <td style={{ textAlign: 'right' }}>
                      <button className="btn btn-primary btn-sm" onClick={() => quickAuthorize(d.nwid, d.nodeId)}>
                        <CheckCircle2 size={13} /> 立即授权
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(380px, 1fr))', gap: 16 }}>
        {/* Network Quick List */}
        <div className="card">
          <div className="card-header">
            <h2 className="card-title"><NetworkIcon size={15} /> 我的网络</h2>
            <button className="btn btn-ghost btn-sm" onClick={() => onNavigate('/networks')}>查看全部</button>
          </div>
          <div className="table-wrap">
            {data && data.networks.length > 0 ? (
              <table className="table">
                <thead>
                  <tr>
                    <th>网络名称 / ID</th>
                    <th>在线 / 总数</th>
                    <th>待授权</th>
                  </tr>
                </thead>
                <tbody>
                  {data.networks.slice(0, 8).map((n) => (
                    <tr key={n.nwid} style={{ cursor: 'pointer' }} onClick={() => onOpenNetwork(n.nwid)}>
                      <td>
                        <div style={{ fontWeight: 600 }}>{n.name || '未命名网络'}</div>
                        <div className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>{n.nwid}</div>
                      </td>
                      <td>
                        <span style={{ color: 'var(--ok)', fontWeight: 600 }}>{n.onlineCount}</span>
                        <span style={{ color: 'var(--text-muted)' }}> / {n.totalMembers}</span>
                      </td>
                      <td>
                        {n.pendingCount > 0 ? (
                          <span className="badge badge-relay">{n.pendingCount} 待审</span>
                        ) : (
                          <span style={{ color: 'var(--text-muted)' }}>0</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <div className="empty-state">暂无虚拟网络，点击右上角「创建网络」立即开始。</div>
            )}
          </div>
        </div>

        {/* Recent Status Changes */}
        <div className="card">
          <div className="card-header">
            <h2 className="card-title"><Cpu size={15} /> 最近设备状态变动</h2>
          </div>
          <div className="table-wrap">
            {data && data.recentEvents.length > 0 ? (
              <table className="table">
                <thead>
                  <tr>
                    <th>设备</th>
                    <th>状态变更</th>
                    <th>时间</th>
                  </tr>
                </thead>
                <tbody>
                  {data.recentEvents.slice(0, 10).map((ev) => {
                    const fromM = STATUS_LABELS[ev.fromStatus] || STATUS_LABELS.OFFLINE;
                    const toM = STATUS_LABELS[ev.toStatus] || STATUS_LABELS.OFFLINE;
                    return (
                      <tr key={ev.id}>
                        <td>
                          <div style={{ fontWeight: 500 }}>{ev.memberName || ev.nodeId}</div>
                          <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{ev.nodeId} · {ev.networkName}</div>
                        </td>
                        <td>
                          <span className={`badge ${fromM.cls}`} style={{ fontSize: 11 }}>{fromM.label}</span>
                          <span style={{ margin: '0 4px', color: 'var(--text-muted)' }}>→</span>
                          <span className={`badge ${toM.cls}`} style={{ fontSize: 11 }}>{toM.label}</span>
                        </td>
                        <td className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                          {formatTimestamp(ev.createdAt)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            ) : (
              <div className="empty-state">暂无状态变动记录，设备上线或离线后将自动记录。</div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
