// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

import React, { useEffect, useState } from 'react';
import { CheckCircle2, Code2, Plus, Save, Trash2, Webhook as WebhookIcon } from 'lucide-react';
import {
  EASY_IPV4_CIDRS,
  FLOW_RULE_TEMPLATES,
  NetworkDetail,
  api,
  formatTimestamp,
} from '../../api/client';
import { CopyMono, useToast } from '../../components/UI';

// ===== 1. Basic Settings Section =====
export function BasicSettingsSection({
  network,
  onRefresh,
}: {
  network: NetworkDetail;
  onRefresh: () => void;
}) {
  const { push } = useToast();
  const [name, setName] = useState(network.name);
  const [desc, setDesc] = useState(network.description);
  const [isPrivate, setIsPrivate] = useState(network.private);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setName(network.name);
    setDesc(network.description);
    setIsPrivate(network.private);
  }, [network]);

  const save = async () => {
    setSaving(true);
    try {
      await api(`/api/networks/${network.nwid}`, {
        method: 'PUT',
        body: { name, description: desc, private: isPrivate },
      });
      push('基本设置已保存', 'ok');
      onRefresh();
    } catch (e) {
      push((e as Error).message, 'err');
    } finally {
      setSaving(false);
    }
  };

  const canWrite = network.permissions.canWrite;

  return (
    <div className="form-grid">
      <div>
        <div className="field">
          <label>网络 ID (Network ID)</label>
          <div style={{ padding: '7px 10px', background: 'var(--bg-subtle)', borderRadius: 6, border: '1px solid var(--border)' }}>
            <CopyMono value={network.nwid} />
          </div>
          <div className="field-hint">客户端加入命令：<code className="mono">zerotier-cli join {network.nwid}</code></div>
        </div>
        <div className="field">
          <label>网络名称</label>
          <input className="input" disabled={!canWrite} value={name} onChange={(e) => setName(e.target.value)} />
        </div>
        <div className="field">
          <label>网络描述</label>
          <input className="input" disabled={!canWrite} value={desc} onChange={(e) => setDesc(e.target.value)} placeholder="添加网络用途说明..." />
        </div>
      </div>

      <div>
        <div className="field">
          <label>访问控制 (Access Control)</label>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginTop: 4 }}>
            <label className="checkbox-row">
              <input type="radio" name={`priv-${network.nwid}`} disabled={!canWrite} checked={isPrivate} onChange={() => setIsPrivate(true)} />
              <div>
                <strong>私有网络（Private，推荐）</strong>
                <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>设备加入后必须经管理员手动勾选授权才能接入通信</div>
              </div>
            </label>
            <label className="checkbox-row">
              <input type="radio" name={`priv-${network.nwid}`} disabled={!canWrite} checked={!isPrivate} onChange={() => setIsPrivate(false)} />
              <div>
                <strong>公开网络（Public）</strong>
                <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>任何知道 Network ID 的设备都可直接接入并获得 IP</div>
              </div>
            </label>
          </div>
        </div>

        {canWrite && (
          <button className="btn btn-primary" onClick={save} disabled={saving} style={{ marginTop: 6 }}>
            <Save size={14} /> {saving ? '保存中...' : '保存基本设置'}
          </button>
        )}
      </div>
    </div>
  );
}

// ===== 2. IP Auto-Assign, Managed Routes & DNS Section =====
export function IpAndRoutesSection({
  network,
  onRefresh,
}: {
  network: NetworkDetail;
  onRefresh: () => void;
}) {
  const { push } = useToast();
  const canWrite = network.permissions.canWrite;

  // Routes state
  const [routes, setRoutes] = useState(network.routes);
  const [newTarget, setNewTarget] = useState('');
  const [newVia, setNewVia] = useState('');
  const [newNotes, setNewNotes] = useState('');

  // IPv4 pools state
  const [v4Mode, setV4Mode] = useState<'easy' | 'advanced'>('easy');
  const [v4Auto, setV4Auto] = useState(network.v4AssignMode?.zt ?? true);
  const [pools, setPools] = useState(network.ipAssignmentPools || []);
  const [poolStart, setPoolStart] = useState('');
  const [poolEnd, setPoolEnd] = useState('');

  // IPv6 state
  const [v6, setV6] = useState(network.v6AssignMode || { zt: false, rfc4193: false, '6plane': false });

  // DNS state
  const [dnsDomain, setDnsDomain] = useState(network.dns?.domain || '');
  const [dnsServersText, setDnsServersText] = useState((network.dns?.servers || []).join('\n'));

  useEffect(() => {
    setRoutes(network.routes || []);
    setV4Auto(network.v4AssignMode?.zt ?? true);
    setPools(network.ipAssignmentPools || []);
    setV6(network.v6AssignMode || { zt: false, rfc4193: false, '6plane': false });
    setDnsDomain(network.dns?.domain || '');
    setDnsServersText((network.dns?.servers || []).join('\n'));
  }, [network]);

  const applyEasyCIDR = async (cidr: string) => {
    try {
      await api(`/api/networks/${network.nwid}/ipv4-easy`, { method: 'POST', body: { cidr } });
      push(`已切换到网段 ${cidr}`, 'ok');
      onRefresh();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const savePoolsAndV4V6 = async (nextPools = pools, nextV4 = v4Auto, nextV6 = v6) => {
    try {
      await api(`/api/networks/${network.nwid}`, {
        method: 'PUT',
        body: {
          v4AssignMode: { zt: nextV4 },
          v6AssignMode: nextV6,
          ipAssignmentPools: nextPools,
        },
      });
      push('IP 分配配置已更新', 'ok');
      onRefresh();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const addPool = () => {
    if (!poolStart.trim() || !poolEnd.trim()) return;
    const next = [...pools, { ipRangeStart: poolStart.trim(), ipRangeEnd: poolEnd.trim() }];
    setPools(next);
    setPoolStart('');
    setPoolEnd('');
    savePoolsAndV4V6(next, v4Auto, v6);
  };

  const removePool = (idx: number) => {
    const next = pools.filter((_, i) => i !== idx);
    setPools(next);
    savePoolsAndV4V6(next, v4Auto, v6);
  };

  const saveRoutes = async (nextRoutes: typeof routes) => {
    try {
      await api(`/api/networks/${network.nwid}/routes`, {
        method: 'PUT',
        body: { routes: nextRoutes },
      });
      push('托管路由已同步到控制器', 'ok');
      onRefresh();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const addRoute = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTarget.trim()) return;
    const next = [...routes, { target: newTarget.trim(), via: newVia.trim() || null, notes: newNotes.trim() }];
    setRoutes(next);
    setNewTarget('');
    setNewVia('');
    setNewNotes('');
    saveRoutes(next);
  };

  const saveDNS = async () => {
    const servers = dnsServersText.split(/[\n,; ]+/).map((s) => s.trim()).filter(Boolean);
    try {
      await api(`/api/networks/${network.nwid}/dns`, {
        method: 'PUT',
        body: { domain: dnsDomain.trim(), servers },
      });
      push('DNS 配置已保存', 'ok');
      onRefresh();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const currentLanCIDR = routes.find((r) => !r.via)?.target || '';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {/* Managed Routes */}
      <div>
        <h3 style={{ margin: '0 0 10px', fontSize: 14.5 }}>托管路由 (Managed Routes)</h3>
        <div className="table-wrap" style={{ border: '1px solid var(--border)', borderRadius: 8, marginBottom: 10 }}>
          <table className="table">
            <thead>
              <tr>
                <th>目标网段 (Destination)</th>
                <th>下一跳网关 (Via)</th>
                <th>备注说明</th>
                {canWrite && <th style={{ width: 60, textAlign: 'right' }}>操作</th>}
              </tr>
            </thead>
            <tbody>
              {routes.length === 0 ? (
                <tr><td colSpan={4} style={{ textAlign: 'center', color: 'var(--text-muted)' }}>暂未定义托管路由</td></tr>
              ) : (
                routes.map((rt, idx) => (
                  <tr key={`${rt.target}-${rt.via}-${idx}`}>
                    <td className="mono" style={{ fontWeight: 600 }}>{rt.target}</td>
                    <td className="mono">{rt.via || <span style={{ color: 'var(--text-muted)' }}>(直连 LAN)</span>}</td>
                    <td style={{ color: 'var(--text-secondary)' }}>{rt.notes || '—'}</td>
                    {canWrite && (
                      <td style={{ textAlign: 'right' }}>
                        <button
                          className="btn btn-ghost btn-icon"
                          style={{ color: 'var(--danger)' }}
                          onClick={() => {
                            const next = routes.filter((_, i) => i !== idx);
                            setRoutes(next);
                            saveRoutes(next);
                          }}
                        >
                          <Trash2 size={14} />
                        </button>
                      </td>
                    )}
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        {canWrite && (
          <form onSubmit={addRoute} style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr auto', gap: 8 }}>
            <input className="input mono" placeholder="目标 CIDR，如 192.168.1.0/24" value={newTarget} onChange={(e) => setNewTarget(e.target.value)} />
            <input className="input mono" placeholder="Via 网关 IP（直连留空）" value={newVia} onChange={(e) => setNewVia(e.target.value)} />
            <input className="input" placeholder="备注（如：公司内网出口）" value={newNotes} onChange={(e) => setNewNotes(e.target.value)} />
            <button className="btn btn-primary" type="submit"><Plus size={14} /> 添加路由</button>
          </form>
        )}
      </div>

      {/* IPv4 Auto-Assign */}
      <div style={{ borderTop: '1px solid var(--border)', paddingTop: 18 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12, flexWrap: 'wrap', gap: 8 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
            <h3 style={{ margin: 0, fontSize: 14.5 }}>IPv4 自动分配</h3>
            <label className="checkbox-row">
              <input
                type="checkbox"
                disabled={!canWrite}
                checked={v4Auto}
                onChange={(e) => {
                  setV4Auto(e.target.checked);
                  savePoolsAndV4V6(pools, e.target.checked, v6);
                }}
              />
              <span>启用自动从地址池分配</span>
            </label>
          </div>
          <div className="segmented">
            <button type="button" className={v4Mode === 'easy' ? 'active' : ''} onClick={() => setV4Mode('easy')}>简易模式</button>
            <button type="button" className={v4Mode === 'advanced' ? 'active' : ''} onClick={() => setV4Mode('advanced')}>高级地址池</button>
          </div>
        </div>

        {v4Mode === 'easy' ? (
          <div>
            <div className="cidr-grid">
              {EASY_IPV4_CIDRS.map((c) => (
                <button
                  key={c}
                  type="button"
                  disabled={!canWrite}
                  className={`cidr-card ${currentLanCIDR === c ? 'active' : ''}`}
                  onClick={() => applyEasyCIDR(c)}
                >
                  {c}
                </button>
              ))}
            </div>
            <div className="field-hint" style={{ marginTop: 8 }}>
              点击网段将自动更新直连路由与 IPv4 地址池（同时保留已设置的 Via 网关路由）。
            </div>
          </div>
        ) : (
          <div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginBottom: 10 }}>
              {pools.map((p, idx) => (
                <div key={idx} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '7px 12px', background: 'var(--bg-subtle)', borderRadius: 6 }}>
                  <span className="mono">{p.ipRangeStart}  —  {p.ipRangeEnd}</span>
                  {canWrite && (
                    <button className="btn btn-ghost btn-sm" style={{ color: 'var(--danger)' }} onClick={() => removePool(idx)}>
                      <Trash2 size={13} /> 移除
                    </button>
                  )}
                </div>
              ))}
              {pools.length === 0 && <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>暂未配置地址池</div>}
            </div>
            {canWrite && (
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr auto', gap: 8 }}>
                <input className="input mono" placeholder="起始 IP，如 10.147.20.1" value={poolStart} onChange={(e) => setPoolStart(e.target.value)} />
                <input className="input mono" placeholder="结束 IP，如 10.147.20.254" value={poolEnd} onChange={(e) => setPoolEnd(e.target.value)} />
                <button className="btn btn-primary" onClick={addPool}><Plus size={14} /> 添加地址池</button>
              </div>
            )}
          </div>
        )}
      </div>

      {/* IPv6 & DNS side-by-side */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 20, borderTop: '1px solid var(--border)', paddingTop: 18 }}>
        <div>
          <h3 style={{ margin: '0 0 10px', fontSize: 14.5 }}>IPv6 自动分配</h3>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <label className="checkbox-row">
              <input
                type="checkbox"
                disabled={!canWrite}
                checked={v6.rfc4193}
                onChange={(e) => {
                  const next = { ...v6, rfc4193: e.target.checked };
                  setV6(next);
                  savePoolsAndV4V6(pools, v4Auto, next);
                }}
              />
              <span>ZeroTier RFC4193 (/128 每设备唯一 ULA 地址)</span>
            </label>
            <label className="checkbox-row">
              <input
                type="checkbox"
                disabled={!canWrite}
                checked={v6['6plane']}
                onChange={(e) => {
                  const next = { ...v6, '6plane': e.target.checked };
                  setV6(next);
                  savePoolsAndV4V6(pools, v4Auto, next);
                }}
              />
              <span>ZeroTier 6PLANE (/80 每设备独立子网，适合 Docker/K8s)</span>
            </label>
            <label className="checkbox-row">
              <input
                type="checkbox"
                disabled={!canWrite}
                checked={v6.zt}
                onChange={(e) => {
                  const next = { ...v6, zt: e.target.checked };
                  setV6(next);
                  savePoolsAndV4V6(pools, v4Auto, next);
                }}
              />
              <span>从自定义 IPv6 地址池自动分配</span>
            </label>
          </div>
        </div>

        <div>
          <h3 style={{ margin: '0 0 10px', fontSize: 14.5 }}>DNS 推送配置</h3>
          <div className="field">
            <label>搜索域 (Search Domain)</label>
            <input className="input mono" disabled={!canWrite} placeholder="例如：internal.corp" value={dnsDomain} onChange={(e) => setDnsDomain(e.target.value)} />
          </div>
          <div className="field">
            <label>DNS 服务器 IP（每行一个）</label>
            <textarea className="textarea mono" style={{ minHeight: 68 }} disabled={!canWrite} placeholder={'10.147.20.1\n10.147.20.2'} value={dnsServersText} onChange={(e) => setDnsServersText(e.target.value)} />
          </div>
          {canWrite && (
            <button className="btn btn-primary btn-sm" onClick={saveDNS}><Save size={13} /> 保存 DNS</button>
          )}
        </div>
      </div>
    </div>
  );
}

// ===== 3. Flow Rules Section =====
export function FlowRulesSection({
  network,
  onRefresh,
}: {
  network: NetworkDetail;
  onRefresh: () => void;
}) {
  const { push } = useToast();
  const canWrite = network.permissions.canWrite;
  const [source, setSource] = useState(network.flowRuleSource);
  const [checkResult, setCheckResult] = useState<{ ok: boolean; ruleCount?: number; capCount?: number; tagCount?: number; error?: string } | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => setSource(network.flowRuleSource), [network.flowRuleSource]);

  const compileCheck = async () => {
    try {
      const res = await api<{
        ok: boolean;
        error?: { line: number; column: number; message: string };
        result?: { rules: unknown[]; capabilities: unknown[]; tags: unknown[] };
      }>(`/api/networks/${network.nwid}/flow-rules/compile`, {
        method: 'POST',
        body: { source },
      });
      if (res.ok && res.result) {
        setCheckResult({
          ok: true,
          ruleCount: res.result.rules.length,
          capCount: res.result.capabilities.length,
          tagCount: res.result.tags.length,
        });
      } else if (res.error) {
        setCheckResult({
          ok: false,
          error: `第 ${res.error.line} 行第 ${res.error.column} 列：${res.error.message}`,
        });
      }
    } catch (e) {
      setCheckResult({ ok: false, error: (e as Error).message });
    }
  };

  const saveRules = async () => {
    setSaving(true);
    try {
      const res = await api<{ result: { rules: unknown[]; capabilities: unknown[]; tags: unknown[] } }>(
        `/api/networks/${network.nwid}/flow-rules`,
        { method: 'PUT', body: { source } },
      );
      setCheckResult({
        ok: true,
        ruleCount: res.result.rules.length,
        capCount: res.result.capabilities.length,
        tagCount: res.result.tags.length,
      });
      push('流量规则已编译并下发至所有在线节点', 'ok');
      onRefresh();
    } catch (e) {
      setCheckResult({ ok: false, error: (e as Error).message });
      push((e as Error).message, 'err');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div>
      <div className="toolbar">
        <div className="toolbar-group">
          <select
            className="select input-sm"
            style={{ width: 280 }}
            defaultValue=""
            disabled={!canWrite}
            onChange={(e) => {
              const idx = Number(e.target.value);
              if (!Number.isNaN(idx) && FLOW_RULE_TEMPLATES[idx]) {
                setSource(FLOW_RULE_TEMPLATES[idx].source);
                setCheckResult(null);
              }
              e.target.value = '';
            }}
          >
            <option value="">插入官方常用规则模板...</option>
            {FLOW_RULE_TEMPLATES.map((tpl, i) => (
              <option key={tpl.name} value={i}>{tpl.name}</option>
            ))}
          </select>
        </div>
        <div className="toolbar-group">
          <button className="btn btn-sm" onClick={compileCheck}><Code2 size={14} /> 语法编译校验</button>
          {canWrite && (
            <button className="btn btn-primary btn-sm" onClick={saveRules} disabled={saving}>
              <Save size={14} /> {saving ? '编译下发中...' : '保存并下发规则'}
            </button>
          )}
        </div>
      </div>

      {checkResult && (
        <div className={`alert ${checkResult.ok ? 'alert-ok' : 'alert-danger'}`}>
          {checkResult.ok ? (
            <>
              <CheckCircle2 size={15} />
              <span>编译通过：共生成 {checkResult.ruleCount} 条底层规则、{checkResult.capCount} 个权限组 (cap)、{checkResult.tagCount} 个标签定义 (tag)。</span>
            </>
          ) : (
            <span>编译失败：{checkResult.error}</span>
          )}
        </div>
      )}

      <textarea
        className="code-editor"
        spellCheck={false}
        disabled={!canWrite}
        value={source}
        onChange={(e) => setSource(e.target.value)}
      />

      <div style={{ marginTop: 12, fontSize: 12, color: 'var(--text-muted)' }}>
        使用 ZTONET 内置纯 Go ZeroTier 规则编译器即时编译，完整支持 <code>macro</code>、<code>tag</code>、<code>cap</code>、<code>ethertype</code>、<code>ipprotocol</code>、<code>sport/dport</code>、<code>chr</code>、<code>tee/redirect</code> 等全部官方语法。
      </div>
    </div>
  );
}

// ===== 4. Advanced Settings, Notations, Webhooks, Transfer & Danger Zone =====
export function AdvancedSection({
  network,
  onRefresh,
  onDeleted,
}: {
  network: NetworkDetail;
  onRefresh: () => void;
  onDeleted: () => void;
}) {
  const { push } = useToast();
  const canWrite = network.permissions.canWrite;
  const canAdmin = network.permissions.canAdmin;

  const [mtu, setMtu] = useState(network.mtu || 2800);
  const [mcast, setMcast] = useState(network.multicastLimit || 32);
  const [bcast, setBcast] = useState(network.enableBroadcast);

  // Notations
  const [ntName, setNtName] = useState('');
  const [ntColor, setNtColor] = useState('#D97706');

  // Webhooks
  const [hooks, setHooks] = useState<{ id: string; name: string; url: string; eventTypes: string[]; enabled: boolean; lastDeliveryAt: string; lastStatusCode: number }[]>([]);
  const [hkName, setHkName] = useState('');
  const [hkUrl, setHkUrl] = useState('');
  const [hkSecret, setHkSecret] = useState('');

  // Orgs for transfer
  const [orgs, setOrgs] = useState<{ id: string; name: string }[]>([]);
  const [transferOrg, setTransferOrg] = useState(network.organizationId || '');

  useEffect(() => {
    setMtu(network.mtu || 2800);
    setMcast(network.multicastLimit || 32);
    setBcast(network.enableBroadcast);
    setTransferOrg(network.organizationId || '');
  }, [network]);

  const loadHooks = async () => {
    try {
      const res = await api<{ webhooks: typeof hooks }>(`/api/networks/${network.nwid}/webhooks`);
      setHooks(res.webhooks || []);
    } catch { /* ignore */ }
  };

  useEffect(() => {
    loadHooks();
    api<{ organizations: { id: string; name: string }[] }>('/api/orgs')
      .then((r) => setOrgs(r.organizations || []))
      .catch(() => {});
  }, [network.nwid]);

  const saveL2 = async () => {
    try {
      await api(`/api/networks/${network.nwid}`, {
        method: 'PUT',
        body: { mtu: Number(mtu), multicastLimit: Number(mcast), enableBroadcast: bcast },
      });
      push('底层传输参数已保存', 'ok');
      onRefresh();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const addNotation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ntName.trim()) return;
    try {
      await api(`/api/networks/${network.nwid}/notations`, { method: 'POST', body: { name: ntName.trim(), color: ntColor } });
      setNtName('');
      push('自定义标签已创建', 'ok');
      onRefresh();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const delNotation = async (id: number) => {
    await api(`/api/networks/${network.nwid}/notations/${id}`, { method: 'DELETE' });
    push('标签已删除', 'ok');
    onRefresh();
  };

  const addWebhook = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api(`/api/networks/${network.nwid}/webhooks`, {
        method: 'POST',
        body: {
          name: hkName,
          url: hkUrl,
          secret: hkSecret,
          enabled: true,
          eventTypes: ['MEMBER_JOINED', 'MEMBER_ONLINE', 'MEMBER_OFFLINE', 'MEMBER_IP_CHANGED'],
        },
      });
      setHkName('');
      setHkUrl('');
      setHkSecret('');
      push('Webhook 已创建', 'ok');
      loadHooks();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const delWebhook = async (id: string) => {
    await api(`/api/networks/${network.nwid}/webhooks/${id}`, { method: 'DELETE' });
    push('Webhook 已删除', 'ok');
    loadHooks();
  };

  const doTransfer = async () => {
    try {
      await api(`/api/networks/${network.nwid}/transfer`, { method: 'POST', body: { organizationId: transferOrg } });
      push('网络归属已更新', 'ok');
      onRefresh();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  const doDeleteNetwork = async () => {
    if (!window.confirm(`确定永久删除网络「${network.name}」(${network.nwid})？此操作无法撤销！`)) return;
    try {
      await api(`/api/networks/${network.nwid}`, { method: 'DELETE' });
      push('网络已永久删除', 'ok');
      onDeleted();
    } catch (e) {
      push((e as Error).message, 'err');
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
      {/* MTU & Multicast */}
      <div className="form-grid">
        <div className="field">
          <label>MTU（默认 2800）</label>
          <input className="input mono" type="number" disabled={!canWrite} value={mtu} onChange={(e) => setMtu(Number(e.target.value))} />
        </div>
        <div className="field">
          <label>多播接收节点上限 (Multicast Limit)</label>
          <input className="input mono" type="number" disabled={!canWrite} value={mcast} onChange={(e) => setMcast(Number(e.target.value))} />
        </div>
        <div className="field" style={{ justifyContent: 'center' }}>
          <label className="checkbox-row">
            <input type="checkbox" disabled={!canWrite} checked={bcast} onChange={(e) => setBcast(e.target.checked)} />
            <span>启用以太网广播 (Enable Broadcast)</span>
          </label>
        </div>
      </div>
      {canWrite && (
        <div>
          <button className="btn btn-primary btn-sm" onClick={saveL2}><Save size={13} /> 保存传输参数</button>
        </div>
      )}

      {/* Custom Notations */}
      <div style={{ borderTop: '1px solid var(--border)', paddingTop: 18 }}>
        <h3 style={{ margin: '0 0 10px', fontSize: 14.5 }}>自定义成员标签 (Notations)</h3>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
          {network.notations.map((nt) => (
            <span
              key={nt.id}
              style={{
                display: 'inline-flex', alignItems: 'center', gap: 6,
                padding: '4px 10px', borderRadius: 999, fontSize: 12.5,
                background: nt.color + '22', color: nt.color, border: `1px solid ${nt.color}55`, fontWeight: 600,
              }}
            >
              {nt.name}
              {canWrite && (
                <button
                  onClick={() => delNotation(nt.id)}
                  style={{ border: 'none', background: 'transparent', color: nt.color, cursor: 'pointer', padding: 0 }}
                >
                  ×
                </button>
              )}
            </span>
          ))}
          {network.notations.length === 0 && <span style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>暂无标签</span>}
        </div>
        {canWrite && (
          <form onSubmit={addNotation} style={{ display: 'flex', gap: 8, maxWidth: 420 }}>
            <input className="input input-sm" placeholder="标签名（如：服务器 / 办公电脑）" value={ntName} onChange={(e) => setNtName(e.target.value)} />
            <input type="color" value={ntColor} onChange={(e) => setNtColor(e.target.value)} style={{ width: 42, height: 32, padding: 2, border: '1px solid var(--border-strong)', borderRadius: 6 }} />
            <button className="btn btn-sm btn-primary" type="submit">创建</button>
          </form>
        )}
      </div>

      {/* Webhooks */}
      {canAdmin && (
        <div style={{ borderTop: '1px solid var(--border)', paddingTop: 18 }}>
          <h3 style={{ margin: '0 0 10px', fontSize: 14.5, display: 'flex', alignItems: 'center', gap: 6 }}>
            <WebhookIcon size={15} /> 事件 Webhook 推送
          </h3>
          {hooks.length > 0 && (
            <div className="table-wrap" style={{ border: '1px solid var(--border)', borderRadius: 8, marginBottom: 10 }}>
              <table className="table">
                <thead>
                  <tr><th>名称</th><th>回调地址</th><th>最近投递</th><th style={{ width: 60 }}></th></tr>
                </thead>
                <tbody>
                  {hooks.map((h) => (
                    <tr key={h.id}>
                      <td style={{ fontWeight: 600 }}>{h.name}</td>
                      <td className="mono" style={{ fontSize: 12 }}>{h.url}</td>
                      <td style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                        {h.lastDeliveryAt ? `${formatTimestamp(h.lastDeliveryAt)} (HTTP ${h.lastStatusCode})` : '尚未触发'}
                      </td>
                      <td>
                        <button className="btn btn-ghost btn-icon" style={{ color: 'var(--danger)' }} onClick={() => delWebhook(h.id)}>
                          <Trash2 size={14} />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <form onSubmit={addWebhook} style={{ display: 'grid', gridTemplateColumns: '1fr 1.6fr 1fr auto', gap: 8 }}>
            <input className="input input-sm" placeholder="名称（如：企微/钉钉机器人）" value={hkName} onChange={(e) => setHkName(e.target.value)} />
            <input className="input input-sm mono" placeholder="https://example.com/webhook" value={hkUrl} onChange={(e) => setHkUrl(e.target.value)} />
            <input className="input input-sm" placeholder="签名 Secret（可选）" value={hkSecret} onChange={(e) => setHkSecret(e.target.value)} />
            <button className="btn btn-sm btn-primary" type="submit">添加</button>
          </form>
        </div>
      )}

      {/* Ownership transfer & Delete */}
      {canAdmin && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 16, borderTop: '1px solid var(--border)', paddingTop: 18 }}>
          <div>
            <h3 style={{ margin: '0 0 8px', fontSize: 14.5 }}>网络归属转移</h3>
            <div style={{ display: 'flex', gap: 8 }}>
              <select className="select input-sm" value={transferOrg} onChange={(e) => setTransferOrg(e.target.value)}>
                <option value="">个人网络</option>
                {orgs.map((o) => <option key={o.id} value={o.id}>组织：{o.name}</option>)}
              </select>
              <button className="btn btn-sm" onClick={doTransfer}>转移</button>
            </div>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-start', gap: 8 }}>
            <h3 style={{ margin: 0, fontSize: 14.5, color: 'var(--danger)' }}>危险操作</h3>
            <button className="btn btn-danger btn-sm" onClick={doDeleteNetwork}>
              <Trash2 size={14} /> 永久删除此网络
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
