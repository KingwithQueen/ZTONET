// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

import React, { useCallback, useEffect, useState } from 'react';
import {
  ArrowLeft,
  Code2,
  Globe,
  Lock,
  Route as RouteIcon,
  Settings,
  Sliders,
  Users,
} from 'lucide-react';
import { NetworkDetail, UILayout, api } from '../api/client';
import { CollapsibleSection, CopyMono, useToast } from '../components/UI';
import { MembersSection } from './network/MembersSection';
import {
  AdvancedSection,
  BasicSettingsSection,
  FlowRulesSection,
  IpAndRoutesSection,
} from './network/NetworkSections';

type ModernTab = 'members' | 'routes' | 'rules' | 'settings';

export function NetworkDetailPage({
  nwid,
  layout,
  sseTick,
  onBack,
}: {
  nwid: string;
  layout: UILayout;
  sseTick: number;
  onBack: () => void;
}) {
  const { push } = useToast();
  const [network, setNetwork] = useState<NetworkDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [tab, setTab] = useState<ModernTab>('members');

  // Classic single-page collapsible state (mirrors classic my.zerotier.com/network/<id>)
  const [classicOpen, setClassicOpen] = useState({
    basic: true,
    routes: true,
    members: true,
    rules: false,
    advanced: false,
  });

  const load = useCallback(async () => {
    try {
      const res = await api<NetworkDetail>(`/api/networks/${nwid}`);
      setNetwork(res);
    } catch (e) {
      push((e as Error).message, 'err');
    } finally {
      setLoading(false);
    }
  }, [nwid, push]);

  useEffect(() => {
    load();
  }, [load]);

  if (loading && !network) {
    return <div className="empty-state">正在加载网络配置...</div>;
  }
  if (!network) {
    return (
      <div className="empty-state">
        <p>无法加载该网络</p>
        <button className="btn" onClick={onBack}><ArrowLeft size={14} /> 返回网络列表</button>
      </div>
    );
  }

  const toggleAllClassic = (open: boolean) => {
    setClassicOpen({ basic: open, routes: open, members: open, rules: open, advanced: open });
  };

  return (
    <div>
      {/* Compact Network Header */}
      <div className="page-header">
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 6 }}>
            <button className="btn btn-ghost btn-sm" onClick={onBack} style={{ paddingLeft: 4 }}>
              <ArrowLeft size={14} /> 返回列表
            </button>
            <span className={`badge ${network.private ? 'badge-off' : 'badge-relay'}`}>
              {network.private ? <><Lock size={11} /> 私有网络</> : <><Globe size={11} /> 公开网络</>}
            </span>
            {network.orgName && <span className="badge badge-info">组织：{network.orgName}</span>}
          </div>
          <h1 className="page-title">
            <span>{network.name || '未命名网络'}</span>
            <CopyMono value={network.nwid} title="点击复制 Network ID" />
          </h1>
          {network.description && <p className="page-desc">{network.description}</p>}
        </div>
      </div>

      {/* Mode 1: Modern New ZeroTier Central Tabbed Layout */}
      {layout === 'modern' ? (
        <div>
          <div className="tabs">
            <button className={`tab-btn ${tab === 'members' ? 'active' : ''}`} onClick={() => setTab('members')}>
              <Users size={15} /> 成员设备
            </button>
            <button className={`tab-btn ${tab === 'routes' ? 'active' : ''}`} onClick={() => setTab('routes')}>
              <RouteIcon size={15} /> 路由与 IP 分配
            </button>
            <button className={`tab-btn ${tab === 'rules' ? 'active' : ''}`} onClick={() => setTab('rules')}>
              <Code2 size={15} /> 流量规则
            </button>
            <button className={`tab-btn ${tab === 'settings' ? 'active' : ''}`} onClick={() => setTab('settings')}>
              <Settings size={15} /> 基本与高级设置
            </button>
          </div>

          {tab === 'members' && <MembersSection network={network} sseTick={sseTick} />}

          {tab === 'routes' && (
            <div className="card">
              <div className="card-body">
                <IpAndRoutesSection network={network} onRefresh={load} />
              </div>
            </div>
          )}

          {tab === 'rules' && (
            <div className="card">
              <div className="card-body">
                <FlowRulesSection network={network} onRefresh={load} />
              </div>
            </div>
          )}

          {tab === 'settings' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
              <div className="card">
                <div className="card-header"><h2 className="card-title"><Sliders size={15} /> 基本设置</h2></div>
                <div className="card-body">
                  <BasicSettingsSection network={network} onRefresh={load} />
                </div>
              </div>
              <div className="card">
                <div className="card-header"><h2 className="card-title"><Settings size={15} /> 高级设置与扩展</h2></div>
                <div className="card-body">
                  <AdvancedSection network={network} onRefresh={load} onDeleted={onBack} />
                </div>
              </div>
            </div>
          )}
        </div>
      ) : (
        /* Mode 2: Classic Legacy ZeroTier Central (my.zerotier.com) Single-Page Collapsible Layout */
        <div>
          <div className="classic-anchor-bar">
            <div className="toolbar-group" style={{ fontSize: 12.5 }}>
              <span style={{ color: 'var(--text-muted)', fontWeight: 600 }}>快速定位：</span>
              <a href="#sec-basic" className="filter-pill" style={{ textDecoration: 'none' }}>基本设置</a>
              <a href="#sec-routes" className="filter-pill" style={{ textDecoration: 'none' }}>路由与 IP</a>
              <a href="#sec-members" className="filter-pill" style={{ textDecoration: 'none' }}>成员设备</a>
              <a href="#sec-rules" className="filter-pill" style={{ textDecoration: 'none' }}>流量规则</a>
              <a href="#sec-advanced" className="filter-pill" style={{ textDecoration: 'none' }}>高级管理</a>
            </div>
            <div className="toolbar-group">
              <button className="btn btn-ghost btn-sm" onClick={() => toggleAllClassic(true)}>全部展开</button>
              <button className="btn btn-ghost btn-sm" onClick={() => toggleAllClassic(false)}>全部收起</button>
            </div>
          </div>

          <CollapsibleSection
            id="sec-basic"
            title="设置 (Settings)"
            subtitle="网络标识、名称描述与访问控制"
            open={classicOpen.basic}
            onToggle={() => setClassicOpen((s) => ({ ...s, basic: !s.basic }))}
          >
            <BasicSettingsSection network={network} onRefresh={load} />
          </CollapsibleSection>

          <CollapsibleSection
            id="sec-routes"
            title="高级网络配置 — 路由、IPv4 / IPv6 与 DNS"
            subtitle="托管路由、简易/自定义地址池及内网 DNS 推送"
            open={classicOpen.routes}
            onToggle={() => setClassicOpen((s) => ({ ...s, routes: !s.routes }))}
          >
            <IpAndRoutesSection network={network} onRefresh={load} />
          </CollapsibleSection>

          <CollapsibleSection
            id="sec-members"
            title="成员列表 (Members)"
            subtitle="设备授权、托管 IP、精确直连/中继状态与离线时长追踪"
            open={classicOpen.members}
            onToggle={() => setClassicOpen((s) => ({ ...s, members: !s.members }))}
          >
            <MembersSection network={network} sseTick={sseTick} />
          </CollapsibleSection>

          <CollapsibleSection
            id="sec-rules"
            title="流量规则 (Flow Rules)"
            subtitle="分布式 L2/L3 防火墙规则编辑器与内置编译器"
            open={classicOpen.rules}
            onToggle={() => setClassicOpen((s) => ({ ...s, rules: !s.rules }))}
          >
            <FlowRulesSection network={network} onRefresh={load} />
          </CollapsibleSection>

          <CollapsibleSection
            id="sec-advanced"
            title="高级管理、标签与 Webhook"
            subtitle="MTU、多播广播、自定义成员标签、事件 Webhook 与网络转移/删除"
            open={classicOpen.advanced}
            onToggle={() => setClassicOpen((s) => ({ ...s, advanced: !s.advanced }))}
          >
            <AdvancedSection network={network} onRefresh={load} onDeleted={onBack} />
          </CollapsibleSection>
        </div>
      )}
    </div>
  );
}
