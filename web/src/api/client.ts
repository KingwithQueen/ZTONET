// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

export type UserRole = 'SUPER_ADMIN' | 'ADMIN' | 'USER' | 'READ_ONLY';
export type UILayout = 'modern' | 'classic';
export type UITheme = 'light' | 'dark' | 'system';
export type ConnectionStatus = 'CONTROLLER' | 'DIRECT_LAN' | 'DIRECT_WAN' | 'RELAY' | 'OFFLINE';

export interface User {
  id: string;
  username: string;
  name: string;
  email: string;
  role: UserRole;
  adminNetworkScope?: 'ALL' | 'SELECTED';
  isActive: boolean;
  twoFactorEnabled: boolean;
  uiLayout: UILayout;
  uiTheme: UITheme;
  lastLoginAt?: string;
  createdAt: string;
  userGroupId?: number | null;
  expiresAt?: string | null;
}

export interface NetworkBrief {
  nwid: string;
  name: string;
  authorName: string;
  orgName: string;
  organizationId: string;
}

export interface MailTemplateVar {
  name: string;
  label: string;
  sample: string;
}

export interface MailTemplateItem {
  key: string;
  name: string;
  description: string;
  hasActionButton: boolean;
  variables: MailTemplateVar[];
  subject: string;
  title: string;
  bodyHtml: string;
  actionText: string;
  defaultSubject: string;
  defaultTitle: string;
  defaultBodyHtml: string;
  defaultActionText: string;
  isCustomized: boolean;
  updatedAt?: string;
}

export interface BootstrapInfo {
  needsSetup: boolean;
  siteName: string;
  enableRegistration: boolean;
  welcomeMessageEnabled: boolean;
  welcomeMessageTitle: string;
  welcomeMessageBody: string;
  oidcEnabled: boolean;
  oidcProviderName: string;
  version: string;
}

export interface ControllerHealth {
  reachable: boolean;
  address: string;
  version: string;
  online: boolean;
  databaseReady: boolean;
  telemetryExtended: boolean;
  peerCount: number;
  controllerClockMs: number;
  lastSyncAt: string;
  lastError?: string;
}

export interface NetworkSummary {
  nwid: string;
  name: string;
  description: string;
  authorId?: string;
  authorName?: string;
  organizationId?: string;
  orgName?: string;
  createdAt?: string;
  totalMembers: number;
  authorizedCount: number;
  onlineCount: number;
  pendingCount: number;
  private?: boolean;
  cidr?: string;
}

export interface NotationItem {
  id: number;
  name: string;
  color: string;
  description?: string;
}

export interface MemberItem {
  nodeId: string;
  nwid: string;
  name: string;
  description: string;
  notes: string;
  authorized: boolean;
  deleted: boolean;
  ipAssignments: string[];
  noAutoAssignIps: boolean;
  activeBridge: boolean;
  tags: [number, number][];
  capabilities: number[];
  revision: number;
  version: string;
  online: boolean;
  conStatus: ConnectionStatus;
  physicalAddress: string;
  latency: number;
  lastSeenMs: number;
  lastOnlineAtMs: number;
  lastOfflineAtMs: number;
  offlineDurationMs: number;
  offlineDurationText: string;
  lastAuthorizedTimeMs: number;
  creationTimeMs: number;
  notations: NotationItem[];
}

export interface NetworkDetail {
  nwid: string;
  name: string;
  description: string;
  authorId: string;
  organizationId: string;
  orgName: string;
  createdAt: string;
  private: boolean;
  enableBroadcast: boolean;
  multicastLimit: number;
  mtu: number;
  revision: number;
  v4AssignMode: { zt: boolean };
  v6AssignMode: { zt: boolean; rfc4193: boolean; '6plane': boolean };
  ipAssignmentPools: { ipRangeStart: string; ipRangeEnd: string }[];
  routes: { target: string; via: string | null; notes: string }[];
  dns: { domain: string; servers: string[] };
  flowRuleSource: string;
  rules: Record<string, unknown>[];
  tagsByName: Record<string, { id: number; default: number | null; enums: Record<string, number>; flags: Record<string, number> }>;
  capabilitiesByName: Record<string, { id: number; default: boolean }>;
  notations: NotationItem[];
  permissions: { canRead: boolean; canWrite: boolean; canAdmin: boolean };
}

export class ApiError extends Error {
  status: number;
  data: Record<string, unknown>;
  constructor(status: number, message: string, data: Record<string, unknown> = {}) {
    super(message);
    this.status = status;
    this.data = data;
  }
}

export async function api<T = Record<string, unknown>>(
  path: string,
  opts: { method?: string; body?: unknown; isFormData?: boolean } = {},
): Promise<T> {
  const headers: Record<string, string> = {};
  let body: BodyInit | undefined;
  if (opts.body !== undefined) {
    if (opts.isFormData && opts.body instanceof FormData) {
      body = opts.body;
    } else {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(opts.body);
    }
  }
  const resp = await fetch(path, {
    method: opts.method ?? 'GET',
    headers,
    body,
    credentials: 'same-origin',
  });
  const text = await resp.text();
  let json: Record<string, unknown> = {};
  if (text) {
    try {
      json = JSON.parse(text);
    } catch {
      json = { error: text };
    }
  }
  if (!resp.ok) {
    throw new ApiError(resp.status, String(json.error || `请求失败 (${resp.status})`), json);
  }
  return json as T;
}

export function formatOfflineDuration(lastSeenMs: number, nowMs = Date.now()): string {
  if (!lastSeenMs || lastSeenMs <= 0) return '从未上线';
  const diff = Math.max(0, nowMs - lastSeenMs);
  if (diff < 60_000) return '刚刚离线';
  const mins = Math.floor(diff / 60_000);
  if (mins < 60) return `已离线 ${mins} 分钟`;
  const hours = Math.floor(mins / 60);
  const remMins = mins % 60;
  if (hours < 24) {
    return remMins > 0 ? `已离线 ${hours} 小时 ${remMins} 分` : `已离线 ${hours} 小时`;
  }
  const days = Math.floor(hours / 24);
  const remHours = hours % 24;
  if (days < 30 && remHours > 0) return `已离线 ${days} 天 ${remHours} 小时`;
  return `已离线 ${days} 天`;
}

export function formatTimestamp(msOrIso?: number | string | null): string {
  if (!msOrIso) return '—';
  const d = typeof msOrIso === 'number' ? new Date(msOrIso) : new Date(msOrIso);
  if (Number.isNaN(d.getTime()) || d.getTime() <= 0) return '—';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const ROLE_LABELS: Record<UserRole, { label: string; cls: string }> = {
  SUPER_ADMIN: { label: '超级管理员', cls: 'badge-gold' },
  ADMIN: { label: '管理员', cls: 'badge-info' },
  USER: { label: '普通用户', cls: 'badge-off' },
  READ_ONLY: { label: '只读用户', cls: 'badge-off' },
};

export const ORG_ROLE_LABELS: Record<string, string> = {
  OWNER: '所有者',
  ADMIN: '组织管理员',
  USER: '成员',
  READ_ONLY: '只读',
};

export const STATUS_LABELS: Record<ConnectionStatus, { label: string; cls: string }> = {
  CONTROLLER: { label: '控制器本机', cls: 'badge-gold' },
  DIRECT_LAN: { label: '直连 · 内网', cls: 'badge-lan' },
  DIRECT_WAN: { label: '直连 · 公网', cls: 'badge-ok' },
  RELAY: { label: '中继', cls: 'badge-relay' },
  OFFLINE: { label: '离线', cls: 'badge-off' },
};

export const EASY_IPV4_CIDRS = [
  '10.147.17.0/24', '10.147.18.0/24', '10.147.19.0/24', '10.147.20.0/24',
  '10.244.0.0/16', '172.22.0.0/16', '172.25.0.0/16', '172.28.0.0/16',
  '192.168.191.0/24', '192.168.192.0/24', '192.168.193.0/24', '192.168.195.0/24',
];

export const FLOW_RULE_TEMPLATES = [
  {
    name: '默认规则（允许 IPv4/IPv6/ARP）',
    source: `# 允许 IPv4、IPv6 与 ARP 流量（ZeroTier 官方默认规则）
drop
  not ethertype ipv4
  and not ethertype arp
  and not ethertype ipv6
;

accept;
`,
  },
  {
    name: '仅允许 SSH / HTTP / HTTPS 与 Ping',
    source: `# 仅允许 IPv4/IPv6/ARP
drop
  not ethertype ipv4
  and not ethertype arp
  and not ethertype ipv6
;

# 放行 ARP 和 ICMP (Ping)
accept ethertype arp;
accept ipprotocol icmp;
accept ipprotocol icmp6;

# 放行常用端口 (22 / 80 / 443)
accept ipprotocol tcp and dport 22;
accept ipprotocol tcp and dport 80;
accept ipprotocol tcp and dport 443;

# 允许已建立连接的 TCP 回包
accept ipprotocol tcp and chr tcp_ack;

# 拦截其余流量
drop;
`,
  },
  {
    name: '按部门 Tag 隔离（仅同部门或管理员互通）',
    source: `# 定义部门标签（成员可在成员列表中选择枚举值）
tag department
  id 1000
  default 0
  enum 100 dev
  enum 200 ops
  enum 300 finance
;

# 定义全通权限组（可在成员列表中勾选授予管理员节点）
cap superuser
  id 1
  accept;
;

drop
  not ethertype ipv4
  and not ethertype arp
  and not ethertype ipv6
;

# 放行同部门节点间的流量（标签值差为 0 且不为 0）
accept tdiff department 0 and not tseq department 0;

drop;
`,
  },
];
