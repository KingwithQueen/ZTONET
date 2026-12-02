// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

import React, { createContext, useCallback, useContext, useState } from 'react';
import { Check, ChevronDown, ChevronRight, Copy, Crown, Shield, X } from 'lucide-react';
import {
  ConnectionStatus,
  ROLE_LABELS,
  STATUS_LABELS,
  UserRole,
  formatOfflineDuration,
  formatTimestamp,
} from '../api/client';

interface ToastMsg {
  id: number;
  text: string;
  kind: 'info' | 'ok' | 'err';
}

const ToastCtx = createContext<{ push: (text: string, kind?: 'info' | 'ok' | 'err') => void }>({
  push: () => {},
});

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [items, setItems] = useState<ToastMsg[]>([]);
  const push = useCallback((text: string, kind: 'info' | 'ok' | 'err' = 'info') => {
    const id = Date.now() + Math.random();
    setItems((prev) => [...prev.slice(-4), { id, text, kind }]);
    setTimeout(() => {
      setItems((prev) => prev.filter((t) => t.id !== id));
    }, 3600);
  }, []);

  return (
    <ToastCtx.Provider value={{ push }}>
      {children}
      <div className="toast-stack">
        {items.map((t) => (
          <div key={t.id} className={`toast ${t.kind === 'ok' ? 'toast-ok' : t.kind === 'err' ? 'toast-err' : ''}`}>
            {t.text}
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}

export function useToast() {
  return useContext(ToastCtx);
}

export function CopyMono({ value, title }: { value: string; title?: string }) {
  const [copied, setCopied] = useState(false);
  const { push } = useToast();

  const onCopy = (e: React.MouseEvent) => {
    e.stopPropagation();
    navigator.clipboard?.writeText(value).then(() => {
      setCopied(true);
      push(`已复制：${value}`, 'ok');
      setTimeout(() => setCopied(false), 1400);
    });
  };

  return (
    <span className="copy-mono" onClick={onCopy} title={title || '点击复制'}>
      <span>{value}</span>
      {copied ? <Check size={12} style={{ color: 'var(--ok-dot)' }} /> : <Copy size={12} style={{ opacity: 0.55 }} />}
    </span>
  );
}

export function RoleBadge({ role }: { role: UserRole }) {
  const meta = ROLE_LABELS[role] || { label: role, cls: 'badge-off' };
  return (
    <span className={`badge ${meta.cls}`}>
      {role === 'SUPER_ADMIN' && <Crown size={12} />}
      {role === 'ADMIN' && <Shield size={12} />}
      {meta.label}
    </span>
  );
}

export function MemberStatusCell({
  status,
  latency,
  lastSeenMs,
  nowMs,
}: {
  status: ConnectionStatus;
  latency: number;
  lastSeenMs: number;
  nowMs: number;
}) {
  const meta = STATUS_LABELS[status] || STATUS_LABELS.OFFLINE;
  const online = status !== 'OFFLINE';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
        <span className={`badge ${meta.cls}`} title={`最后在线：${formatTimestamp(lastSeenMs)}`}>
          <span className="badge-dot" />
          {meta.label}
        </span>
        {online && latency >= 0 && status !== 'CONTROLLER' && (
          <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
            {latency} ms
          </span>
        )}
      </div>
      {!online && (
        <span
          style={{ fontSize: 11.5, color: 'var(--text-muted)' }}
          title={lastSeenMs > 0 ? `最后在线时间：${formatTimestamp(lastSeenMs)}` : '该设备尚未连接过控制器'}
        >
          {formatOfflineDuration(lastSeenMs, nowMs)}
        </span>
      )}
    </div>
  );
}

export function Modal({
  title,
  onClose,
  children,
  footer,
  large,
}: {
  title: string;
  onClose: () => void;
  children: React.ReactNode;
  footer?: React.ReactNode;
  large?: boolean;
}) {
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className={`modal-panel ${large ? 'modal-lg' : ''}`} onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>{title}</h3>
          <button className="btn btn-ghost btn-icon" onClick={onClose} aria-label="关闭">
            <X size={16} />
          </button>
        </div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-footer">{footer}</div>}
      </div>
    </div>
  );
}

export function CollapsibleSection({
  id,
  title,
  subtitle,
  badge,
  open,
  onToggle,
  children,
}: {
  id: string;
  title: string;
  subtitle?: string;
  badge?: React.ReactNode;
  open: boolean;
  onToggle: () => void;
  children: React.ReactNode;
}) {
  return (
    <section id={id} className={`classic-section ${open ? 'open' : ''}`}>
      <div className="classic-section-head" onClick={onToggle}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          {open ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
          <div>
            <div style={{ fontWeight: 600, fontSize: 15, display: 'flex', alignItems: 'center', gap: 8 }}>
              {title}
              {badge}
            </div>
            {subtitle && <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>{subtitle}</div>}
          </div>
        </div>
        <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>{open ? '收起' : '展开'}</span>
      </div>
      {open && <div className="classic-section-body">{children}</div>}
    </section>
  );
}
