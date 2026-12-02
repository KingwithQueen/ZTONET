// Copyright (C) 2026 ZTONET Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

import React, { useCallback, useEffect, useState } from 'react';
import {
  Building2,
  Columns2,
  LayoutDashboard,
  List,
  LogOut,
  Menu,
  Moon,
  Network as NetworkIcon,
  Settings,
  Shield,
  Sun,
  User as UserIcon,
} from 'lucide-react';
import {
  BootstrapInfo,
  ControllerHealth,
  UILayout,
  UITheme,
  User,
  api,
} from './api/client';
import { RoleBadge, ToastProvider, useToast } from './components/UI';
import { AuthScreen } from './pages/AuthPages';
import { DashboardPage } from './pages/DashboardPage';
import { NetworksPage } from './pages/NetworksPage';
import { NetworkDetailPage } from './pages/NetworkDetailPage';
import { OrganizationsPage } from './pages/OrganizationsPage';
import { AdminPage } from './pages/AdminPage';
import { ProfilePage } from './pages/ProfilePage';

function resolveEffectiveTheme(t: UITheme): 'light' | 'dark' {
  if (t === 'light' || t === 'dark') return t;
  return window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

function AppShell() {
  const { push } = useToast();
  const [bootstrap, setBootstrap] = useState<BootstrapInfo | null>(null);
  const [user, setUser] = useState<User | null>(null);
  const [authLoaded, setAuthLoaded] = useState(false);
  const [path, setPath] = useState(() => window.location.pathname);
  const [mobileMenu, setMobileMenu] = useState(false);

  const [layout, setLayout] = useState<UILayout>(() => {
    const saved = localStorage.getItem('ztonet_layout');
    return saved === 'classic' ? 'classic' : 'modern';
  });
  const [theme, setTheme] = useState<UITheme>(() => {
    const saved = localStorage.getItem('ztonet_theme');
    return saved === 'dark' || saved === 'light' || saved === 'system' ? saved : 'system';
  });

  const [health, setHealth] = useState<ControllerHealth | null>(null);
  const [sseTick, setSseTick] = useState(0);

  // Sync HTML data-theme attribute
  useEffect(() => {
    const apply = () => {
      document.documentElement.setAttribute('data-theme', resolveEffectiveTheme(theme));
    };
    apply();
    const mq = window.matchMedia?.('(prefers-color-scheme: dark)');
    mq?.addEventListener?.('change', apply);
    return () => mq?.removeEventListener?.('change', apply);
  }, [theme]);

  const navigate = useCallback((nextPath: string) => {
    window.history.pushState({}, '', nextPath);
    setPath(nextPath.split('?')[0]);
    setMobileMenu(false);
    window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
  }, []);

  useEffect(() => {
    const onPop = () => setPath(window.location.pathname);
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  const loadSession = useCallback(async () => {
    try {
      const boot = await api<BootstrapInfo>('/api/public/bootstrap');
      setBootstrap(boot);
      if (boot.siteName) {
        document.title = `${boot.siteName} — ZeroTier 控制器管理平台`;
      }
      if (!boot.needsSetup) {
        try {
          const me = await api<{ user: User }>('/api/me');
          setUser(me.user);
          if (me.user.uiLayout === 'classic' || me.user.uiLayout === 'modern') {
            setLayout(me.user.uiLayout);
            localStorage.setItem('ztonet_layout', me.user.uiLayout);
          }
          if (me.user.uiTheme === 'light' || me.user.uiTheme === 'dark' || me.user.uiTheme === 'system') {
            setTheme(me.user.uiTheme);
            localStorage.setItem('ztonet_theme', me.user.uiTheme);
          }
        } catch {
          setUser(null);
        }
      }
    } finally {
      setAuthLoaded(true);
    }
  }, []);

  useEffect(() => { loadSession(); }, [loadSession]);

  // Subscribe to Server-Sent Events (SSE) for real-time status & controller health
  useEffect(() => {
    if (!user) return;
    const es = new EventSource('/api/events');
    es.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === 'health' && msg.payload) {
          setHealth(msg.payload);
        } else if (msg.type === 'members_update') {
          setSseTick((n) => n + 1);
        }
      } catch { /* ignore malformed frame */ }
    };
    return () => es.close();
  }, [user]);

  const changeLayout = async (next: UILayout) => {
    setLayout(next);
    localStorage.setItem('ztonet_layout', next);
    if (user) {
      api('/api/me/preferences', { method: 'PUT', body: { uiLayout: next } }).catch(() => {});
    }
    push(next === 'classic' ? '已切换至经典旧版单页风格 (my.zerotier.com)' : '已切换至新版 ZeroTier Central 风格', 'info');
  };

  const changeTheme = async (next: UITheme) => {
    setTheme(next);
    localStorage.setItem('ztonet_theme', next);
    if (user) {
      api('/api/me/preferences', { method: 'PUT', body: { uiTheme: next } }).catch(() => {});
    }
  };

  const toggleThemeQuick = () => {
    const eff = resolveEffectiveTheme(theme);
    changeTheme(eff === 'dark' ? 'light' : 'dark');
  };

  const handleLogout = async () => {
    await api('/api/auth/logout', { method: 'POST' }).catch(() => {});
    setUser(null);
    navigate('/login');
  };

  if (!authLoaded || !bootstrap) {
    return <div className="auth-screen"><div style={{ color: 'var(--text-muted)' }}>正在加载 ZTONET...</div></div>;
  }

  // First-run setup gate
  if (bootstrap.needsSetup) {
    return (
      <AuthScreen
        bootstrap={bootstrap}
        mode="setup"
        onNavigate={navigate}
        onLoggedIn={(u) => {
          setBootstrap({ ...bootstrap, needsSetup: false });
          setUser(u);
          loadSession();
          navigate('/');
        }}
      />
    );
  }

  // Unauthenticated routes
  if (!user) {
    const authMode =
      path === '/register' ? 'register' :
      path === '/forgot-password' ? 'forgot' :
      path === '/reset-password' ? 'reset' : 'login';
    return (
      <AuthScreen
        bootstrap={bootstrap}
        mode={authMode}
        onNavigate={navigate}
        onLoggedIn={(u) => {
          setUser(u);
          if (u.uiLayout) setLayout(u.uiLayout);
          if (u.uiTheme) setTheme(u.uiTheme);
          navigate('/');
        }}
      />
    );
  }

  const isAdmin = user.role === 'SUPER_ADMIN' || user.role === 'ADMIN';
  const netMatch = path.match(/^\/networks\/([0-9a-fA-F]{16})$/);
  const activeNav =
    path === '/' ? 'dashboard' :
    path.startsWith('/networks') ? 'networks' :
    path.startsWith('/orgs') ? 'orgs' :
    path.startsWith('/admin') ? 'admin' :
    path.startsWith('/profile') ? 'profile' : 'dashboard';

  const navItems = [
    { key: 'dashboard', label: '概览', path: '/', icon: LayoutDashboard },
    { key: 'networks', label: '虚拟网络', path: '/networks', icon: NetworkIcon },
    { key: 'orgs', label: '组织协作', path: '/orgs', icon: Building2 },
    ...(isAdmin ? [{ key: 'admin', label: '系统管理', path: '/admin', icon: Shield }] : []),
    { key: 'profile', label: '个人设置', path: '/profile', icon: Settings },
  ];

  const renderPage = () => {
    if (netMatch) {
      return (
        <NetworkDetailPage
          nwid={netMatch[1]}
          layout={layout}
          sseTick={sseTick}
          onBack={() => navigate('/networks')}
        />
      );
    }
    if (path.startsWith('/networks')) {
      return <NetworksPage user={user} onOpenNetwork={(id) => navigate(`/networks/${id}`)} />;
    }
    if (path.startsWith('/orgs')) {
      return <OrganizationsPage user={user} onOpenNetwork={(id) => navigate(`/networks/${id}`)} />;
    }
    if (path.startsWith('/admin') && isAdmin) {
      return <AdminPage user={user} onUserRefresh={loadSession} />;
    }
    if (path.startsWith('/profile')) {
      return (
        <ProfilePage
          user={user}
          layout={layout}
          theme={theme}
          onUserUpdated={setUser}
          onLayoutChange={changeLayout}
          onThemeChange={changeTheme}
        />
      );
    }
    return (
      <DashboardPage
        sseTick={sseTick}
        onOpenNetwork={(id) => navigate(`/networks/${id}`)}
        onNavigate={navigate}
      />
    );
  };

  const topbarControls = (
    <div className="topbar-right">
      {health && (
        <span
          className={`badge ${health.reachable ? 'badge-ok' : 'badge-danger'}`}
          title={health.reachable ? `ZeroTier ${health.version} (${health.address})` : health.lastError}
        >
          <span className="badge-dot" />
          {health.reachable ? `控制器在线` : '控制器离线'}
        </span>
      )}

      {/* Dual-Layout Instant Switcher (Modern New Central <-> Classic Legacy Central) */}
      <div className="segmented" title="切换新版 ZeroTier Central 布局或经典旧版单页布局">
        <button className={layout === 'modern' ? 'active' : ''} onClick={() => changeLayout('modern')}>
          <Columns2 size={13} /> 新版
        </button>
        <button className={layout === 'classic' ? 'active' : ''} onClick={() => changeLayout('classic')}>
          <List size={13} /> 经典
        </button>
      </div>

      <button className="btn btn-ghost btn-icon" onClick={toggleThemeQuick} title="切换浅色/深色主题">
        {resolveEffectiveTheme(theme) === 'dark' ? <Sun size={16} /> : <Moon size={16} />}
      </button>

      {layout === 'classic' && (
        <>
          <button className="btn btn-ghost btn-sm" onClick={() => navigate('/profile')}>
            <UserIcon size={14} /> {user.name}
          </button>
          <button className="btn btn-ghost btn-icon" onClick={handleLogout} title="退出登录">
            <LogOut size={15} />
          </button>
        </>
      )}
    </div>
  );

  // Classic ZeroTier Central Top-Navbar Shell
  if (layout === 'classic') {
    return (
      <div className="shell-classic">
        <header className="topbar">
          <div className="topbar-left">
            <div style={{ display: 'flex', alignItems: 'center', gap: 9, cursor: 'pointer' }} onClick={() => navigate('/')}>
              <div className="brand-mark">ZT</div>
              <span className="brand-title">{bootstrap.siteName || 'ZTONET'}</span>
            </div>
            <nav className="classic-nav">
              {navItems.map((it) => {
                const Icon = it.icon;
                return (
                  <button
                    key={it.key}
                    className={`classic-nav-btn ${activeNav === it.key ? 'active' : ''}`}
                    onClick={() => navigate(it.path)}
                  >
                    <Icon size={15} /> {it.label}
                  </button>
                );
              })}
            </nav>
          </div>
          {topbarControls}
        </header>
        <main className="page-content">{renderPage()}</main>
      </div>
    );
  }

  // Modern New ZeroTier Central Fixed Sidebar Shell
  return (
    <div className="shell-modern">
      <aside className={`sidebar ${mobileMenu ? 'mobile-open' : ''}`}>
        <div className="sidebar-brand" onClick={() => navigate('/')}>
          <div className="brand-mark">ZT</div>
          <div>
            <div className="brand-title">{bootstrap.siteName || 'ZTONET'}</div>
            <div className="brand-sub">{bootstrap.version?.startsWith('v') ? bootstrap.version : `v${bootstrap.version}`}</div>
          </div>
        </div>

        <nav className="sidebar-nav">
          <div className="nav-section-label">网络管理</div>
          {navItems.slice(0, 3).map((it) => {
            const Icon = it.icon;
            return (
              <button
                key={it.key}
                className={`nav-item ${activeNav === it.key ? 'active' : ''}`}
                onClick={() => navigate(it.path)}
              >
                <Icon size={16} /> {it.label}
              </button>
            );
          })}

          <div className="nav-section-label">管理与账号</div>
          {navItems.slice(3).map((it) => {
            const Icon = it.icon;
            return (
              <button
                key={it.key}
                className={`nav-item ${activeNav === it.key ? 'active' : ''}`}
                onClick={() => navigate(it.path)}
              >
                <Icon size={16} /> {it.label}
              </button>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
            <div style={{ minWidth: 0 }}>
              <div style={{ fontWeight: 600, fontSize: 13, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{user.name}</div>
              <div style={{ marginTop: 2 }}><RoleBadge role={user.role} /></div>
            </div>
            <button className="btn btn-ghost btn-icon" onClick={handleLogout} title="退出登录">
              <LogOut size={15} />
            </button>
          </div>
        </div>
      </aside>

      <div className="main-column">
        <header className="topbar">
          <div className="topbar-left">
            <button className="btn btn-ghost btn-icon" onClick={() => setMobileMenu((v) => !v)} aria-label="菜单" style={{ display: 'inline-flex' }}>
              <Menu size={17} />
            </button>
            <span style={{ fontWeight: 600, fontSize: 14, color: 'var(--text-secondary)' }}>
              {netMatch ? `网络管理 / ${netMatch[1]}` : navItems.find((i) => i.key === activeNav)?.label}
            </span>
          </div>
          {topbarControls}
        </header>
        <main className="page-content">{renderPage()}</main>
      </div>
    </div>
  );
}

export default function App() {
  return (
    <ToastProvider>
      <AppShell />
    </ToastProvider>
  );
}
