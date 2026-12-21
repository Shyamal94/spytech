import { useCallback, useEffect, useState } from 'react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import {
  Activity,
  Bell,
  FileCode2,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Plus,
  Radar,
  ScrollText,
  Server,
  ShieldCheck,
  Sun,
  Users,
  X,
} from 'lucide-react';
import { auth, authFetch, getMemorySessionToken, logOut } from './lib/firebase.ts';
import { useSiemSocket } from './hooks/useSiemSocket.ts';
import type {
  AccessRequestItem,
  AppRole,
  AuditLogItem,
  CollectorNode,
  DashboardSummary,
  IngestTokenItem,
  KafkaTopicStats,
  SecurityLog,
  SiemAlert,
  SiemUser,
  SiemWsMessage,
  SigmaRule,
  StackIntegrationStatus,
  ThreatIntelIoc,
} from './types/siem.ts';
import { AuthGate } from './components/AuthGate.tsx';
import { OverviewView } from './components/OverviewView.tsx';
import { LiveAlertsView } from './components/LiveAlertsView.tsx';
import { LogExplorerView } from './components/LogExplorerView.tsx';
import { SigmaRulesView } from './components/SigmaRulesView.tsx';
import { ThreatIntelView } from './components/ThreatIntelView.tsx';
import { CollectorsView } from './components/CollectorsView.tsx';
import { ObservabilityView } from './components/ObservabilityView.tsx';
import { TeamRbacView } from './components/TeamRbacView.tsx';
import { ChangePasswordModal } from './components/ChangePasswordModal.tsx';

type NavId =
  | 'overview'
  | 'alerts'
  | 'logs'
  | 'rules'
  | 'intel'
  | 'collectors'
  | 'observability'
  | 'team';

const NAV_ITEMS: Array<{ id: NavId; label: string; icon: typeof LayoutDashboard; adminOnly?: boolean }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'alerts', label: 'Live Alerts', icon: Bell },
  { id: 'logs', label: 'Log Explorer', icon: ScrollText },
  { id: 'rules', label: 'Sigma Rules', icon: FileCode2 },
  { id: 'intel', label: 'Threat Intel', icon: Radar },
  { id: 'collectors', label: 'Collectors', icon: Server },
  { id: 'observability', label: 'Monitoring', icon: Activity },
  { id: 'team', label: 'Team & RBAC', icon: Users, adminOnly: true },
];

export default function App() {
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    try {
      const saved = window.localStorage.getItem('spytech94-theme');
      return saved === 'light' ? 'light' : 'dark';
    } catch {
      return 'dark';
    }
  });

  const [fbUser, setFbUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [appUser, setAppUser] = useState<{
    uid: string;
    email: string;
    displayName: string;
    role: AppRole;
    loginId?: string | null;
    mustChangePassword?: boolean;
    authProvider?: 'firebase' | 'credentials';
  } | null>(null);
  const [credentialAuthed, setCredentialAuthed] = useState(false);
  const [showChangePassword, setShowChangePassword] = useState(false);

  const [activeView, setActiveView] = useState<NavId>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [avatarBroken, setAvatarBroken] = useState(false);
  const [emblemBroken, setEmblemBroken] = useState(false);
  const [bannerError, setBannerError] = useState<string | null>(null);

  const [loading, setLoading] = useState(false);
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [alerts, setAlerts] = useState<SiemAlert[]>([]);
  const [selectedAlert, setSelectedAlert] = useState<SiemAlert | null>(null);
  const [logs, setLogs] = useState<SecurityLog[]>([]);
  const [rules, setRules] = useState<SigmaRule[]>([]);
  const [iocs, setIocs] = useState<ThreatIntelIoc[]>([]);
  const [intelStatus, setIntelStatus] = useState<{
    abuseipdb: { configured: boolean; label: string };
    misp: { configured: boolean; label: string };
  } | null>(null);
  const [collectors, setCollectors] = useState<CollectorNode[]>([]);
  const [tokens, setTokens] = useState<IngestTokenItem[]>([]);
  const [kafkaTopics, setKafkaTopics] = useState<KafkaTopicStats[]>([]);
  const [metricsSnapshot, setMetricsSnapshot] = useState<{
    uptimeSeconds: number;
    httpRequestsTotal: number;
    httpErrorsTotal: number;
    logsIngestedTotal: number;
    alertsTriggeredTotal: number;
    sigmaRuleEvaluations: number;
    sigmaRuleHits: number;
    threatIntelLookups: number;
    threatIntelHits: number;
    wsConnectionsCurrent: number;
    wsMessagesSent: number;
    avgIngestDurationMs: number;
    prometheusScrapes: number;
    memoryRssMb: number;
  } | null>(null);
  const [integrations, setIntegrations] = useState<StackIntegrationStatus | null>(null);
  const [teamUsers, setTeamUsers] = useState<SiemUser[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [accessRequests, setAccessRequests] = useState<AccessRequestItem[]>([]);
  const [mailerStatus, setMailerStatus] = useState<{
    configured: boolean;
    from: string | null;
    label: string;
  } | null>(null);
  const [toastAlert, setToastAlert] = useState<SiemAlert | null>(null);

  // Sync dual Light/Dark theme class on <html>
  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    try {
      window.localStorage.setItem('spytech94-theme', theme);
    } catch {
      // Ignore storage errors
    }
  }, [theme]);

  // Listen to Firebase Auth
  useEffect(() => {
    const unsub = onAuthStateChanged(auth, (user) => {
      setFbUser(user);
      setAuthReady(true);
      if (!user && !getMemorySessionToken()) {
        setAppUser(null);
        setCredentialAuthed(false);
      }
    });
    return () => unsub();
  }, []);

  const loadAllData = useCallback(async () => {
    if (!auth.currentUser && !getMemorySessionToken()) return;
    setLoading(true);
    setBannerError(null);
    try {
      const meRes = await authFetch('/api/me');
      const meJson = (await meRes.json()) as {
        user?: {
          uid: string;
          email: string;
          displayName: string;
          role: AppRole;
          loginId?: string | null;
          mustChangePassword?: boolean;
          authProvider?: 'firebase' | 'credentials';
        };
        error?: string;
      };
      if (!meRes.ok || !meJson.user) {
        throw new Error(meJson.error ?? 'Failed to verify user session.');
      }
      setAppUser(meJson.user);

      const [sumRes, altRes, logRes, rulRes, tiRes, colRes, metRes] = await Promise.all([
        authFetch('/api/dashboard/summary'),
        authFetch('/api/alerts'),
        authFetch('/api/logs?limit=120'),
        authFetch('/api/rules'),
        authFetch('/api/threat-intel'),
        authFetch('/api/collectors'),
        authFetch('/api/metrics/summary'),
      ]);

      const [sumJson, altJson, logJson, rulJson, tiJson, colJson, metJson] = await Promise.all([
        sumRes.json(),
        altRes.json(),
        logRes.json(),
        rulRes.json(),
        tiRes.json(),
        colRes.json(),
        metRes.json(),
      ]);

      if (sumRes.ok) {
        setSummary(sumJson as DashboardSummary);
        setKafkaTopics((sumJson.kafkaTopics ?? []) as KafkaTopicStats[]);
        setIntegrations((sumJson.integrations ?? null) as StackIntegrationStatus | null);
      }
      if (altRes.ok) setAlerts((altJson.alerts ?? []) as SiemAlert[]);
      if (logRes.ok) setLogs((logJson.logs ?? []) as SecurityLog[]);
      if (rulRes.ok) setRules((rulJson.rules ?? []) as SigmaRule[]);
      if (tiRes.ok) {
        setIocs((tiJson.iocs ?? []) as ThreatIntelIoc[]);
        setIntelStatus(tiJson.status ?? null);
      }
      if (colRes.ok) {
        setCollectors((colJson.collectors ?? []) as CollectorNode[]);
        setTokens((colJson.tokens ?? []) as IngestTokenItem[]);
      }
      if (metRes.ok) {
        setMetricsSnapshot(metJson.metrics ?? null);
      }

      if (meJson.user.role === 'admin') {
        const teamRes = await authFetch('/api/users');
        if (teamRes.ok) {
          const teamJson = (await teamRes.json()) as {
            users?: SiemUser[];
            auditLogs?: AuditLogItem[];
            accessRequests?: AccessRequestItem[];
            mailerStatus?: { configured: boolean; from: string | null; label: string };
          };
          setTeamUsers(teamJson.users ?? []);
          setAuditLogs(teamJson.auditLogs ?? []);
          setAccessRequests(teamJson.accessRequests ?? []);
          setMailerStatus(teamJson.mailerStatus ?? null);
        }
      }
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Unable to connect to spytech94 API.';
      setBannerError(msg);
      setAuthError(msg);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (fbUser || credentialAuthed) {
      loadAllData();
    }
  }, [fbUser, credentialAuthed, loadAllData]);

  // Real-time WebSocket event handler (idempotent by ID!)
  const handleWsEvent = useCallback((evt: SiemWsMessage) => {
    if (evt.type === 'alert:created') {
      setAlerts((prev) => (prev.some((a) => a.id === evt.alert.id) ? prev : [evt.alert, ...prev]));
      setToastAlert(evt.alert);
      setTimeout(() => {
        setToastAlert((cur) => (cur?.id === evt.alert.id ? null : cur));
      }, 6000);
      setSummary((prev) =>
        prev
          ? {
              ...prev,
              totals: {
                ...prev.totals,
                alerts: prev.totals.alerts + 1,
                openAlerts: prev.totals.openAlerts + 1,
                criticalAlerts:
                  evt.alert.severity === 'critical'
                    ? prev.totals.criticalAlerts + 1
                    : prev.totals.criticalAlerts,
              },
            }
          : prev,
      );
    } else if (evt.type === 'alert:updated') {
      setAlerts((prev) => prev.map((a) => (a.id === evt.alert.id ? evt.alert : a)));
      setSelectedAlert((cur) => (cur?.id === evt.alert.id ? evt.alert : cur));
    } else if (evt.type === 'log:ingested') {
      setLogs((prev) => (prev.some((l) => l.id === evt.log.id) ? prev : [evt.log, ...prev]));
      setSummary((prev) =>
        prev
          ? {
              ...prev,
              totals: { ...prev.totals, logs: prev.totals.logs + 1 },
            }
          : prev,
      );
    } else if (evt.type === 'rule:created') {
      setRules((prev) => (prev.some((r) => r.id === evt.rule.id) ? prev : [evt.rule, ...prev]));
    } else if (evt.type === 'rule:updated') {
      setRules((prev) => prev.map((r) => (r.id === evt.rule.id ? evt.rule : r)));
    } else if (evt.type === 'rule:deleted') {
      setRules((prev) => prev.filter((r) => r.id !== evt.ruleId));
    } else if (evt.type === 'access_request:created') {
      setAccessRequests((prev) =>
        prev.some((r) => r.id === evt.request.id) ? prev : [evt.request, ...prev],
      );
    } else if (evt.type === 'access_request:updated') {
      setAccessRequests((prev) =>
        prev.map((r) => (r.id === evt.request.id ? evt.request : r)),
      );
    } else if (evt.type === 'pipeline:stats') {
      setKafkaTopics(evt.kafkaTopics);
    }
  }, []);

  const isAuthenticated = Boolean(fbUser || credentialAuthed);

  const { status: wsStatus, presenceUsers } = useSiemSocket({
    enabled: Boolean(isAuthenticated && appUser),
    onEvent: handleWsEvent,
  });

  async function refreshLogs(params: { search: string; source: string; severity: string }) {
    const qs = new URLSearchParams();
    if (params.search.trim()) qs.set('search', params.search.trim());
    if (params.source !== 'all') qs.set('source', params.source);
    if (params.severity !== 'all') qs.set('severity', params.severity);
    qs.set('limit', '150');
    const res = await authFetch(`/api/logs?${qs.toString()}`);
    if (res.ok) {
      const json = (await res.json()) as { logs?: SecurityLog[] };
      setLogs(json.logs ?? []);
    }
  }

  async function refreshRules() {
    const res = await authFetch('/api/rules');
    if (res.ok) {
      const json = (await res.json()) as { rules?: SigmaRule[] };
      setRules(json.rules ?? []);
    }
  }

  async function refreshIntel() {
    const res = await authFetch('/api/threat-intel');
    if (res.ok) {
      const json = (await res.json()) as {
        iocs?: ThreatIntelIoc[];
        status?: typeof intelStatus;
      };
      setIocs(json.iocs ?? []);
      setIntelStatus(json.status ?? null);
    }
  }

  async function refreshCollectors() {
    const res = await authFetch('/api/collectors');
    if (res.ok) {
      const json = (await res.json()) as {
        collectors?: CollectorNode[];
        tokens?: IngestTokenItem[];
        kafkaTopics?: KafkaTopicStats[];
      };
      setCollectors(json.collectors ?? []);
      setTokens(json.tokens ?? []);
      if (json.kafkaTopics) setKafkaTopics(json.kafkaTopics);
    }
  }

  async function refreshMetrics() {
    const res = await authFetch('/api/metrics/summary');
    if (res.ok) {
      const json = (await res.json()) as {
        metrics?: typeof metricsSnapshot;
        kafkaTopics?: KafkaTopicStats[];
        integrations?: StackIntegrationStatus;
      };
      setMetricsSnapshot(json.metrics ?? null);
      if (json.kafkaTopics) setKafkaTopics(json.kafkaTopics);
      if (json.integrations) setIntegrations(json.integrations);
    }
  }

  async function refreshTeam() {
    const res = await authFetch('/api/users');
    if (res.ok) {
      const json = (await res.json()) as {
        users?: SiemUser[];
        auditLogs?: AuditLogItem[];
        accessRequests?: AccessRequestItem[];
        mailerStatus?: { configured: boolean; from: string | null; label: string };
      };
      setTeamUsers(json.users ?? []);
      setAuditLogs(json.auditLogs ?? []);
      setAccessRequests(json.accessRequests ?? []);
      setMailerStatus(json.mailerStatus ?? null);
    }
  }

  async function handleSignOut() {
    setCredentialAuthed(false);
    setAppUser(null);
    setTeamUsers([]);
    setAccessRequests([]);
    setAuditLogs([]);
    await logOut();
  }

  if (!authReady) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 dark:bg-[#0B1120] text-slate-600 dark:text-slate-300 text-sm">
        Loading spytech94 SIEM…
      </div>
    );
  }

  if (!isAuthenticated) {
    return (
      <AuthGate
        theme={theme}
        onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
        authError={authError}
        onCredentialAuthenticated={(user) => {
          setAuthError(null);
          setAppUser(user);
          setCredentialAuthed(true);
        }}
      />
    );
  }

  const visibleNav = NAV_ITEMS.filter((item) => !item.adminOnly || appUser?.role === 'admin');
  const currentNavLabel = NAV_ITEMS.find((n) => n.id === activeView)?.label ?? 'Overview';
  const openAlertCount = alerts.filter((a) => a.status === 'open').length;
  const pendingRequestCount = accessRequests.filter((r) => r.status === 'pending').length;

  function renderSidebarContent() {
    return (
      <div className="h-full flex flex-col justify-between bg-white dark:bg-slate-950 border-r border-slate-200 dark:border-slate-800/90">
        <div>
          <div className="h-14 px-5 flex items-center gap-2.5 border-b border-slate-200 dark:border-slate-800/90">
            {!emblemBroken ? (
              <img
                src="/src/assets/images/spytech_brand_emblem_1797835157585.jpg"
                alt="spytech94"
                referrerPolicy="no-referrer"
                onError={() => setEmblemBroken(true)}
                className="w-7 h-7 rounded object-cover border border-slate-300 dark:border-slate-700 shrink-0"
              />
            ) : (
              <ShieldCheck className="w-5 h-5 text-sky-600 dark:text-sky-400 shrink-0" />
            )}
            <span className="text-base font-semibold tracking-tight text-slate-900 dark:text-white whitespace-nowrap">
              spytech94
            </span>
          </div>

          <nav className="p-3 space-y-1">
            {visibleNav.map((item) => {
              const Icon = item.icon;
              const isActive = activeView === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setActiveView(item.id);
                    setMobileMenuOpen(false);
                  }}
                  className={`w-full flex items-center justify-between gap-3 px-3 py-2 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                    isActive
                      ? 'bg-slate-100 dark:bg-slate-800/90 text-slate-900 dark:text-white'
                      : 'text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-900 hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-sky-600 dark:text-sky-400' : ''}`} />
                    {item.label}
                  </span>
                  {item.id === 'alerts' && openAlertCount > 0 && (
                    <span className="font-mono text-[11px] tabular-nums text-red-600 dark:text-red-400">
                      {openAlertCount}
                    </span>
                  )}
                  {item.id === 'team' && pendingRequestCount > 0 && (
                    <span className="font-mono text-[11px] tabular-nums text-amber-600 dark:text-amber-400">
                      {pendingRequestCount}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="p-4 border-t border-slate-200 dark:border-slate-800/90 space-y-3">
          <div className="flex items-center gap-3">
            {!avatarBroken ? (
              <img
                src={fbUser?.photoURL || '/src/assets/images/spytech_avatar_analyst_1797835157331.jpg'}
                alt={appUser?.displayName ?? 'Analyst'}
                referrerPolicy="no-referrer"
                onError={() => setAvatarBroken(true)}
                className="w-8 h-8 rounded-full object-cover border border-slate-200 dark:border-slate-700 shrink-0"
              />
            ) : (
              <div className="w-8 h-8 rounded-full bg-slate-200 dark:bg-slate-800 flex items-center justify-center text-xs font-semibold">
                {(appUser?.displayName ?? 'A').charAt(0).toUpperCase()}
              </div>
            )}
            <div className="min-w-0 flex-1">
              <div className="text-xs font-medium text-slate-900 dark:text-white truncate">
                {appUser?.displayName ?? fbUser?.displayName ?? 'Analyst'}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate capitalize">
                {appUser?.role ?? 'analyst'} · {appUser?.email ?? fbUser?.email}
              </div>
            </div>
          </div>
          {appUser?.authProvider === 'credentials' && (
            <button
              type="button"
              onClick={() => setShowChangePassword(true)}
              className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-900 cursor-pointer"
            >
              <KeyRound className="w-3.5 h-3.5" />
              Change password
            </button>
          )}
          <button
            type="button"
            onClick={handleSignOut}
            className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-900 cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" />
            Sign out
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-[#0B1120] text-slate-900 dark:text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-60 shrink-0 sticky top-0 h-screen">
        {renderSidebarContent()}
      </aside>

      {/* Mobile Sidebar Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex bg-slate-950/50">
          <div className="w-64 h-full relative">
            {renderSidebarContent()}
            <button
              type="button"
              onClick={() => setMobileMenuOpen(false)}
              className="absolute top-3.5 right-3 p-1.5 rounded-md text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              aria-label="Close navigation"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
          <div className="flex-1" onClick={() => setMobileMenuOpen(false)} />
        </div>
      )}

      {/* Main Column */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Breadcrumb | Actions */}
        <header className="h-14 sticky top-0 z-30 px-4 sm:px-6 flex items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800/90 bg-white/95 dark:bg-[#0B1120]/95 backdrop-blur-sm">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 rounded-md text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-500 dark:text-slate-400 hidden sm:inline whitespace-nowrap">
                spytech94
              </span>
              <span className="text-slate-400 hidden sm:inline" aria-hidden="true">
                /
              </span>
              <h1 className="font-semibold text-slate-900 dark:text-white truncate">
                {currentNavLabel}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            {/* Real WebSocket stream state */}
            <span className="hidden md:inline-flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
              <span
                className={`w-2 h-2 rounded-full ${
                  wsStatus === 'connected'
                    ? 'bg-emerald-500'
                    : wsStatus === 'reconnecting' || wsStatus === 'connecting'
                      ? 'bg-amber-500'
                      : 'bg-slate-400'
                }`}
              />
              {wsStatus === 'connected'
                ? 'Stream connected'
                : wsStatus === 'reconnecting'
                  ? 'Reconnecting'
                  : wsStatus === 'connecting'
                    ? 'Connecting'
                    : 'Offline'}
            </span>

            <button
              type="button"
              onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
              className="p-2 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
              aria-label="Toggle light or dark theme"
              title={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
            >
              {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>

            <button
              type="button"
              onClick={() => setActiveView('collectors')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              Ingest log
            </button>
          </div>
        </header>

        {/* Live Alert Toast Notification (real WebSocket alert:created events) */}
        {toastAlert && (
          <div className="fixed bottom-5 right-5 z-50 max-w-sm w-full p-4 rounded-lg bg-white dark:bg-slate-900 border border-red-300 dark:border-red-900 shadow-xl">
            <div className="flex items-start justify-between gap-3">
              <div>
                <div className="text-xs font-semibold text-red-600 dark:text-red-400">
                  New live alert · {toastAlert.severity.toUpperCase()}
                </div>
                <div className="mt-1 text-sm font-medium text-slate-900 dark:text-white">
                  {toastAlert.title}
                </div>
                <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 font-mono">
                  {toastAlert.host} · {toastAlert.sourceIp}
                </div>
              </div>
              <button
                type="button"
                onClick={() => setToastAlert(null)}
                className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
                aria-label="Dismiss notification"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <button
              type="button"
              onClick={() => {
                setSelectedAlert(toastAlert);
                setActiveView('alerts');
                setToastAlert(null);
              }}
              className="mt-3 text-xs font-medium text-sky-600 dark:text-sky-400 hover:underline cursor-pointer"
            >
              Investigate alert
            </button>
          </div>
        )}

        {/* Viewport Content */}
        <main className="flex-1 p-4 sm:p-6 max-w-[1440px] w-full mx-auto">
          {bannerError && (
            <div className="mb-5 p-3 text-xs rounded-md bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 text-red-700 dark:text-red-300 flex items-center justify-between gap-3">
              <span>{bannerError}</span>
              <button
                type="button"
                onClick={loadAllData}
                className="underline font-medium whitespace-nowrap cursor-pointer"
              >
                Retry
              </button>
            </div>
          )}

          {activeView === 'overview' && (
            <OverviewView
              summary={summary}
              liveAlerts={alerts}
              theme={theme}
              loading={loading}
              onSelectAlert={(a) => {
                setSelectedAlert(a);
                setActiveView('alerts');
              }}
              onNavigate={(v) => setActiveView(v as NavId)}
            />
          )}

          {activeView === 'alerts' && (
            <LiveAlertsView
              alerts={alerts}
              userRole={appUser?.role ?? 'analyst'}
              selectedAlert={selectedAlert}
              onSelectAlert={setSelectedAlert}
              onAlertUpdated={(updated) => {
                setAlerts((prev) => prev.map((a) => (a.id === updated.id ? updated : a)));
                loadAllData();
              }}
            />
          )}

          {activeView === 'logs' && (
            <LogExplorerView logs={logs} loading={loading} onSearch={refreshLogs} />
          )}

          {activeView === 'rules' && (
            <SigmaRulesView
              rules={rules}
              userRole={appUser?.role ?? 'analyst'}
              onRefresh={() => {
                refreshRules();
                loadAllData();
              }}
            />
          )}

          {activeView === 'intel' && (
            <ThreatIntelView
              iocs={iocs}
              status={intelStatus}
              userRole={appUser?.role ?? 'analyst'}
              onRefresh={refreshIntel}
            />
          )}

          {activeView === 'collectors' && (
            <CollectorsView
              collectors={collectors}
              tokens={tokens}
              kafkaTopics={kafkaTopics}
              userRole={appUser?.role ?? 'analyst'}
              onRefresh={refreshCollectors}
              onIngested={() => {
                loadAllData();
              }}
            />
          )}

          {activeView === 'observability' && (
            <ObservabilityView
              metrics={metricsSnapshot}
              integrations={integrations}
              kafkaTopics={kafkaTopics}
              presenceUsers={presenceUsers}
              onRefresh={refreshMetrics}
            />
          )}

          {activeView === 'team' && appUser?.role === 'admin' && (
            <TeamRbacView
              users={teamUsers}
              auditLogs={auditLogs}
              accessRequests={accessRequests}
              mailerStatus={mailerStatus}
              currentUid={appUser.uid}
              onRefresh={refreshTeam}
            />
          )}
        </main>
      </div>

      {appUser?.authProvider === 'credentials' &&
        (appUser.mustChangePassword || showChangePassword) && (
          <ChangePasswordModal
            loginId={appUser.loginId ?? null}
            required={Boolean(appUser.mustChangePassword)}
            onClose={() => setShowChangePassword(false)}
            onChanged={() => {
              setShowChangePassword(false);
              setAppUser((prev) => (prev ? { ...prev, mustChangePassword: false } : prev));
            }}
          />
        )}
    </div>
  );
}
