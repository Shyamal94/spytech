import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowRight, Radio } from 'lucide-react';
import type { DashboardSummary, SiemAlert } from '../types/siem.ts';
import { SeverityText, StatusText, formatShortTime, formatSourceLabel } from './SeverityText.tsx';

interface OverviewViewProps {
  summary: DashboardSummary | null;
  liveAlerts: SiemAlert[];
  theme: 'dark' | 'light';
  loading: boolean;
  onSelectAlert: (alert: SiemAlert) => void;
  onNavigate: (view: string) => void;
}

export function OverviewView({
  summary,
  liveAlerts,
  theme,
  loading,
  onSelectAlert,
  onNavigate,
}: OverviewViewProps) {
  const isDark = theme === 'dark';
  const gridColor = isDark ? 'rgba(148,163,184,0.12)' : 'rgba(15,23,42,0.08)';
  const tickColor = isDark ? '#94a3b8' : '#64748b';
  const tooltipBg = isDark ? '#0f172a' : '#ffffff';
  const tooltipBorder = isDark ? '#1e293b' : '#e2e8f0';

  if (loading || !summary) {
    return (
      <div className="space-y-6 animate-pulse">
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map((n) => (
            <div key={n} className="h-24 rounded-lg bg-slate-200/70 dark:bg-slate-800/60" />
          ))}
        </div>
        <div className="grid lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 h-72 rounded-lg bg-slate-200/70 dark:bg-slate-800/60" />
          <div className="h-72 rounded-lg bg-slate-200/70 dark:bg-slate-800/60" />
        </div>
      </div>
    );
  }

  const alertList = liveAlerts.length > 0 ? liveAlerts.slice(0, 10) : summary.recentAlerts.slice(0, 10);

  const kpis = [
    {
      label: 'Open alerts',
      value: summary.totals.openAlerts,
      detail: `${summary.totals.alerts} total tracked`,
      accent: summary.totals.openAlerts > 0 ? 'text-red-600 dark:text-red-400' : 'text-slate-900 dark:text-white',
    },
    {
      label: 'Critical incidents',
      value: summary.totals.criticalAlerts,
      detail: 'Unresolved high-priority',
      accent: summary.totals.criticalAlerts > 0 ? 'text-red-600 dark:text-red-400' : 'text-slate-900 dark:text-white',
    },
    {
      label: 'Events indexed',
      value: summary.totals.logs,
      detail: summary.integrations.opensearch.configured ? 'OpenSearch + PostgreSQL' : 'PostgreSQL indexed',
      accent: 'text-slate-900 dark:text-white',
    },
    {
      label: 'Active Sigma rules',
      value: summary.totals.activeRules,
      detail: `${summary.totals.totalRules} total · ${summary.totals.iocs} IOCs`,
      accent: 'text-sky-600 dark:text-sky-400',
    },
  ];

  return (
    <div className="space-y-6">
      {/* KPI Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800">
        {kpis.map((kpi) => (
          <div key={kpi.label} className="p-5">
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">{kpi.label}</div>
            <div className={`mt-2 text-3xl font-semibold tracking-tight font-mono tabular-nums ${kpi.accent}`}>
              {kpi.value.toLocaleString()}
            </div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">{kpi.detail}</div>
          </div>
        ))}
      </div>

      {/* Charts Row */}
      <div className="grid lg:grid-cols-12 gap-6">
        <div className="lg:col-span-8 p-5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70">
          <div className="flex items-center justify-between gap-4 mb-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                Ingestion &amp; alert timeline
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Rolling 15-minute event buckets across all active collectors
              </p>
            </div>
            <div className="flex items-center gap-4 text-xs text-slate-500 dark:text-slate-400 shrink-0">
              <span>Logs</span>
              <span className="text-sky-600 dark:text-sky-400">Alerts</span>
              <span className="text-red-600 dark:text-red-400">Critical</span>
            </div>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={summary.timeline} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                <defs>
                  <linearGradient id="sp94Logs" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#64748b" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="#64748b" stopOpacity={0.02} />
                  </linearGradient>
                  <linearGradient id="sp94Alerts" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#0ea5e9" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#0ea5e9" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke={gridColor} strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="bucket"
                  tick={{ fill: tickColor, fontSize: 11, fontFamily: 'JetBrains Mono' }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fill: tickColor, fontSize: 11, fontFamily: 'JetBrains Mono' }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: tooltipBg,
                    borderColor: tooltipBorder,
                    borderRadius: '6px',
                    fontSize: '12px',
                    color: isDark ? '#e2e8f0' : '#0f172a',
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="logs"
                  name="Logs"
                  stroke="#64748b"
                  strokeWidth={2}
                  fill="url(#sp94Logs)"
                />
                <Area
                  type="monotone"
                  dataKey="alerts"
                  name="Alerts"
                  stroke="#0ea5e9"
                  strokeWidth={2}
                  fill="url(#sp94Alerts)"
                />
                <Area
                  type="monotone"
                  dataKey="critical"
                  name="Critical"
                  stroke="#ef4444"
                  strokeWidth={2}
                  fill="transparent"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="lg:col-span-4 p-5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white">Events by source</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 mb-4">
            Sysmon, Winlogbeat, Filebeat, Suricata
          </p>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={summary.sourceBreakdown.map((item) => ({
                  name: formatSourceLabel(item.source),
                  count: item.count,
                }))}
                margin={{ top: 8, right: 8, left: -18, bottom: 0 }}
              >
                <CartesianGrid stroke={gridColor} strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="name"
                  tick={{ fill: tickColor, fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fill: tickColor, fontSize: 11, fontFamily: 'JetBrains Mono' }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: tooltipBg,
                    borderColor: tooltipBorder,
                    borderRadius: '6px',
                    fontSize: '12px',
                    color: isDark ? '#e2e8f0' : '#0f172a',
                  }}
                />
                <Bar dataKey="count" name="Events" fill="#0ea5e9" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Live Alerts + Side Summary */}
      <div className="grid lg:grid-cols-12 gap-6">
        <div className="lg:col-span-8 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
            <div className="flex items-center gap-2">
              <Radio className="w-4 h-4 text-sky-600 dark:text-sky-400 shrink-0" />
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                Live alert stream
              </h2>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('alerts')}
              className="inline-flex items-center gap-1 text-xs font-medium text-sky-600 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
            >
              View all alerts
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-5">Time</th>
                  <th className="py-2.5 px-3">Severity</th>
                  <th className="py-2.5 px-3">Alert</th>
                  <th className="py-2.5 px-3">Source IP</th>
                  <th className="py-2.5 px-5 text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
                {alertList.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-10 px-5 text-center text-sm text-slate-500 dark:text-slate-400">
                      No alerts recorded yet. Ingest a log event to test live Sigma detection.
                    </td>
                  </tr>
                ) : (
                  alertList.map((alert) => (
                    <tr
                      key={alert.id}
                      onClick={() => onSelectAlert(alert)}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors cursor-pointer"
                    >
                      <td className="py-3 px-5 font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {formatShortTime(alert.createdAt)}
                      </td>
                      <td className="py-3 px-3">
                        <SeverityText severity={alert.severity} />
                      </td>
                      <td className="py-3 px-3 min-w-[200px]">
                        <div className="font-medium text-slate-900 dark:text-slate-100 text-xs sm:text-sm truncate max-w-xs">
                          {alert.title}
                        </div>
                        <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 truncate max-w-xs">
                          {formatSourceLabel(alert.source)} · {alert.host} · {alert.mitreTechnique}
                        </div>
                      </td>
                      <td className="py-3 px-3 font-mono text-xs tabular-nums text-slate-600 dark:text-slate-300 whitespace-nowrap">
                        {alert.sourceIp}
                      </td>
                      <td className="py-3 px-5 text-right">
                        <StatusText status={alert.status} />
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Side Column: Top Source IPs + Pipeline Topics */}
        <div className="lg:col-span-4 space-y-6">
          <div className="p-5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white mb-3">
              Top source hosts
            </h2>
            <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {summary.topSourceIps.length === 0 ? (
                <p className="text-xs text-slate-500 dark:text-slate-400 py-3">
                  No IP traffic indexed yet.
                </p>
              ) : (
                summary.topSourceIps.map((item) => (
                  <div key={item.ip} className="py-2.5 flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="font-mono text-xs font-medium text-slate-800 dark:text-slate-200 tabular-nums truncate">
                        {item.ip}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 capitalize">
                        Peak severity: {item.maxSeverity}
                      </div>
                    </div>
                    <span className="font-mono text-xs tabular-nums font-medium text-slate-600 dark:text-slate-300">
                      {item.count} evt
                    </span>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="p-5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70">
            <div className="flex items-center justify-between mb-3">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                Kafka pipeline topics
              </h2>
              <button
                type="button"
                onClick={() => onNavigate('collectors')}
                className="text-xs text-sky-600 dark:text-sky-400 hover:underline cursor-pointer"
              >
                Manage
              </button>
            </div>
            <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {summary.kafkaTopics.map((topic) => (
                <div key={topic.topic} className="py-2 flex items-center justify-between gap-2 text-xs">
                  <span className="font-mono text-slate-700 dark:text-slate-300 truncate">
                    {topic.topic}
                  </span>
                  <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                    {topic.messagesIn} msg · lag {topic.lag}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
