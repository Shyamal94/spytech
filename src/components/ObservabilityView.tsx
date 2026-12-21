import { useState } from 'react';
import { Check, Copy, ExternalLink, RefreshCw } from 'lucide-react';
import type { KafkaTopicStats, PresenceUser, StackIntegrationStatus } from '../types/siem.ts';

interface ObservabilityViewProps {
  metrics: {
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
  } | null;
  integrations: StackIntegrationStatus | null;
  kafkaTopics: KafkaTopicStats[];
  presenceUsers: PresenceUser[];
  onRefresh: () => void;
}

const DEPLOY_SNIPPETS: Record<string, { label: string; content: string }> = {
  prometheus: {
    label: 'prometheus.yml',
    content: `global:
  scrape_interval: 15s

scrape_configs:
  - job_name: "spytech94-siem"
    metrics_path: /metrics
    static_configs:
      - targets: ["spytech94-siem:3000"]
        labels:
          company: "spytech94"`,
  },
  docker: {
    label: 'docker-compose.yml',
    content: `# Included in project root: /docker-compose.yml
# Services wired together:
# - spytech94-siem (Node.js + Express + WebSocket + React build)
# - postgres (PostgreSQL 16)
# - opensearch (OpenSearch 2.18)
# - kafka (Apache Kafka 3.9 KRaft)
# - suricata (Suricata 7.0 IDS)
# - filebeat (Filebeat 8.16)
# - prometheus (Prometheus 3.0)
# - grafana (Grafana 11.4)`,
  },
  grafana: {
    label: 'Grafana panels',
    content: `// Included in project root: /deploy/grafana-dashboard.json
// PromQL queries exported by GET /metrics:
rate(spytech94_logs_ingested_total[1m])
spytech94_alerts_triggered_total
spytech94_ws_connections_active
spytech94_sigma_hits_total
spytech94_ingest_duration_ms_sum / spytech94_ingest_duration_ms_count`,
  },
};

export function ObservabilityView({
  metrics,
  integrations,
  presenceUsers,
  onRefresh,
}: ObservabilityViewProps) {
  const [activeTab, setActiveTab] = useState<'prometheus' | 'docker' | 'grafana'>('prometheus');
  const [copied, setCopied] = useState(false);

  function copyActive() {
    navigator.clipboard?.writeText(DEPLOY_SNIPPETS[activeTab].content);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
            Monitoring &amp; deployment stack
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Live Prometheus counters from <code className="font-mono">GET /metrics</code> and container deployment blueprints.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <a
            href="/metrics"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <ExternalLink className="w-3.5 h-3.5" />
            Raw /metrics
          </a>
          <button
            type="button"
            onClick={onRefresh}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 whitespace-nowrap cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {/* Metrics Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-5">
          <div className="text-xs text-slate-500 dark:text-slate-400">HTTP requests</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-white">
            {metrics?.httpRequestsTotal.toLocaleString() ?? 0}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            {metrics?.httpErrorsTotal ?? 0} server errors
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs text-slate-500 dark:text-slate-400">Sigma evaluations</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-white">
            {metrics?.sigmaRuleEvaluations.toLocaleString() ?? 0}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            {metrics?.sigmaRuleHits ?? 0} matched alerts
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs text-slate-500 dark:text-slate-400">Avg ingest time</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-white">
            {metrics?.avgIngestDurationMs ?? 0} ms
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            {metrics?.logsIngestedTotal ?? 0} ingested since boot
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs text-slate-500 dark:text-slate-400">Process memory</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-white">
            {metrics?.memoryRssMb ?? 0} MB
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Uptime {metrics?.uptimeSeconds ?? 0}s · {metrics?.prometheusScrapes ?? 0} scrapes
          </div>
        </div>
      </div>

      {/* Stack Components & Connected Analysts */}
      <div className="grid lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Architecture layers
            </h3>
          </div>
          <div className="divide-y divide-slate-100 dark:divide-slate-800/80 text-xs">
            {[
              { layer: 'Database', tech: 'PostgreSQL (Cloud SQL)', state: integrations?.postgresql.label ?? 'Active' },
              { layer: 'Log Storage', tech: 'OpenSearch', state: integrations?.opensearch.label ?? 'PostgreSQL index active' },
              { layer: 'Message Queue', tech: 'Apache Kafka', state: integrations?.kafka.label ?? 'In-process broker active' },
              { layer: 'Threat Intel', tech: 'MISP & AbuseIPDB', state: integrations?.abuseipdb.configured || integrations?.misp.configured ? 'External API connected' : 'Local IOC cache active' },
              { layer: 'Monitoring', tech: 'Prometheus + Grafana', state: 'Exposing /metrics endpoint' },
              { layer: 'Deployment', tech: 'Docker & Compose', state: 'Dockerfile + compose ready' },
            ].map((row) => (
              <div key={row.layer} className="px-5 py-3 flex items-center justify-between gap-4">
                <div>
                  <span className="font-medium text-slate-900 dark:text-white">{row.layer}</span>
                  <span className="mx-2 text-slate-400">·</span>
                  <span className="text-slate-600 dark:text-slate-300">{row.tech}</span>
                </div>
                <span className="text-slate-500 dark:text-slate-400 whitespace-nowrap">{row.state}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="lg:col-span-5 p-5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white mb-3">
            Connected analysts ({presenceUsers.length})
          </h3>
          <div className="divide-y divide-slate-100 dark:divide-slate-800/80 text-xs">
            {presenceUsers.length === 0 ? (
              <p className="text-slate-500 dark:text-slate-400 py-2">
                Connecting WebSocket presence session…
              </p>
            ) : (
              presenceUsers.map((u) => (
                <div key={u.uid} className="py-2.5 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
                      {u.displayName}
                    </div>
                    <div className="text-slate-500 dark:text-slate-400 truncate">{u.email}</div>
                  </div>
                  <span className="capitalize text-sky-600 dark:text-sky-400 font-medium shrink-0">
                    {u.role}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Deployment & Monitoring Config Viewer */}
      <div className="p-5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-1 p-1 bg-slate-200/70 dark:bg-slate-800/70 rounded-md">
            {(['prometheus', 'docker', 'grafana'] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setActiveTab(tab)}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer ${
                  activeTab === tab
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                {DEPLOY_SNIPPETS[tab].label}
              </button>
            ))}
          </div>
          <button
            type="button"
            onClick={copyActive}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
            {copied ? 'Copied' : 'Copy snippet'}
          </button>
        </div>
        <pre className="p-4 rounded-md bg-slate-950 text-slate-100 border border-slate-800 font-mono text-xs overflow-x-auto leading-relaxed">
          {DEPLOY_SNIPPETS[activeTab].content}
        </pre>
      </div>
    </div>
  );
}
