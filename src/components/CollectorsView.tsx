import { useState } from 'react';
import { Check, Copy, KeyRound, Send, Trash2 } from 'lucide-react';
import { authFetch } from '../lib/firebase.ts';
import type {
  AppRole,
  CollectorNode,
  IngestTokenItem,
  KafkaTopicStats,
} from '../types/siem.ts';
import { formatDateTime, formatSourceLabel } from './SeverityText.tsx';

interface CollectorsViewProps {
  collectors: CollectorNode[];
  tokens: IngestTokenItem[];
  kafkaTopics: KafkaTopicStats[];
  userRole: AppRole;
  onRefresh: () => void;
  onIngested: () => void;
}

const SAMPLE_PAYLOADS: Record<string, { label: string; source: string; payload: object }> = {
  suricata_c2: {
    label: 'Suricata C2 alert',
    source: 'suricata',
    payload: {
      event_type: 'alert',
      host: 'ids-sensor-01.spytech94.local',
      src_ip: '10.14.8.22',
      dest_ip: '198.51.100.42',
      dest_port: 443,
      proto: 'TLS',
      alert: {
        severity: 1,
        action: 'allowed',
        signature: 'ET MALWARE Cobalt Strike C2 Beacon Detected',
      },
    },
  },
  sysmon_ps: {
    label: 'Sysmon PowerShell',
    source: 'sysmon',
    payload: {
      EventID: 1,
      Computer: 'HR-WS-04.spytech94.local',
      SourceIp: '10.14.5.14',
      DestinationIp: '198.51.100.42',
      DestinationPort: 443,
      User: 'SPYTECH94\\j.lee',
      Image: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      CommandLine: 'powershell.exe -nop -w hidden -EncodedCommand RwBlAHQALQBQAHIAbwBjAGUAcwBz',
      severity: 'critical',
      message: 'PowerShell executed with -EncodedCommand flag from Office parent process',
    },
  },
  filebeat_ssh: {
    label: 'Filebeat SSH burst',
    source: 'filebeat',
    payload: {
      source: 'filebeat',
      host: 'bastion-01.spytech94.local',
      sourceIp: '203.0.113.88',
      destIp: '10.0.1.10',
      destPort: 22,
      protocol: 'TCP',
      eventType: 'SSH Auth',
      action: 'denied',
      username: 'root',
      processName: 'sshd',
      severity: 'high',
      message: 'Failed password for invalid user oracle from 203.0.113.88 port 49120 ssh2',
    },
  },
  winlogbeat_clear: {
    label: 'Winlogbeat 1102',
    source: 'winlogbeat',
    payload: {
      EventID: 1102,
      Computer: 'WIN-DC02.spytech94.local',
      SourceIp: '10.0.0.11',
      DestinationIp: '10.0.0.11',
      User: 'SPYTECH94\\temp_admin',
      Image: 'wevtutil.exe',
      CommandLine: 'wevtutil.exe cl Security',
      severity: 'high',
      message: 'Event ID 1102: The audit log was cleared via wevtutil',
    },
  },
};

export function CollectorsView({
  collectors,
  tokens,
  kafkaTopics,
  userRole,
  onRefresh,
  onIngested,
}: CollectorsViewProps) {
  const [ingestSource, setIngestSource] = useState<'sysmon' | 'winlogbeat' | 'filebeat' | 'suricata'>('suricata');
  const [payloadText, setPayloadText] = useState(
    JSON.stringify(SAMPLE_PAYLOADS.suricata_c2.payload, null, 2),
  );
  const [ingesting, setIngesting] = useState(false);
  const [ingestResult, setIngestResult] = useState<string | null>(null);
  const [ingestError, setIngestError] = useState<string | null>(null);

  const [tokenName, setTokenName] = useState('');
  const [tokenSource, setTokenSource] = useState('filebeat');
  const [newlyCreatedToken, setNewlyCreatedToken] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [activeCollectorId, setActiveCollectorId] = useState<number>(collectors[0]?.id ?? 0);

  const canIngest = userRole === 'admin' || userRole === 'analyst';
  const isAdmin = userRole === 'admin';
  const selectedCollector = collectors.find((c) => c.id === activeCollectorId) ?? collectors[0] ?? null;

  function copyText(key: string, text: string) {
    navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  }

  async function handleIngestSubmit(e: React.FormEvent) {
    e.preventDefault();
    setIngesting(true);
    setIngestResult(null);
    setIngestError(null);
    try {
      const parsed = JSON.parse(payloadText);
      const res = await authFetch(`/api/ingest?source=${ingestSource}`, {
        method: 'POST',
        body: JSON.stringify(parsed),
      });
      const json = (await res.json()) as {
        ingested?: number;
        alertsTriggered?: number;
        error?: string;
      };
      if (!res.ok) {
        setIngestError(json.error ?? 'Failed to ingest event.');
        return;
      }
      setIngestResult(
        `Processed ${json.ingested ?? 0} event(s) through Kafka, threat intel, and Sigma rules — triggered ${json.alertsTriggered ?? 0} live alert(s).`,
      );
      onIngested();
      onRefresh();
    } catch (error) {
      setIngestError(
        error instanceof Error ? error.message : 'Invalid JSON payload.',
      );
    } finally {
      setIngesting(false);
    }
  }

  async function handleCreateToken(e: React.FormEvent) {
    e.preventDefault();
    if (!tokenName.trim()) return;
    setNewlyCreatedToken(null);
    const res = await authFetch('/api/collectors/tokens', {
      method: 'POST',
      body: JSON.stringify({ name: tokenName.trim(), source: tokenSource }),
    });
    const json = (await res.json()) as { token?: string; error?: string };
    if (res.ok && json.token) {
      setNewlyCreatedToken(json.token);
      setTokenName('');
      onRefresh();
    }
  }

  async function handleRevokeToken(id: number) {
    const res = await authFetch(`/api/collectors/tokens/${id}`, { method: 'DELETE' });
    if (res.ok) onRefresh();
  }

  return (
    <div className="space-y-6">
      {/* Live Ingestion Studio */}
      <div className="p-5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Live event ingestion studio
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Send real JSON events (Suricata EVE, Sysmon, Winlogbeat, Filebeat) through the Kafka, Threat Intel, Sigma, and WebSocket pipeline.
            </p>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {Object.entries(SAMPLE_PAYLOADS).map(([key, sample]) => (
              <button
                key={key}
                type="button"
                onClick={() => {
                  setIngestSource(sample.source as typeof ingestSource);
                  setPayloadText(JSON.stringify(sample.payload, null, 2));
                  setIngestResult(null);
                  setIngestError(null);
                }}
                className="px-2.5 py-1.5 text-xs font-medium rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap cursor-pointer"
              >
                {sample.label}
              </button>
            ))}
          </div>
        </div>

        <form onSubmit={handleIngestSubmit} className="space-y-3">
          <textarea
            rows={10}
            value={payloadText}
            onChange={(e) => setPayloadText(e.target.value)}
            spellCheck={false}
            className="w-full p-4 rounded-md bg-slate-950 text-slate-100 border border-slate-800 font-mono text-xs leading-relaxed focus:outline-none focus:ring-2 focus:ring-sky-500/40"
          />
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-xs">
              <label className="text-slate-500 dark:text-slate-400">Fallback source:</label>
              <select
                value={ingestSource}
                onChange={(e) => setIngestSource(e.target.value as typeof ingestSource)}
                className="px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
              >
                <option value="sysmon">Sysmon</option>
                <option value="winlogbeat">Winlogbeat</option>
                <option value="filebeat">Filebeat</option>
                <option value="suricata">Suricata</option>
              </select>
            </div>
            <button
              type="submit"
              disabled={!canIngest || ingesting}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 disabled:opacity-50 cursor-pointer"
            >
              <Send className="w-3.5 h-3.5" />
              {ingesting ? 'Ingesting...' : 'Ingest event'}
            </button>
          </div>
          {ingestError && (
            <div className="p-3 text-xs rounded-md bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 text-red-700 dark:text-red-300">
              {ingestError}
            </div>
          )}
          {ingestResult && (
            <div className="p-3 text-xs rounded-md bg-sky-50 dark:bg-sky-950/40 border border-sky-200 dark:border-sky-900 text-sky-700 dark:text-sky-300">
              {ingestResult}
            </div>
          )}
        </form>
      </div>

      {/* Collectors + Agent Config */}
      <div className="grid lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Registered collectors
            </h2>
          </div>
          <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
            {collectors.map((col) => (
              <div
                key={col.id}
                onClick={() => setActiveCollectorId(col.id)}
                className={`p-4 cursor-pointer transition-colors ${
                  selectedCollector?.id === col.id
                    ? 'bg-sky-50/70 dark:bg-sky-950/30'
                    : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="text-sm font-medium text-slate-900 dark:text-white">
                    {formatSourceLabel(col.type)}
                  </div>
                  <span className="font-mono text-xs tabular-nums text-emerald-600 dark:text-emerald-400">
                    {col.status}
                  </span>
                </div>
                <div className="mt-1 font-mono text-xs text-slate-500 dark:text-slate-400 truncate">
                  {col.name} · {col.host}
                </div>
                <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                  {col.eventsIngested.toLocaleString()} events · Last seen {formatDateTime(col.lastHeartbeatAt)}
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="lg:col-span-7 p-5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 space-y-3">
          {selectedCollector ? (
            <>
              <div className="flex items-center justify-between gap-3">
                <div>
                  <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                    {formatSourceLabel(selectedCollector.type)} agent configuration
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                    POST {selectedCollector.endpoint}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => copyText('collector-cfg', selectedCollector.configYaml)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  {copiedKey === 'collector-cfg' ? (
                    <Check className="w-3.5 h-3.5 text-emerald-500" />
                  ) : (
                    <Copy className="w-3.5 h-3.5" />
                  )}
                  {copiedKey === 'collector-cfg' ? 'Copied' : 'Copy config'}
                </button>
              </div>
              <pre className="p-4 rounded-md bg-slate-950 text-slate-100 border border-slate-800 font-mono text-xs overflow-x-auto leading-relaxed">
                {selectedCollector.configYaml}
              </pre>
            </>
          ) : (
            <p className="text-xs text-slate-500">Select a collector to inspect its configuration.</p>
          )}
        </div>
      </div>

      {/* Kafka Topic Table + Ingest API Tokens */}
      <div className="grid lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Apache Kafka topics
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-5">Topic</th>
                  <th className="py-2.5 px-3">Consumer group</th>
                  <th className="py-2.5 px-3 text-right">Msgs</th>
                  <th className="py-2.5 px-5 text-right">Lag</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 font-mono">
                {kafkaTopics.map((t) => (
                  <tr key={t.topic}>
                    <td className="py-2.5 px-5 text-slate-800 dark:text-slate-200">{t.topic}</td>
                    <td className="py-2.5 px-3 text-slate-500 dark:text-slate-400 font-sans">
                      {t.consumerGroup}
                    </td>
                    <td className="py-2.5 px-3 text-right tabular-nums">{t.messagesIn}</td>
                    <td className="py-2.5 px-5 text-right tabular-nums">{t.lag}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="lg:col-span-6 p-5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 space-y-4">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-sky-600 dark:text-sky-400" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Collector ingest tokens
            </h2>
          </div>

          {isAdmin ? (
            <form onSubmit={handleCreateToken} className="flex flex-col sm:flex-row gap-2">
              <input
                type="text"
                required
                value={tokenName}
                onChange={(e) => setTokenName(e.target.value)}
                placeholder="Agent token name (e.g. prod-edge-01)"
                className="flex-1 px-3 py-2 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
              <select
                value={tokenSource}
                onChange={(e) => setTokenSource(e.target.value)}
                className="px-3 py-2 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
              >
                <option value="filebeat">Filebeat</option>
                <option value="winlogbeat">Winlogbeat</option>
                <option value="sysmon">Sysmon</option>
                <option value="suricata">Suricata</option>
              </select>
              <button
                type="submit"
                className="px-3.5 py-2 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 whitespace-nowrap cursor-pointer"
              >
                Generate key
              </button>
            </form>
          ) : (
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Admin role required to issue or revoke collector API keys.
            </p>
          )}

          {newlyCreatedToken && (
            <div className="p-3 rounded-md bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-900 space-y-1.5 text-xs">
              <div className="font-medium text-amber-800 dark:text-amber-300">
                Copy this key now — it will not be shown again:
              </div>
              <div className="flex items-center gap-2">
                <code className="flex-1 font-mono bg-white dark:bg-slate-950 px-2 py-1 rounded border border-amber-200 dark:border-amber-800 break-all">
                  {newlyCreatedToken}
                </code>
                <button
                  type="button"
                  onClick={() => copyText('new-token', newlyCreatedToken)}
                  className="px-2.5 py-1 rounded bg-amber-700 text-white cursor-pointer whitespace-nowrap"
                >
                  {copiedKey === 'new-token' ? 'Copied' : 'Copy'}
                </button>
              </div>
            </div>
          )}

          <div className="divide-y divide-slate-100 dark:divide-slate-800/80 text-xs">
            {tokens.length === 0 ? (
              <p className="text-slate-500 dark:text-slate-400 py-2">No ingest tokens issued yet.</p>
            ) : (
              tokens.map((tok) => (
                <div key={tok.id} className="py-2.5 flex items-center justify-between gap-2">
                  <div>
                    <div className="font-medium text-slate-800 dark:text-slate-200">
                      {tok.name} · <span className="font-mono text-slate-500">{tok.tokenPrefix}…</span>
                    </div>
                    <div className="text-slate-500 dark:text-slate-400">
                      {formatSourceLabel(tok.source)} · {tok.active ? 'Active' : 'Revoked'}
                    </div>
                  </div>
                  {isAdmin && tok.active && (
                    <button
                      type="button"
                      onClick={() => handleRevokeToken(tok.id)}
                      className="p-1 text-slate-400 hover:text-red-500 cursor-pointer"
                      aria-label="Revoke token"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
