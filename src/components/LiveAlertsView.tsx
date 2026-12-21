import { useMemo, useState } from 'react';
import { Search, X } from 'lucide-react';
import { authFetch } from '../lib/firebase.ts';
import type { AlertStatus, AppRole, SiemAlert } from '../types/siem.ts';
import { SeverityText, StatusText, formatDateTime, formatSourceLabel } from './SeverityText.tsx';

interface LiveAlertsViewProps {
  alerts: SiemAlert[];
  userRole: AppRole;
  selectedAlert: SiemAlert | null;
  onSelectAlert: (alert: SiemAlert | null) => void;
  onAlertUpdated: (alert: SiemAlert) => void;
}

const STATUS_FILTERS: Array<{ id: string; label: string }> = [
  { id: 'all', label: 'All' },
  { id: 'open', label: 'Open' },
  { id: 'investigating', label: 'Investigating' },
  { id: 'resolved', label: 'Resolved' },
  { id: 'false_positive', label: 'False positive' },
];

export function LiveAlertsView({
  alerts,
  userRole,
  selectedAlert,
  onSelectAlert,
  onAlertUpdated,
}: LiveAlertsViewProps) {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [notesDraft, setNotesDraft] = useState('');
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return alerts.filter((a) => {
      if (statusFilter !== 'all' && a.status !== statusFilter) return false;
      if (severityFilter !== 'all' && a.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        a.title.toLowerCase().includes(q) ||
        a.host.toLowerCase().includes(q) ||
        a.sourceIp.toLowerCase().includes(q) ||
        a.destIp.toLowerCase().includes(q) ||
        a.mitreTechnique.toLowerCase().includes(q)
      );
    });
  }, [alerts, search, statusFilter, severityFilter]);

  function openAlert(alert: SiemAlert) {
    setNotesDraft(alert.notes ?? '');
    setFeedback(null);
    onSelectAlert(alert);
  }

  async function saveUpdate(updates: { status?: AlertStatus; notes?: string; assignToSelf?: boolean }) {
    if (!selectedAlert) return;
    setSaving(true);
    setFeedback(null);
    try {
      const res = await authFetch(`/api/alerts/${selectedAlert.id}`, {
        method: 'PATCH',
        body: JSON.stringify(updates),
      });
      const json = (await res.json()) as { alert?: SiemAlert; error?: string };
      if (!res.ok || !json.alert) {
        setFeedback(json.error ?? 'Failed to update alert.');
        return;
      }
      onAlertUpdated(json.alert);
      onSelectAlert(json.alert);
      setFeedback('Alert updated.');
    } catch (error) {
      setFeedback(error instanceof Error ? error.message : 'Unable to save alert changes.');
    } finally {
      setSaving(false);
    }
  }

  const canMutate = userRole === 'admin' || userRole === 'analyst';

  return (
    <div className="space-y-5">
      {/* Toolbar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-200/70 dark:bg-slate-800/70 rounded-md w-fit">
          {STATUS_FILTERS.map((f) => (
            <button
              key={f.id}
              type="button"
              onClick={() => setStatusFilter(f.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                statusFilter === f.id
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>

        <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter alerts, hosts, IPs, MITRE..."
              className="pl-8 pr-3 py-2 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-sky-500/40 w-full sm:w-64"
            />
          </div>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="px-3 py-2 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500/40"
          >
            <option value="all">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>
      </div>

      {/* Table */}
      <div className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-5">Timestamp</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Detection</th>
                <th className="py-2.5 px-3">Host &amp; Source</th>
                <th className="py-2.5 px-3">Network</th>
                <th className="py-2.5 px-3 text-right">Intel score</th>
                <th className="py-2.5 px-5 text-right">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-12 px-5 text-center text-sm text-slate-500 dark:text-slate-400">
                    No alerts match the current filter criteria.
                  </td>
                </tr>
              ) : (
                filtered.map((alert) => (
                  <tr
                    key={alert.id}
                    onClick={() => openAlert(alert)}
                    className={`hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors cursor-pointer ${
                      selectedAlert?.id === alert.id ? 'bg-sky-50/70 dark:bg-sky-950/25' : ''
                    }`}
                  >
                    <td className="py-3 px-5 font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {formatDateTime(alert.createdAt)}
                    </td>
                    <td className="py-3 px-3">
                      <SeverityText severity={alert.severity} />
                    </td>
                    <td className="py-3 px-3 min-w-[220px]">
                      <div className="text-xs sm:text-sm font-medium text-slate-900 dark:text-slate-100">
                        {alert.title}
                      </div>
                      <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                        {alert.mitreTactic} · {alert.mitreTechnique}
                      </div>
                    </td>
                    <td className="py-3 px-3 text-xs text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      <div>{alert.host}</div>
                      <div className="text-slate-400 dark:text-slate-500">{formatSourceLabel(alert.source)}</div>
                    </td>
                    <td className="py-3 px-3 font-mono text-xs tabular-nums text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      {alert.sourceIp} → {alert.destIp}
                    </td>
                    <td className="py-3 px-3 font-mono text-xs tabular-nums text-right text-slate-700 dark:text-slate-300">
                      {alert.threatScore}/100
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

      {/* Investigation Drawer */}
      {selectedAlert && (
        <div className="fixed inset-0 z-50 flex justify-end bg-slate-950/50 backdrop-blur-[1px]">
          <div className="w-full max-w-lg h-full bg-white dark:bg-slate-900 border-l border-slate-200 dark:border-slate-800 shadow-2xl flex flex-col">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-start justify-between gap-4">
              <div>
                <div className="flex items-center gap-3 text-xs text-slate-500 dark:text-slate-400">
                  <SeverityText severity={selectedAlert.severity} />
                  <span aria-hidden="true">·</span>
                  <span className="font-mono">{selectedAlert.alertUid}</span>
                </div>
                <h3 className="mt-1.5 text-base font-semibold text-slate-900 dark:text-white">
                  {selectedAlert.title}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => onSelectAlert(null)}
                className="p-1.5 rounded-md text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                aria-label="Close drawer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-6 flex-1 overflow-y-auto space-y-6 text-sm">
              <div>
                <div className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-1.5">
                  Description
                </div>
                <p className="text-slate-700 dark:text-slate-300 leading-relaxed">
                  {selectedAlert.description}
                </p>
              </div>

              <div className="grid grid-cols-2 gap-4 pt-4 border-t border-slate-200 dark:border-slate-800 text-xs">
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Host</div>
                  <div className="mt-0.5 font-mono text-slate-900 dark:text-slate-100 break-all">
                    {selectedAlert.host}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Collector source</div>
                  <div className="mt-0.5 text-slate-900 dark:text-slate-100">
                    {formatSourceLabel(selectedAlert.source)}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Source IP</div>
                  <div className="mt-0.5 font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {selectedAlert.sourceIp}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Destination IP</div>
                  <div className="mt-0.5 font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {selectedAlert.destIp}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">MITRE mapping</div>
                  <div className="mt-0.5 text-slate-900 dark:text-slate-100">
                    {selectedAlert.mitreTactic} · {selectedAlert.mitreTechnique}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Threat intel score</div>
                  <div className="mt-0.5 font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {selectedAlert.threatScore} / 100
                  </div>
                </div>
              </div>

              <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
                <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                  Status triage
                </div>
                <div className="flex flex-wrap gap-2">
                  {(['open', 'investigating', 'resolved', 'false_positive'] as AlertStatus[]).map(
                    (st) => (
                      <button
                        key={st}
                        type="button"
                        disabled={!canMutate || saving}
                        onClick={() => saveUpdate({ status: st, assignToSelf: st === 'investigating' })}
                        className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors cursor-pointer disabled:opacity-50 ${
                          selectedAlert.status === st
                            ? 'bg-slate-900 text-white border-slate-900 dark:bg-sky-500 dark:text-slate-950 dark:border-sky-500'
                            : 'border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                        }`}
                      >
                        {st === 'false_positive'
                          ? 'False positive'
                          : st.charAt(0).toUpperCase() + st.slice(1)}
                      </button>
                    ),
                  )}
                </div>
              </div>

              <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2">
                <label className="block text-xs font-medium text-slate-500 dark:text-slate-400">
                  Investigation notes
                </label>
                <textarea
                  rows={4}
                  value={notesDraft}
                  disabled={!canMutate}
                  onChange={(e) => setNotesDraft(e.target.value)}
                  placeholder="Record analyst findings, containment actions, or ticket ID..."
                  className="w-full p-3 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500/40"
                />
                {canMutate ? (
                  <button
                    type="button"
                    disabled={saving}
                    onClick={() => saveUpdate({ notes: notesDraft })}
                    className="px-4 py-2 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 disabled:opacity-50 transition-colors cursor-pointer"
                  >
                    {saving ? 'Saving...' : 'Save notes'}
                  </button>
                ) : (
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Viewer role has read-only access to incident triage.
                  </p>
                )}
                {feedback && (
                  <p className="text-xs text-sky-600 dark:text-sky-400 pt-1">{feedback}</p>
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
