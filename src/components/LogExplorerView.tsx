import { Fragment, useState } from 'react';
import { ChevronDown, ChevronRight, RefreshCw, Search } from 'lucide-react';
import type { SecurityLog } from '../types/siem.ts';
import { SeverityText, formatDateTime, formatSourceLabel } from './SeverityText.tsx';

interface LogExplorerViewProps {
  logs: SecurityLog[];
  loading: boolean;
  onSearch: (params: { search: string; source: string; severity: string }) => void;
}

export function LogExplorerView({ logs, loading, onSearch }: LogExplorerViewProps) {
  const [search, setSearch] = useState('');
  const [source, setSource] = useState('all');
  const [severity, setSeverity] = useState('all');
  const [expandedId, setExpandedId] = useState<number | null>(null);

  function triggerSearch(nextSource = source, nextSeverity = severity, nextQuery = search) {
    onSearch({ search: nextQuery, source: nextSource, severity: nextSeverity });
  }

  return (
    <div className="space-y-5">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          triggerSearch();
        }}
        className="p-4 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 flex flex-col lg:flex-row gap-3"
      >
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search message, host, IP, process, username..."
            className="w-full pl-9 pr-3 py-2 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-sky-500/40 font-mono"
          />
        </div>
        <select
          value={source}
          onChange={(e) => {
            setSource(e.target.value);
            triggerSearch(e.target.value, severity, search);
          }}
          className="px-3 py-2 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
        >
          <option value="all">All collectors</option>
          <option value="sysmon">Sysmon</option>
          <option value="winlogbeat">Winlogbeat</option>
          <option value="filebeat">Filebeat</option>
          <option value="suricata">Suricata</option>
          <option value="api">API Ingest</option>
        </select>
        <select
          value={severity}
          onChange={(e) => {
            setSeverity(e.target.value);
            triggerSearch(source, e.target.value, search);
          }}
          className="px-3 py-2 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
        >
          <option value="all">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <button
          type="submit"
          className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 whitespace-nowrap shrink-0 cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Run query
        </button>
      </form>

      <div className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 overflow-hidden">
        <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
          <span>Showing {logs.length} indexed event(s)</span>
          <span className="font-mono">Index: OpenSearch / PostgreSQL</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                <th className="w-9 py-2.5 pl-4"></th>
                <th className="py-2.5 px-3">Timestamp</th>
                <th className="py-2.5 px-3">Source</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Host</th>
                <th className="py-2.5 px-3">Message</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-xs">
              {logs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-12 text-center text-sm text-slate-500 dark:text-slate-400">
                    No indexed events match this query.
                  </td>
                </tr>
              ) : (
                logs.map((log) => {
                  const isOpen = expandedId === log.id;
                  return (
                    <Fragment key={log.id}>
                      <tr
                        onClick={() => setExpandedId(isOpen ? null : log.id)}
                        className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer transition-colors"
                      >
                        <td className="py-3 pl-4 text-slate-400">
                          {isOpen ? (
                            <ChevronDown className="w-3.5 h-3.5" />
                          ) : (
                            <ChevronRight className="w-3.5 h-3.5" />
                          )}
                        </td>
                        <td className="py-3 px-3 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          {formatDateTime(log.timestamp)}
                        </td>
                        <td className="py-3 px-3 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                          {formatSourceLabel(log.source)}
                        </td>
                        <td className="py-3 px-3">
                          <SeverityText severity={log.severity} />
                        </td>
                        <td className="py-3 px-3 font-mono text-slate-600 dark:text-slate-300 whitespace-nowrap">
                          {log.host}
                        </td>
                        <td className="py-3 px-3 text-slate-800 dark:text-slate-200 max-w-md truncate font-mono">
                          {log.message}
                        </td>
                      </tr>
                      {isOpen && (
                        <tr className="bg-slate-50/90 dark:bg-slate-950/70">
                          <td colSpan={6} className="px-6 py-4 space-y-3">
                            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs">
                              <div>
                                <span className="text-slate-500 dark:text-slate-400">Event ID</span>
                                <div className="font-mono mt-0.5 text-slate-900 dark:text-slate-100">
                                  {log.eventId}
                                </div>
                              </div>
                              <div>
                                <span className="text-slate-500 dark:text-slate-400">Flow</span>
                                <div className="font-mono mt-0.5 tabular-nums text-slate-900 dark:text-slate-100">
                                  {log.sourceIp} → {log.destIp}
                                  {log.destPort ? `:${log.destPort}` : ''}
                                </div>
                              </div>
                              <div>
                                <span className="text-slate-500 dark:text-slate-400">User / Process</span>
                                <div className="font-mono mt-0.5 text-slate-900 dark:text-slate-100 truncate">
                                  {log.username || '—'} · {log.processName || '—'}
                                </div>
                              </div>
                              <div>
                                <span className="text-slate-500 dark:text-slate-400">Indexed store</span>
                                <div className="font-mono mt-0.5 text-slate-900 dark:text-slate-100">
                                  {log.indexedIn}
                                </div>
                              </div>
                            </div>
                            {log.commandLine && (
                              <div>
                                <span className="text-slate-500 dark:text-slate-400 text-xs">Command line</span>
                                <pre className="mt-1 p-2.5 rounded bg-slate-900 text-slate-100 text-[11px] font-mono overflow-x-auto">
                                  {log.commandLine}
                                </pre>
                              </div>
                            )}
                            <div>
                              <span className="text-slate-500 dark:text-slate-400 text-xs">Raw payload</span>
                              <pre className="mt-1 p-2.5 rounded bg-slate-900 text-slate-200 text-[11px] font-mono overflow-x-auto">
                                {JSON.stringify(log.rawJson, null, 2)}
                              </pre>
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
