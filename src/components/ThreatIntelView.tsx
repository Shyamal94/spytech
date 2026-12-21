import { useState } from 'react';
import { Plus, Search, Trash2 } from 'lucide-react';
import { authFetch } from '../lib/firebase.ts';
import type { AppRole, ThreatIntelIoc } from '../types/siem.ts';

interface ThreatIntelViewProps {
  iocs: ThreatIntelIoc[];
  status: {
    abuseipdb: { configured: boolean; label: string };
    misp: { configured: boolean; label: string };
  } | null;
  userRole: AppRole;
  onRefresh: () => void;
}

export function ThreatIntelView({ iocs, status, userRole, onRefresh }: ThreatIntelViewProps) {
  const [lookupInput, setLookupInput] = useState('198.51.100.42');
  const [lookupResult, setLookupResult] = useState<{
    indicator: string;
    matched: boolean;
    confidence: number;
    source: string;
    category: string;
    country: string;
    description: string;
  } | null>(null);
  const [lookingUp, setLookingUp] = useState(false);

  const [newIndicator, setNewIndicator] = useState('');
  const [newType, setNewType] = useState<'ip' | 'domain' | 'sha256' | 'url'>('ip');
  const [newSource, setNewSource] = useState<'misp' | 'abuseipdb' | 'internal'>('misp');
  const [newConfidence, setNewConfidence] = useState(85);
  const [newCategory, setNewCategory] = useState('C2 Infrastructure');
  const [newDesc, setNewDesc] = useState('');
  const [formMsg, setFormMsg] = useState<string | null>(null);

  const canAdd = userRole === 'admin' || userRole === 'analyst';
  const canDelete = userRole === 'admin';

  async function runLookup(e: React.FormEvent) {
    e.preventDefault();
    if (!lookupInput.trim()) return;
    setLookingUp(true);
    try {
      const res = await authFetch('/api/threat-intel/lookup', {
        method: 'POST',
        body: JSON.stringify({ indicator: lookupInput.trim() }),
      });
      const json = (await res.json()) as { result?: typeof lookupResult; error?: string };
      if (res.ok && json.result) {
        setLookupResult(json.result);
        onRefresh();
      }
    } finally {
      setLookingUp(false);
    }
  }

  async function addIoc(e: React.FormEvent) {
    e.preventDefault();
    setFormMsg(null);
    const res = await authFetch('/api/threat-intel', {
      method: 'POST',
      body: JSON.stringify({
        indicator: newIndicator.trim(),
        type: newType,
        source: newSource,
        confidence: Number(newConfidence),
        category: newCategory.trim() || 'Suspicious Activity',
        country: 'XX',
        tags: [newSource, newType],
        description: newDesc.trim(),
      }),
    });
    const json = (await res.json()) as { error?: string };
    if (!res.ok) {
      setFormMsg(json.error ?? 'Failed to add indicator.');
      return;
    }
    setNewIndicator('');
    setNewDesc('');
    setFormMsg('Indicator saved to threat intelligence cache.');
    onRefresh();
  }

  async function removeIoc(id: number) {
    const res = await authFetch(`/api/threat-intel/${id}`, { method: 'DELETE' });
    if (res.ok) onRefresh();
  }

  return (
    <div className="space-y-6">
      {/* Integration Status Summary */}
      <div className="grid sm:grid-cols-2 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-4">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">AbuseIPDB v2</div>
          <div className="mt-1 text-sm font-medium text-slate-900 dark:text-white">
            {status?.abuseipdb.label ?? 'Local IOC cache active'}
          </div>
          <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Configure <code className="font-mono">ABUSEIPDB_API_KEY</code> on the server for live IP reputation checks.
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">MISP Threat Feed</div>
          <div className="mt-1 text-sm font-medium text-slate-900 dark:text-white">
            {status?.misp.label ?? 'Local IOC cache active'}
          </div>
          <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Configure <code className="font-mono">MISP_URL</code> and <code className="font-mono">MISP_API_KEY</code> for live REST queries.
          </div>
        </div>
      </div>

      {/* Lookup + Add */}
      <div className="grid lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 p-5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 space-y-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
            Indicator lookup
          </h2>
          <form onSubmit={runLookup} className="flex gap-2">
            <div className="relative flex-1">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={lookupInput}
                onChange={(e) => setLookupInput(e.target.value)}
                placeholder="IP address, domain, or SHA-256 hash"
                className="w-full pl-8 pr-3 py-2 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>
            <button
              type="submit"
              disabled={lookingUp}
              className="px-4 py-2 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 whitespace-nowrap cursor-pointer disabled:opacity-50"
            >
              {lookingUp ? 'Checking...' : 'Check IOC'}
            </button>
          </form>

          {lookupResult && (
            <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-mono font-medium text-slate-900 dark:text-white">
                  {lookupResult.indicator}
                </span>
                <span
                  className={
                    lookupResult.matched
                      ? 'font-semibold text-red-600 dark:text-red-400'
                      : 'font-medium text-emerald-600 dark:text-emerald-400'
                  }
                >
                  {lookupResult.matched ? `Match · ${lookupResult.confidence}%` : 'No known threat'}
                </span>
              </div>
              <div className="text-slate-600 dark:text-slate-400">
                Source: {lookupResult.source.toUpperCase()} · {lookupResult.category} · Country {lookupResult.country}
              </div>
              <p className="text-slate-700 dark:text-slate-300">{lookupResult.description}</p>
            </div>
          )}
        </div>

        <div className="lg:col-span-6 p-5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 space-y-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white">Add indicator</h2>
          <form onSubmit={addIoc} className="grid sm:grid-cols-2 gap-3 text-xs">
            <input
              type="text"
              required
              disabled={!canAdd}
              value={newIndicator}
              onChange={(e) => setNewIndicator(e.target.value)}
              placeholder="Indicator (e.g. 203.0.113.45)"
              className="sm:col-span-2 px-3 py-2 font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
            <select
              value={newType}
              disabled={!canAdd}
              onChange={(e) => setNewType(e.target.value as 'ip' | 'domain' | 'sha256' | 'url')}
              className="px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
            >
              <option value="ip">IP address</option>
              <option value="domain">Domain</option>
              <option value="sha256">SHA-256 hash</option>
              <option value="url">URL</option>
            </select>
            <select
              value={newSource}
              disabled={!canAdd}
              onChange={(e) => setNewSource(e.target.value as 'misp' | 'abuseipdb' | 'internal')}
              className="px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
            >
              <option value="misp">MISP</option>
              <option value="abuseipdb">AbuseIPDB</option>
              <option value="internal">Internal</option>
            </select>
            <input
              type="text"
              disabled={!canAdd}
              value={newCategory}
              onChange={(e) => setNewCategory(e.target.value)}
              placeholder="Category"
              className="px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
            <input
              type="number"
              min={0}
              max={100}
              disabled={!canAdd}
              value={newConfidence}
              onChange={(e) => setNewConfidence(Number(e.target.value))}
              placeholder="Confidence (0-100)"
              className="px-3 py-2 font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
            <input
              type="text"
              disabled={!canAdd}
              value={newDesc}
              onChange={(e) => setNewDesc(e.target.value)}
              placeholder="Context or MISP event note"
              className="sm:col-span-2 px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
            {canAdd && (
              <button
                type="submit"
                className="sm:col-span-2 inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                Save IOC
              </button>
            )}
            {formMsg && <p className="sm:col-span-2 text-sky-600 dark:text-sky-400">{formMsg}</p>}
          </form>
        </div>
      </div>

      {/* IOC Table */}
      <div className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 font-medium text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-5">Indicator</th>
                <th className="py-2.5 px-3">Type</th>
                <th className="py-2.5 px-3">Feed</th>
                <th className="py-2.5 px-3">Category</th>
                <th className="py-2.5 px-3 text-right">Confidence</th>
                <th className="py-2.5 px-5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {iocs.map((ioc) => (
                <tr key={ioc.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="py-3 px-5 font-mono text-slate-900 dark:text-slate-100 max-w-xs truncate">
                    {ioc.indicator}
                  </td>
                  <td className="py-3 px-3 uppercase text-slate-500 dark:text-slate-400">{ioc.type}</td>
                  <td className="py-3 px-3 uppercase font-medium text-slate-700 dark:text-slate-300">
                    {ioc.source}
                  </td>
                  <td className="py-3 px-3 text-slate-600 dark:text-slate-300">{ioc.category}</td>
                  <td className="py-3 px-3 text-right font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                    {ioc.confidence}%
                  </td>
                  <td className="py-3 px-5 text-right">
                    {canDelete ? (
                      <button
                        type="button"
                        onClick={() => removeIoc(ioc.id)}
                        className="p-1 text-slate-400 hover:text-red-500 cursor-pointer"
                        aria-label="Delete IOC"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    ) : (
                      <span className="text-slate-400">—</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
