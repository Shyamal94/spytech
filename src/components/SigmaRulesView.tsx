import { useState } from 'react';
import { Play, Plus, Trash2 } from 'lucide-react';
import { authFetch } from '../lib/firebase.ts';
import type { AppRole, SecurityLog, SigmaRule } from '../types/siem.ts';
import { SeverityText } from './SeverityText.tsx';

interface SigmaRulesViewProps {
  rules: SigmaRule[];
  userRole: AppRole;
  onRefresh: () => void;
}

const DEFAULT_SIGMA_TEMPLATE = `title: Suspicious Curl Pipe to Shell
status: experimental
description: Detects remote script download piped directly to sh or bash interpreter.
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    CommandLine|contains:
      - 'curl '
      - '| sh'
      - '| bash'
  condition: selection
level: high
tags:
  - attack.execution
  - attack.t1059.004`;

export function SigmaRulesView({ rules, userRole, onRefresh }: SigmaRulesViewProps) {
  const [selectedId, setSelectedId] = useState<number | 'new'>(rules[0]?.id ?? 'new');
  const [yamlDraft, setYamlDraft] = useState(rules[0]?.yamlContent ?? DEFAULT_SIGMA_TEMPLATE);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [testResult, setTestResult] = useState<{
    matchedCount: number;
    sampleMatches: SecurityLog[];
  } | null>(null);

  const canEdit = userRole === 'admin' || userRole === 'analyst';
  const canDelete = userRole === 'admin';
  const selectedRule = selectedId === 'new' ? null : rules.find((r) => r.id === selectedId) ?? null;

  function selectRule(rule: SigmaRule) {
    setSelectedId(rule.id);
    setYamlDraft(rule.yamlContent);
    setStatusMsg(null);
    setErrorMsg(null);
    setTestResult(null);
  }

  function startNewRule() {
    setSelectedId('new');
    setYamlDraft(DEFAULT_SIGMA_TEMPLATE);
    setStatusMsg(null);
    setErrorMsg(null);
    setTestResult(null);
  }

  async function handleTest() {
    setBusy(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await authFetch('/api/rules/test', {
        method: 'POST',
        body: JSON.stringify({ yamlContent: yamlDraft }),
      });
      const json = (await res.json()) as {
        matchedCount?: number;
        sampleMatches?: SecurityLog[];
        error?: string;
      };
      if (!res.ok) {
        setErrorMsg(json.error ?? 'Sigma YAML validation failed.');
        setTestResult(null);
        return;
      }
      setTestResult({
        matchedCount: json.matchedCount ?? 0,
        sampleMatches: json.sampleMatches ?? [],
      });
      setStatusMsg(`Rule syntax valid. Matched ${json.matchedCount ?? 0} recent log event(s).`);
    } catch (error) {
      setErrorMsg(error instanceof Error ? error.message : 'Unable to test rule.');
    } finally {
      setBusy(false);
    }
  }

  async function handleSave() {
    setBusy(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      if (selectedId === 'new') {
        const res = await authFetch('/api/rules', {
          method: 'POST',
          body: JSON.stringify({ yamlContent: yamlDraft, matchField: 'any', enabled: true }),
        });
        const json = (await res.json()) as { rule?: SigmaRule; error?: string };
        if (!res.ok || !json.rule) {
          setErrorMsg(json.error ?? 'Unable to create rule.');
          return;
        }
        setSelectedId(json.rule.id);
        setStatusMsg('Sigma rule created and activated.');
        onRefresh();
      } else {
        const res = await authFetch(`/api/rules/${selectedId}`, {
          method: 'PATCH',
          body: JSON.stringify({ yamlContent: yamlDraft }),
        });
        const json = (await res.json()) as { rule?: SigmaRule; error?: string };
        if (!res.ok || !json.rule) {
          setErrorMsg(json.error ?? 'Unable to update rule.');
          return;
        }
        setStatusMsg('Sigma rule updated.');
        onRefresh();
      }
    } catch (error) {
      setErrorMsg(error instanceof Error ? error.message : 'Save failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleToggle(rule: SigmaRule) {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await authFetch(`/api/rules/${rule.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !rule.enabled }),
      });
      if (!res.ok) {
        const json = (await res.json()) as { error?: string };
        setErrorMsg(json.error ?? 'Unable to toggle rule.');
        return;
      }
      onRefresh();
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete(ruleId: number) {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await authFetch(`/api/rules/${ruleId}`, { method: 'DELETE' });
      if (!res.ok) {
        const json = (await res.json()) as { error?: string };
        setErrorMsg(json.error ?? 'Unable to delete rule.');
        return;
      }
      setStatusMsg('Sigma rule deleted.');
      startNewRule();
      onRefresh();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid lg:grid-cols-12 gap-6">
      {/* Rule Catalog */}
      <div className="lg:col-span-5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 overflow-hidden flex flex-col">
        <div className="px-4 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
            Sigma rules ({rules.length})
          </h2>
          {canEdit && (
            <button
              type="button"
              onClick={startNewRule}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              New rule
            </button>
          )}
        </div>
        <div className="divide-y divide-slate-100 dark:divide-slate-800/80 max-h-[640px] overflow-y-auto">
          {rules.map((rule) => (
            <div
              key={rule.id}
              onClick={() => selectRule(rule)}
              className={`p-4 cursor-pointer transition-colors ${
                selectedId === rule.id
                  ? 'bg-sky-50/70 dark:bg-sky-950/30'
                  : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
              }`}
            >
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                    {rule.title}
                  </div>
                  <div className="mt-1 flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 flex-wrap">
                    <SeverityText severity={rule.level} />
                    <span aria-hidden="true">·</span>
                    <span>{rule.logsourceProduct}/{rule.logsourceCategory}</span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums">{rule.hitCount} hits</span>
                  </div>
                </div>
                {canEdit && (
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      handleToggle(rule);
                    }}
                    className={`px-2 py-1 text-[11px] font-medium rounded border shrink-0 cursor-pointer ${
                      rule.enabled
                        ? 'border-emerald-300 dark:border-emerald-800 text-emerald-700 dark:text-emerald-400'
                        : 'border-slate-300 dark:border-slate-700 text-slate-500 dark:text-slate-400'
                    }`}
                  >
                    {rule.enabled ? 'Active' : 'Paused'}
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* YAML Editor */}
      <div className="lg:col-span-7 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              {selectedRule ? selectedRule.title : 'Create new Sigma rule'}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              {selectedRule
                ? `${selectedRule.ruleUid} · ${selectedRule.mitreTactic} (${selectedRule.mitreTechnique})`
                : 'Author YAML rules evaluated continuously on every ingested log event'}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={handleTest}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" />
              Test rule
            </button>
            {canEdit && (
              <button
                type="button"
                disabled={busy}
                onClick={handleSave}
                className="px-3.5 py-1.5 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 cursor-pointer disabled:opacity-50"
              >
                {selectedRule ? 'Save changes' : 'Create rule'}
              </button>
            )}
            {canDelete && selectedRule && (
              <button
                type="button"
                disabled={busy}
                onClick={() => handleDelete(selectedRule.id)}
                className="p-1.5 rounded-md border border-red-200 dark:border-red-900 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 cursor-pointer"
                aria-label="Delete rule"
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </div>

        <textarea
          rows={17}
          value={yamlDraft}
          disabled={!canEdit}
          onChange={(e) => setYamlDraft(e.target.value)}
          spellCheck={false}
          className="w-full p-4 rounded-md bg-slate-950 text-slate-100 border border-slate-800 font-mono text-xs leading-relaxed focus:outline-none focus:ring-2 focus:ring-sky-500/40"
        />

        {errorMsg && (
          <div className="p-3 text-xs rounded-md bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 text-red-700 dark:text-red-300">
            {errorMsg}
          </div>
        )}
        {statusMsg && (
          <div className="p-3 text-xs rounded-md bg-sky-50 dark:bg-sky-950/40 border border-sky-200 dark:border-sky-900 text-sky-700 dark:text-sky-300">
            {statusMsg}
          </div>
        )}

        {testResult && testResult.sampleMatches.length > 0 && (
          <div className="pt-2 space-y-2">
            <div className="text-xs font-medium text-slate-600 dark:text-slate-400">
              Matched sample events ({testResult.matchedCount})
            </div>
            <div className="divide-y divide-slate-100 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-md">
              {testResult.sampleMatches.map((log) => (
                <div key={log.id} className="px-3 py-2 text-xs font-mono text-slate-700 dark:text-slate-300 truncate">
                  {log.host} — {log.message}
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
