import { AlertCircle, AlertTriangle, CheckCircle2, Info, Search } from 'lucide-react';
import type { AlertStatus, SeverityLevel } from '../types/siem.ts';

export function SeverityText({ severity }: { severity: SeverityLevel | string }) {
  const s = severity.toLowerCase();
  if (s === 'critical') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-600 dark:text-red-400 whitespace-nowrap">
        <AlertCircle className="w-3.5 h-3.5 shrink-0" />
        Critical
      </span>
    );
  }
  if (s === 'high') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-orange-600 dark:text-orange-400 whitespace-nowrap">
        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
        High
      </span>
    );
  }
  if (s === 'medium') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-600 dark:text-amber-400 whitespace-nowrap">
        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
        Medium
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-600 dark:text-sky-400 whitespace-nowrap">
      <Info className="w-3.5 h-3.5 shrink-0" />
      Low
    </span>
  );
}

export function StatusText({ status }: { status: AlertStatus | string }) {
  const s = status.toLowerCase();
  if (s === 'open') {
    return <span className="text-xs font-medium text-red-600 dark:text-red-400 whitespace-nowrap">Open</span>;
  }
  if (s === 'investigating') {
    return (
      <span className="inline-flex items-center gap-1 text-xs font-medium text-amber-600 dark:text-amber-400 whitespace-nowrap">
        <Search className="w-3 h-3 shrink-0" />
        Investigating
      </span>
    );
  }
  if (s === 'resolved') {
    return (
      <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-600 dark:text-emerald-400 whitespace-nowrap">
        <CheckCircle2 className="w-3 h-3 shrink-0" />
        Resolved
      </span>
    );
  }
  return <span className="text-xs font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap">False positive</span>;
}

export function formatShortTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString([], {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

export function formatSourceLabel(source: string): string {
  const map: Record<string, string> = {
    sysmon: 'Sysmon',
    winlogbeat: 'Winlogbeat',
    filebeat: 'Filebeat',
    suricata: 'Suricata',
    api: 'API Ingest',
  };
  return map[source.toLowerCase()] ?? source;
}
