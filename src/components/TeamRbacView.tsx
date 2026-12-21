import { useState } from 'react';
import { authFetch } from '../lib/firebase.ts';
import type { AppRole, AuditLogItem, SiemUser } from '../types/siem.ts';
import { formatDateTime } from './SeverityText.tsx';

interface TeamRbacViewProps {
  users: SiemUser[];
  auditLogs: AuditLogItem[];
  currentUid: string;
  onRefresh: () => void;
}

export function TeamRbacView({ users, auditLogs, currentUid, onRefresh }: TeamRbacViewProps) {
  const [feedback, setFeedback] = useState<string | null>(null);

  async function handleRoleChange(targetUid: string, role: AppRole) {
    setFeedback(null);
    const res = await authFetch(`/api/users/${targetUid}/role`, {
      method: 'PATCH',
      body: JSON.stringify({ role }),
    });
    const json = (await res.json()) as { error?: string };
    if (!res.ok) {
      setFeedback(json.error ?? 'Failed to update role.');
      return;
    }
    setFeedback('Role updated successfully.');
    onRefresh();
  }

  return (
    <div className="space-y-6">
      <div className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Team &amp; RBAC access control
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Admin manages users, tokens, and rule deletion · Analyst triages alerts and ingests logs · Viewer has read-only access.
            </p>
          </div>
          {feedback && (
            <span className="text-xs text-sky-600 dark:text-sky-400 font-medium">{feedback}</span>
          )}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 font-medium text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-5">User</th>
                <th className="py-2.5 px-3">Email</th>
                <th className="py-2.5 px-3">Last seen</th>
                <th className="py-2.5 px-5 text-right">Role</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {users.map((u) => (
                <tr key={u.uid}>
                  <td className="py-3 px-5 font-medium text-slate-900 dark:text-slate-100">
                    {u.displayName} {u.uid === currentUid ? '(you)' : ''}
                  </td>
                  <td className="py-3 px-3 text-slate-600 dark:text-slate-300 font-mono">{u.email}</td>
                  <td className="py-3 px-3 text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                    {formatDateTime(u.lastSeenAt)}
                  </td>
                  <td className="py-3 px-5 text-right">
                    <select
                      value={u.role}
                      disabled={u.uid === currentUid}
                      onChange={(e) => handleRoleChange(u.uid, e.target.value as AppRole)}
                      className="px-2.5 py-1.5 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 disabled:opacity-60"
                    >
                      <option value="admin">Admin</option>
                      <option value="analyst">Analyst</option>
                      <option value="viewer">Viewer</option>
                    </select>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Security Audit Log */}
      <div className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">Audit log</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 font-medium text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-5">Timestamp</th>
                <th className="py-2.5 px-3">Actor</th>
                <th className="py-2.5 px-3">Action</th>
                <th className="py-2.5 px-3">Resource</th>
                <th className="py-2.5 px-5">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {auditLogs.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-slate-500 dark:text-slate-400">
                    No privileged actions logged yet.
                  </td>
                </tr>
              ) : (
                auditLogs.map((entry) => (
                  <tr key={entry.id}>
                    <td className="py-2.5 px-5 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {formatDateTime(entry.createdAt)}
                    </td>
                    <td className="py-2.5 px-3 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      {entry.actorEmail} ({entry.actorRole})
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {entry.action}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      {entry.resource}
                    </td>
                    <td className="py-2.5 px-5 text-slate-600 dark:text-slate-400">{entry.details}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
