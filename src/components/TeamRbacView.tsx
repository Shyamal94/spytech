import { useState } from 'react';
import { Check, CheckCircle2, Copy, KeyRound, Mail, X, XCircle } from 'lucide-react';
import { authFetch } from '../lib/firebase.ts';
import type { AccessRequestItem, AppRole, AuditLogItem, SiemUser } from '../types/siem.ts';
import { formatDateTime } from './SeverityText.tsx';

interface IssuedCredentials {
  email: string;
  fullName: string;
  role: string;
  loginId: string;
  tempPassword: string;
  signInUrl: string;
}

interface TeamRbacViewProps {
  users: SiemUser[];
  auditLogs: AuditLogItem[];
  accessRequests: AccessRequestItem[];
  mailerStatus: { configured: boolean; from: string | null; label: string } | null;
  currentUid: string;
  onRefresh: () => void;
}

export function TeamRbacView({
  users,
  auditLogs,
  accessRequests,
  mailerStatus,
  currentUid,
  onRefresh,
}: TeamRbacViewProps) {
  const [feedback, setFeedback] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [roleSelections, setRoleSelections] = useState<Record<number, AppRole>>({});
  const [noteSelections, setNoteSelections] = useState<Record<number, string>>({});

  const [issuedModal, setIssuedModal] = useState<{
    credentials: IssuedCredentials;
    emailDeliveryStatus: string;
    emailError?: string;
  } | null>(null);
  const [copied, setCopied] = useState(false);

  const pendingRequests = accessRequests.filter((r) => r.status === 'pending');
  const reviewedRequests = accessRequests.filter((r) => r.status !== 'pending');

  async function handleApprove(req: AccessRequestItem) {
    setBusyId(`req-${req.id}`);
    setErrorMsg(null);
    setFeedback(null);
    try {
      const assignedRole = roleSelections[req.id] ?? req.requestedRole;
      const reviewNote = noteSelections[req.id] ?? '';
      const res = await authFetch(`/api/access-requests/${req.id}/approve`, {
        method: 'POST',
        body: JSON.stringify({ role: assignedRole, reviewNote }),
      });
      const json = (await res.json()) as {
        issuedCredentials?: IssuedCredentials;
        emailDelivery?: { status: string; error?: string };
        error?: string;
      };
      if (!res.ok || !json.issuedCredentials) {
        setErrorMsg(json.error ?? 'Failed to approve access request.');
        return;
      }
      setIssuedModal({
        credentials: json.issuedCredentials,
        emailDeliveryStatus: json.emailDelivery?.status ?? 'manual_required',
        emailError: json.emailDelivery?.error,
      });
      onRefresh();
    } finally {
      setBusyId(null);
    }
  }

  async function handleReject(req: AccessRequestItem) {
    setBusyId(`req-${req.id}`);
    setErrorMsg(null);
    setFeedback(null);
    try {
      const reviewNote = noteSelections[req.id] ?? '';
      const res = await authFetch(`/api/access-requests/${req.id}/reject`, {
        method: 'POST',
        body: JSON.stringify({ reviewNote }),
      });
      const json = (await res.json()) as { error?: string };
      if (!res.ok) {
        setErrorMsg(json.error ?? 'Failed to reject request.');
        return;
      }
      setFeedback(`Rejected registration request from ${req.email}.`);
      onRefresh();
    } finally {
      setBusyId(null);
    }
  }

  async function handleRoleChange(targetUid: string, role: AppRole) {
    setFeedback(null);
    setErrorMsg(null);
    const res = await authFetch(`/api/users/${targetUid}/role`, {
      method: 'PATCH',
      body: JSON.stringify({ role }),
    });
    const json = (await res.json()) as { error?: string };
    if (!res.ok) {
      setErrorMsg(json.error ?? 'Failed to update role.');
      return;
    }
    setFeedback('Role updated successfully.');
    onRefresh();
  }

  async function handleStatusToggle(user: SiemUser) {
    const nextStatus = user.accountStatus === 'disabled' ? 'active' : 'disabled';
    setFeedback(null);
    setErrorMsg(null);
    const res = await authFetch(`/api/users/${user.uid}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ accountStatus: nextStatus }),
    });
    const json = (await res.json()) as { error?: string };
    if (!res.ok) {
      setErrorMsg(json.error ?? 'Unable to update account status.');
      return;
    }
    setFeedback(`${user.email} is now ${nextStatus}.`);
    onRefresh();
  }

  async function handleResetPassword(user: SiemUser) {
    setBusyId(`reset-${user.uid}`);
    setErrorMsg(null);
    setFeedback(null);
    try {
      const res = await authFetch(`/api/users/${user.uid}/reset-password`, {
        method: 'POST',
      });
      const json = (await res.json()) as {
        issuedCredentials?: IssuedCredentials;
        emailDelivery?: { status: string; error?: string };
        error?: string;
      };
      if (!res.ok || !json.issuedCredentials) {
        setErrorMsg(json.error ?? 'Failed to reset password.');
        return;
      }
      setIssuedModal({
        credentials: json.issuedCredentials,
        emailDeliveryStatus: json.emailDelivery?.status ?? 'manual_required',
        emailError: json.emailDelivery?.error,
      });
      onRefresh();
    } finally {
      setBusyId(null);
    }
  }

  function buildCredentialText(creds: IssuedCredentials): string {
    return [
      `Hello ${creds.fullName},`,
      '',
      'Your spytech94 SIEM account has been approved.',
      `Role: ${creds.role}`,
      `Login ID: ${creds.loginId}`,
      `Temporary Password: ${creds.tempPassword}`,
      `Sign In URL: ${creds.signInUrl}`,
      '',
      'Please change your password immediately after signing in.',
    ].join('\n');
  }

  function copyCredentials() {
    if (!issuedModal) return;
    navigator.clipboard?.writeText(buildCredentialText(issuedModal.credentials));
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  return (
    <div className="space-y-6">
      {(feedback || errorMsg) && (
        <div
          className={`p-3 text-xs rounded-md border ${
            errorMsg
              ? 'bg-red-50 dark:bg-red-950/40 border-red-200 dark:border-red-900 text-red-700 dark:text-red-300'
              : 'bg-sky-50 dark:bg-sky-950/40 border-sky-200 dark:border-sky-900 text-sky-700 dark:text-sky-300'
          }`}
        >
          {errorMsg || feedback}
        </div>
      )}

      {/* Pending Access Requests */}
      <div className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Pending registration approvals ({pendingRequests.length})
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Approving a request generates a unique Login ID and temporary password and emails them to the applicant.
            </p>
          </div>
          <div className="inline-flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
            <Mail className="w-3.5 h-3.5 text-sky-600 dark:text-sky-400" />
            {mailerStatus?.label ?? 'SMTP check pending'}
          </div>
        </div>

        {pendingRequests.length === 0 ? (
          <div className="py-8 px-5 text-center text-xs text-slate-500 dark:text-slate-400">
            No pending registration requests. New submissions from the Sign In page appear here in real time.
          </div>
        ) : (
          <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
            {pendingRequests.map((req) => (
              <div key={req.id} className="p-5 space-y-3">
                <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
                  <div className="min-w-0 space-y-1">
                    <div className="text-sm font-semibold text-slate-900 dark:text-white">
                      {req.fullName}{' '}
                      <span className="font-mono text-xs font-normal text-slate-500 dark:text-slate-400">
                        · {req.email}
                      </span>
                    </div>
                    <div className="text-xs text-slate-500 dark:text-slate-400">
                      {req.organization || 'No department specified'} · Requested{' '}
                      <span className="capitalize font-medium text-slate-700 dark:text-slate-300">
                        {req.requestedRole}
                      </span>{' '}
                      · {formatDateTime(req.createdAt)}
                    </div>
                    <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed pt-1">
                      {req.reason}
                    </p>
                  </div>

                  <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2 shrink-0">
                    <select
                      value={roleSelections[req.id] ?? req.requestedRole}
                      onChange={(e) =>
                        setRoleSelections((prev) => ({
                          ...prev,
                          [req.id]: e.target.value as AppRole,
                        }))
                      }
                      className="px-2.5 py-1.5 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                    >
                      <option value="analyst">Assign: Analyst</option>
                      <option value="viewer">Assign: Viewer</option>
                      <option value="admin">Assign: Admin</option>
                    </select>
                    <input
                      type="text"
                      value={noteSelections[req.id] ?? ''}
                      onChange={(e) =>
                        setNoteSelections((prev) => ({ ...prev, [req.id]: e.target.value }))
                      }
                      placeholder="Optional note for email"
                      className="px-2.5 py-1.5 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 sm:w-44"
                    />
                    <button
                      type="button"
                      disabled={busyId === `req-${req.id}`}
                      onClick={() => handleApprove(req)}
                      className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500 disabled:opacity-50 whitespace-nowrap cursor-pointer"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      Approve &amp; email
                    </button>
                    <button
                      type="button"
                      disabled={busyId === `req-${req.id}`}
                      onClick={() => handleReject(req)}
                      className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-red-200 dark:border-red-900 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 disabled:opacity-50 whitespace-nowrap cursor-pointer"
                    >
                      <XCircle className="w-3.5 h-3.5" />
                      Reject
                    </button>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Team & RBAC Table */}
      <div className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
            Team &amp; RBAC access control ({users.length})
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Admin manages users, approvals, tokens, and rule deletion · Analyst triages alerts and ingests logs · Viewer has read-only access.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 font-medium text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-5">User</th>
                <th className="py-2.5 px-3">Login ID</th>
                <th className="py-2.5 px-3">Email</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3">Role</th>
                <th className="py-2.5 px-5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {users.map((u) => (
                <tr key={u.uid}>
                  <td className="py-3 px-5 font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                    {u.displayName} {u.uid === currentUid ? '(you)' : ''}
                  </td>
                  <td className="py-3 px-3 font-mono text-slate-600 dark:text-slate-300 whitespace-nowrap">
                    {u.loginId ?? 'Google SSO'}
                  </td>
                  <td className="py-3 px-3 text-slate-600 dark:text-slate-300 font-mono whitespace-nowrap">
                    {u.email}
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap">
                    <span
                      className={
                        u.accountStatus === 'disabled'
                          ? 'text-red-600 dark:text-red-400 font-medium'
                          : 'text-emerald-600 dark:text-emerald-400 font-medium'
                      }
                    >
                      {u.accountStatus === 'disabled' ? 'Disabled' : 'Active'}
                    </span>
                  </td>
                  <td className="py-3 px-3">
                    <select
                      value={u.role}
                      disabled={u.uid === currentUid}
                      onChange={(e) => handleRoleChange(u.uid, e.target.value as AppRole)}
                      className="px-2 py-1 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 disabled:opacity-60"
                    >
                      <option value="admin">Admin</option>
                      <option value="analyst">Analyst</option>
                      <option value="viewer">Viewer</option>
                    </select>
                  </td>
                  <td className="py-3 px-5 text-right whitespace-nowrap space-x-2">
                    <button
                      type="button"
                      disabled={busyId === `reset-${u.uid}`}
                      onClick={() => handleResetPassword(u)}
                      className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer disabled:opacity-50"
                    >
                      <KeyRound className="w-3 h-3" />
                      Reset password
                    </button>
                    {u.uid !== currentUid && (
                      <button
                        type="button"
                        onClick={() => handleStatusToggle(u)}
                        className="px-2 py-1 rounded border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                      >
                        {u.accountStatus === 'disabled' ? 'Enable' : 'Disable'}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Reviewed Access History */}
      {reviewedRequests.length > 0 && (
        <div className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900/70 overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Reviewed registration history
            </h3>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-5">Applicant</th>
                  <th className="py-2.5 px-3">Decision</th>
                  <th className="py-2.5 px-3">Issued Login ID</th>
                  <th className="py-2.5 px-3">Email status</th>
                  <th className="py-2.5 px-5">Reviewed</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {reviewedRequests.map((req) => (
                  <tr key={req.id}>
                    <td className="py-2.5 px-5 text-slate-900 dark:text-slate-100">
                      {req.fullName} · <span className="font-mono text-slate-500">{req.email}</span>
                    </td>
                    <td className="py-2.5 px-3 capitalize font-medium">
                      <span
                        className={
                          req.status === 'approved'
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : 'text-red-600 dark:text-red-400'
                        }
                      >
                        {req.status}
                      </span>
                      {req.approvedRole ? ` (${req.approvedRole})` : ''}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-600 dark:text-slate-300">
                      {req.issuedLoginId ?? '—'}
                    </td>
                    <td className="py-2.5 px-3 text-slate-500 dark:text-slate-400">
                      {req.emailDeliveryStatus === 'sent'
                        ? 'Email sent'
                        : req.emailDeliveryStatus === 'manual_required'
                          ? 'Manual share'
                          : req.emailDeliveryStatus}
                    </td>
                    <td className="py-2.5 px-5 font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      {formatDateTime(req.reviewedAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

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

      {/* One-Time Issued Credentials Modal */}
      {issuedModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/60 backdrop-blur-[1px]">
          <div className="w-full max-w-lg rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-2xl p-6 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                  Credentials generated for {issuedModal.credentials.fullName}
                </h3>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  {issuedModal.emailDeliveryStatus === 'sent'
                    ? `Sent automatically via email to ${issuedModal.credentials.email}.`
                    : issuedModal.emailDeliveryStatus === 'failed'
                      ? `Email delivery failed (${issuedModal.emailError ?? 'SMTP error'}). Copy or open mail draft below.`
                      : `SMTP is not configured yet. Copy these credentials or open your mail client to send them to ${issuedModal.credentials.email}.`}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setIssuedModal(null)}
                className="p-1 rounded text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                aria-label="Close modal"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-4 rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-2 text-xs font-mono">
              <div className="flex justify-between gap-3">
                <span className="text-slate-500 dark:text-slate-400 font-sans">Email</span>
                <span className="text-slate-900 dark:text-white">{issuedModal.credentials.email}</span>
              </div>
              <div className="flex justify-between gap-3">
                <span className="text-slate-500 dark:text-slate-400 font-sans">Assigned Role</span>
                <span className="text-slate-900 dark:text-white capitalize">{issuedModal.credentials.role}</span>
              </div>
              <div className="flex justify-between gap-3">
                <span className="text-slate-500 dark:text-slate-400 font-sans">Login ID</span>
                <span className="text-sky-600 dark:text-sky-400 font-semibold">
                  {issuedModal.credentials.loginId}
                </span>
              </div>
              <div className="flex justify-between gap-3">
                <span className="text-slate-500 dark:text-slate-400 font-sans">Temporary Password</span>
                <span className="text-amber-600 dark:text-amber-400 font-semibold select-all">
                  {issuedModal.credentials.tempPassword}
                </span>
              </div>
            </div>

            <p className="text-xs text-amber-700 dark:text-amber-300">
              Save or send these now — the plaintext temporary password is never stored and cannot be viewed again after closing this window.
            </p>

            <div className="flex flex-wrap items-center justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={copyCredentials}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? 'Copied' : 'Copy credentials'}
              </button>
              <a
                href={`mailto:${encodeURIComponent(issuedModal.credentials.email)}?subject=${encodeURIComponent('Your spytech94 SIEM Login ID & Password')}&body=${encodeURIComponent(buildCredentialText(issuedModal.credentials))}`}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400"
              >
                <Mail className="w-3.5 h-3.5" />
                Open email draft
              </a>
              <button
                type="button"
                onClick={() => setIssuedModal(null)}
                className="px-3.5 py-2 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 cursor-pointer"
              >
                Done
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
