import { useState } from 'react';
import {
  CheckCircle2,
  Database,
  KeyRound,
  Lock,
  Moon,
  Radio,
  ShieldCheck,
  Sun,
  UserPlus,
} from 'lucide-react';
import { setMemorySessionToken, signInWithGoogle } from '../lib/firebase.ts';
import type { AppRole } from '../types/siem.ts';

interface AuthGateProps {
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  authError: string | null;
  onCredentialAuthenticated: (user: {
    uid: string;
    email: string;
    displayName: string;
    role: AppRole;
    loginId: string | null;
    mustChangePassword: boolean;
    authProvider: 'credentials';
  }) => void;
}

export function AuthGate({
  theme,
  onToggleTheme,
  authError,
  onCredentialAuthenticated,
}: AuthGateProps) {
  const [mode, setMode] = useState<'signin' | 'register'>('signin');
  const [bannerBroken, setBannerBroken] = useState(false);
  const [emblemBroken, setEmblemBroken] = useState(false);

  // Google Sign-In
  const [signingInGoogle, setSigningInGoogle] = useState(false);

  // Credential Sign-In
  const [loginId, setLoginId] = useState('');
  const [password, setPassword] = useState('');
  const [signingInCreds, setSigningInCreds] = useState(false);

  // Registration Request
  const [fullName, setFullName] = useState('');
  const [regEmail, setRegEmail] = useState('');
  const [organization, setOrganization] = useState('');
  const [requestedRole, setRequestedRole] = useState<'analyst' | 'viewer'>('analyst');
  const [reason, setReason] = useState('');
  const [submittingRequest, setSubmittingRequest] = useState(false);
  const [requestSuccess, setRequestSuccess] = useState<string | null>(null);

  const [localError, setLocalError] = useState<string | null>(null);

  async function handleGoogleSignIn() {
    setSigningInGoogle(true);
    setLocalError(null);
    try {
      await signInWithGoogle();
    } catch (error) {
      setLocalError(
        error instanceof Error ? error.message : 'Unable to complete Google sign-in.',
      );
    } finally {
      setSigningInGoogle(false);
    }
  }

  async function handleCredentialLogin(e: React.FormEvent) {
    e.preventDefault();
    setSigningInCreds(true);
    setLocalError(null);
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ loginId: loginId.trim(), password }),
      });
      const json = (await res.json()) as {
        token?: string;
        user?: {
          uid: string;
          email: string;
          displayName: string;
          role: AppRole;
          loginId: string | null;
          mustChangePassword: boolean;
          authProvider: 'credentials';
        };
        error?: string;
      };
      if (!res.ok || !json.token || !json.user) {
        setLocalError(json.error ?? 'Invalid Login ID or password.');
        return;
      }
      setMemorySessionToken(json.token);
      setPassword('');
      onCredentialAuthenticated(json.user);
    } catch {
      setLocalError('Unable to reach authentication server.');
    } finally {
      setSigningInCreds(false);
    }
  }

  async function handleAccessRequest(e: React.FormEvent) {
    e.preventDefault();
    setSubmittingRequest(true);
    setLocalError(null);
    setRequestSuccess(null);
    try {
      const res = await fetch('/api/auth/request-access', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          fullName: fullName.trim(),
          email: regEmail.trim(),
          organization: organization.trim(),
          requestedRole,
          reason: reason.trim(),
        }),
      });
      const json = (await res.json()) as { message?: string; error?: string };
      if (!res.ok) {
        setLocalError(json.error ?? 'Unable to submit access request.');
        return;
      }
      setRequestSuccess(
        json.message ??
          'Request submitted for admin approval. Your Login ID and password will be emailed once accepted.',
      );
      setFullName('');
      setRegEmail('');
      setOrganization('');
      setReason('');
    } catch {
      setLocalError('Unable to submit registration request right now.');
    } finally {
      setSubmittingRequest(false);
    }
  }

  const displayedError = localError || authError;

  return (
    <div className="min-h-screen grid lg:grid-cols-12 bg-slate-50 dark:bg-[#0B1120] text-slate-900 dark:text-slate-100">
      {/* Visual Architectural Panel */}
      <div className="relative hidden lg:flex lg:col-span-7 flex-col justify-between overflow-hidden border-r border-slate-200 dark:border-slate-800/80 bg-slate-900">
        {!bannerBroken ? (
          <img
            src="/src/assets/images/spytech_login_banner_1797835156944.jpg"
            alt="spytech94 security operations center"
            referrerPolicy="no-referrer"
            onError={() => setBannerBroken(true)}
            className="absolute inset-0 w-full h-full object-cover"
          />
        ) : (
          <div className="absolute inset-0 bg-gradient-to-br from-slate-900 via-slate-800 to-slate-950" />
        )}
        <div className="absolute inset-0 bg-gradient-to-t from-slate-950/90 via-slate-950/45 to-slate-950/30" />

        <div className="relative z-10 p-10 flex items-center gap-3">
          {!emblemBroken ? (
            <img
              src="/src/assets/images/spytech_brand_emblem_1797835157585.jpg"
              alt="spytech94 emblem"
              referrerPolicy="no-referrer"
              onError={() => setEmblemBroken(true)}
              className="w-9 h-9 rounded-md object-cover border border-slate-600/60"
            />
          ) : (
            <div className="w-9 h-9 rounded-md bg-slate-800 border border-slate-600 flex items-center justify-center">
              <ShieldCheck className="w-5 h-5 text-sky-400" />
            </div>
          )}
          <span className="text-lg font-semibold tracking-tight text-white">spytech94</span>
        </div>

        <div className="relative z-10 p-10 max-w-xl">
          <h1 className="text-3xl xl:text-4xl font-semibold tracking-tight text-white leading-tight [text-wrap:balance]">
            Real-time security monitoring and alert response.
          </h1>
          <p className="mt-4 text-sm leading-relaxed text-slate-300">
            Ingest Sysmon, Winlogbeat, Filebeat, and Suricata telemetry through Kafka and OpenSearch
            pipelines, evaluate Sigma rules continuously, enrich indicators with MISP and AbuseIPDB,
            and manage analyst onboarding through admin-approved email credentials.
          </p>

          <div className="mt-8 pt-6 border-t border-white/15 grid grid-cols-3 gap-6 text-slate-200">
            <div>
              <Radio className="w-4 h-4 text-sky-400 mb-2" />
              <div className="text-sm font-medium text-white">Live streaming</div>
              <div className="text-xs text-slate-400 mt-0.5">Authenticated WebSocket</div>
            </div>
            <div>
              <Database className="w-4 h-4 text-sky-400 mb-2" />
              <div className="text-sm font-medium text-white">Indexed storage</div>
              <div className="text-xs text-slate-400 mt-0.5">PostgreSQL &amp; OpenSearch</div>
            </div>
            <div>
              <Lock className="w-4 h-4 text-sky-400 mb-2" />
              <div className="text-sm font-medium text-white">Approved access</div>
              <div className="text-xs text-slate-400 mt-0.5">Admin mail ID &amp; RBAC</div>
            </div>
          </div>
        </div>
      </div>

      {/* Sign-In & Registration Panel */}
      <div className="lg:col-span-5 flex flex-col justify-between p-6 sm:p-10 lg:p-12">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5 lg:hidden">
            <ShieldCheck className="w-6 h-6 text-sky-600 dark:text-sky-400" />
            <span className="text-lg font-semibold tracking-tight">spytech94</span>
          </div>
          <div className="hidden lg:block text-xs text-slate-500 dark:text-slate-400">
            Security Information &amp; Event Management
          </div>
          <button
            type="button"
            onClick={onToggleTheme}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {theme === 'dark' ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
            {theme === 'dark' ? 'Light theme' : 'Dark theme'}
          </button>
        </div>

        <div className="my-auto py-8 max-w-sm w-full mx-auto">
          <h2 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
            {mode === 'signin' ? 'Sign in to spytech94' : 'Request access'}
          </h2>
          <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
            {mode === 'signin'
              ? 'Enter your approved Login ID and password, or continue with Google SSO.'
              : 'Submit your details for administrator approval. Once accepted, your Login ID and password are sent by email.'}
          </p>

          {/* Segmented Mode Toggle */}
          <div className="mt-5 grid grid-cols-2 gap-1 p-1 rounded-md bg-slate-200/70 dark:bg-slate-800/70">
            <button
              type="button"
              onClick={() => {
                setMode('signin');
                setLocalError(null);
                setRequestSuccess(null);
              }}
              className={`inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                mode === 'signin'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <KeyRound className="w-3.5 h-3.5" />
              Sign in
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setLocalError(null);
              }}
              className={`inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                mode === 'register'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <UserPlus className="w-3.5 h-3.5" />
              Request access
            </button>
          </div>

          {displayedError && (
            <div className="mt-4 p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/50 border border-red-200 dark:border-red-900 rounded-md">
              {displayedError}
            </div>
          )}

          {mode === 'signin' ? (
            <div className="mt-5 space-y-4">
              <form onSubmit={handleCredentialLogin} className="space-y-3">
                <div>
                  <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Login ID or email
                  </label>
                  <input
                    type="text"
                    required
                    value={loginId}
                    onChange={(e) => setLoginId(e.target.value)}
                    placeholder="SP94-XXXXXX or email"
                    autoComplete="username"
                    className="w-full px-3 py-2 text-sm font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-sky-500/40"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Password
                  </label>
                  <input
                    type="password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter password"
                    autoComplete="current-password"
                    className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-sky-500/40"
                  />
                </div>
                <button
                  type="submit"
                  disabled={signingInCreds}
                  className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 disabled:opacity-60 transition-colors cursor-pointer"
                >
                  <KeyRound className="w-4 h-4 shrink-0" />
                  {signingInCreds ? 'Signing in...' : 'Sign in with Login ID'}
                </button>
              </form>

              <div className="relative py-1">
                <div className="absolute inset-0 flex items-center">
                  <div className="w-full border-t border-slate-200 dark:border-slate-800" />
                </div>
                <div className="relative flex justify-center text-[11px] text-slate-500 dark:text-slate-400">
                  <span className="px-2 bg-slate-50 dark:bg-[#0B1120]">or administrator SSO</span>
                </div>
              </div>

              <button
                type="button"
                onClick={handleGoogleSignIn}
                disabled={signingInGoogle}
                className="w-full inline-flex items-center justify-center gap-2.5 px-4 py-2.5 text-sm font-medium rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-60 transition-colors cursor-pointer"
              >
                <ShieldCheck className="w-4 h-4 text-sky-600 dark:text-sky-400 shrink-0" />
                {signingInGoogle ? 'Connecting...' : 'Continue with Google'}
              </button>
            </div>
          ) : requestSuccess ? (
            <div className="mt-5 p-4 rounded-lg border border-emerald-200 dark:border-emerald-900 bg-emerald-50 dark:bg-emerald-950/40 space-y-3">
              <div className="flex items-start gap-2.5">
                <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 mt-0.5 shrink-0" />
                <div className="text-xs leading-relaxed text-emerald-800 dark:text-emerald-200">
                  {requestSuccess}
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  setMode('signin');
                  setRequestSuccess(null);
                }}
                className="text-xs font-medium text-emerald-700 dark:text-emerald-300 hover:underline cursor-pointer"
              >
                Back to sign in
              </button>
            </div>
          ) : (
            <form onSubmit={handleAccessRequest} className="mt-5 space-y-3 text-xs">
              <div>
                <label className="block font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Full name
                </label>
                <input
                  type="text"
                  required
                  minLength={2}
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Alex Rivera"
                  className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Work email (credentials will be sent here)
                </label>
                <input
                  type="email"
                  required
                  value={regEmail}
                  onChange={(e) => setRegEmail(e.target.value)}
                  placeholder="analyst@company.com"
                  className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div className="grid grid-cols-2 gap-2.5">
                <div>
                  <label className="block font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Department
                  </label>
                  <input
                    type="text"
                    value={organization}
                    onChange={(e) => setOrganization(e.target.value)}
                    placeholder="SOC Team"
                    className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div>
                  <label className="block font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Requested role
                  </label>
                  <select
                    value={requestedRole}
                    onChange={(e) => setRequestedRole(e.target.value as 'analyst' | 'viewer')}
                    className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                  >
                    <option value="analyst">Analyst</option>
                    <option value="viewer">Viewer</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="block font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Reason for access
                </label>
                <textarea
                  rows={2}
                  required
                  minLength={5}
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  placeholder="Describe why you need access to spytech94 SIEM"
                  className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <button
                type="submit"
                disabled={submittingRequest}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 disabled:opacity-60 transition-colors cursor-pointer"
              >
                <UserPlus className="w-4 h-4 shrink-0" />
                {submittingRequest ? 'Submitting request...' : 'Submit for admin approval'}
              </button>
            </form>
          )}
        </div>

        <div className="text-xs text-slate-500 dark:text-slate-500 flex items-center justify-between">
          <span>© {new Date().getFullYear()} spytech94</span>
          <span>Admin-approved onboarding</span>
        </div>
      </div>
    </div>
  );
}
