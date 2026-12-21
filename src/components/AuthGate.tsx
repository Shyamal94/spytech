import { useState } from 'react';
import { Moon, ShieldCheck, Sun, Lock, Radio, Database } from 'lucide-react';
import { signInWithGoogle } from '../lib/firebase.ts';

interface AuthGateProps {
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  authError: string | null;
}

export function AuthGate({ theme, onToggleTheme, authError }: AuthGateProps) {
  const [signingIn, setSigningIn] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const [bannerBroken, setBannerBroken] = useState(false);
  const [emblemBroken, setEmblemBroken] = useState(false);

  async function handleSignIn() {
    setSigningIn(true);
    setLocalError(null);
    try {
      await signInWithGoogle();
    } catch (error) {
      setLocalError(
        error instanceof Error ? error.message : 'Unable to complete sign-in. Please try again.',
      );
    } finally {
      setSigningIn(false);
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
            and triage live WebSocket alerts from one unified console.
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
              <div className="text-sm font-medium text-white">Role access</div>
              <div className="text-xs text-slate-400 mt-0.5">JWT verification &amp; RBAC</div>
            </div>
          </div>
        </div>
      </div>

      {/* Sign-In Panel */}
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

        <div className="my-auto py-12 max-w-sm w-full mx-auto">
          <h2 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
            Sign in to spytech94
          </h2>
          <p className="mt-2 text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
            Access live alert queues, Sigma detection rules, threat intelligence lookups, and
            collector ingestion pipelines using your Google account.
          </p>

          {displayedError && (
            <div className="mt-5 p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/50 border border-red-200 dark:border-red-900 rounded-md">
              {displayedError}
            </div>
          )}

          <button
            type="button"
            onClick={handleSignIn}
            disabled={signingIn}
            className="mt-6 w-full inline-flex items-center justify-center gap-2.5 px-4 py-2.5 text-sm font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 disabled:opacity-60 transition-colors cursor-pointer"
          >
            <ShieldCheck className="w-4 h-4 shrink-0" />
            {signingIn ? 'Signing in...' : 'Continue with Google'}
          </button>

          <div className="mt-8 pt-6 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400 space-y-2">
            <div className="font-medium text-slate-700 dark:text-slate-300">Included platform stack</div>
            <p className="leading-relaxed">
              React · Tailwind CSS · Node.js &amp; Express · PostgreSQL · OpenSearch · WebSocket ·
              Apache Kafka · Sysmon · Winlogbeat · Filebeat · Suricata · MISP · AbuseIPDB · Sigma ·
              Docker · Prometheus · Grafana
            </p>
          </div>
        </div>

        <div className="text-xs text-slate-500 dark:text-slate-500 flex items-center justify-between">
          <span>© {new Date().getFullYear()} spytech94</span>
          <span>Universal theme ready</span>
        </div>
      </div>
    </div>
  );
}
