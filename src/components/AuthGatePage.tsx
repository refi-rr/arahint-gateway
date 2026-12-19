import React, { useEffect, useState } from 'react';
import {
  AlertCircle,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Shield,
  ShieldCheck,
  UserPlus,
} from 'lucide-react';
import {
  bootstrapInitialAdmin,
  checkAdminBootstrapStatus,
  signInAdminWithEmailPassword,
  signInReadOnlyWithGoogleSSO,
} from '../lib/firebase';
import { validateAdminBootstrapForm, validateAdminLoginForm } from '../utils/rbac';

interface AuthGatePageProps {
  onAuthComplete?: (message: string) => void;
}

function formatFirebaseAuthError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  if (raw.includes('auth/operation-not-allowed')) {
    return 'Email/Password sign-in is not enabled yet in Firebase Console. Open Firebase Console -> Authentication -> Sign-in method and enable Email/Password.';
  }
  if (raw.includes('auth/unauthorized-domain')) {
    return 'This domain is not authorized for Google SSO yet. Add this hostname in Firebase Console -> Authentication -> Settings -> Authorized domains.';
  }
  if (raw.includes('auth/popup-closed-by-user')) {
    return 'Google sign-in popup was closed before completing authentication.';
  }
  if (raw.includes('auth/invalid-credential') || raw.includes('auth/wrong-password') || raw.includes('auth/user-not-found')) {
    return 'Invalid admin email or password.';
  }
  if (raw.includes('auth/email-already-in-use')) {
    return 'An account with this email already exists. Switch to Admin Sign In.';
  }
  if (raw.includes('auth/weak-password')) {
    return 'Password is too weak. Use at least 10 characters with uppercase, lowercase, and numbers.';
  }
  if (raw.includes('permission-denied') || raw.includes('PERMISSION_DENIED')) {
    return 'Initial admin bootstrap is already locked by security rules. Please use Admin Sign In.';
  }
  return raw.replace(/^Firebase:\s*/i, '');
}

export const AuthGatePage: React.FC<AuthGatePageProps> = ({ onAuthComplete }) => {
  const [checkingBootstrap, setCheckingBootstrap] = useState(true);
  const [bootstrapInitialized, setBootstrapInitialized] = useState<boolean>(false);
  const [adminMode, setAdminMode] = useState<'bootstrap' | 'login'>('bootstrap');

  // Form state
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  const [submittingAdmin, setSubmittingAdmin] = useState(false);
  const [submittingGoogle, setSubmittingGoogle] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void (async () => {
      const status = await checkAdminBootstrapStatus();
      if (!active) return;
      setBootstrapInitialized(status.initialized);
      setAdminMode(status.initialized ? 'login' : 'bootstrap');
      setCheckingBootstrap(false);
    })();
    return () => {
      active = false;
    };
  }, []);

  const handleAdminSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);

    if (adminMode === 'bootstrap' && !bootstrapInitialized) {
      const check = validateAdminBootstrapForm({
        displayName,
        email,
        password,
        confirmPassword,
      });
      if (!check.ok) {
        setErrorMessage(check.error || 'Please check your initial admin details.');
        return;
      }

      setSubmittingAdmin(true);
      try {
        await bootstrapInitialAdmin(email, password, displayName);
        onAuthComplete?.('Initial admin account created and bootstrap lock sealed.');
      } catch (err) {
        setErrorMessage(formatFirebaseAuthError(err));
      } finally {
        setSubmittingAdmin(false);
      }
      return;
    }

    const check = validateAdminLoginForm({ email, password });
    if (!check.ok) {
      setErrorMessage(check.error || 'Please enter valid credentials.');
      return;
    }

    setSubmittingAdmin(true);
    try {
      await signInAdminWithEmailPassword(email, password);
      onAuthComplete?.('Signed in to Arahint Gateway Control Plane.');
    } catch (err) {
      setErrorMessage(formatFirebaseAuthError(err));
    } finally {
      setSubmittingAdmin(false);
    }
  };

  const handleGoogleReadOnlyLogin = async () => {
    setErrorMessage(null);
    setSubmittingGoogle(true);
    try {
      await signInReadOnlyWithGoogleSSO();
      onAuthComplete?.('Signed in with Google SSO (Read-Only mode).');
    } catch (err) {
      setErrorMessage(formatFirebaseAuthError(err));
    } finally {
      setSubmittingGoogle(false);
    }
  };

  return (
    <div
      data-testid="auth-gate-page"
      className="min-h-screen w-full bg-[#F5F6FA] dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex flex-col lg:flex-row"
    >
      {/* Left Enterprise Brand & Security Policy Column */}
      <aside className="lg:w-[42%] xl:w-[40%] bg-[#16172B] text-slate-100 px-6 py-5 sm:px-10 sm:py-6 lg:p-14 flex flex-col justify-between border-b lg:border-b-0 lg:border-r border-[#272947]">
        <div className="space-y-4 lg:space-y-10">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="w-9 h-9 lg:w-10 lg:h-10 rounded-lg bg-indigo-600 flex items-center justify-center shrink-0">
                <Shield className="w-4 h-4 lg:w-5 lg:h-5 text-white" />
              </div>
              <div>
                <div className="text-base font-semibold tracking-tight text-white">Arahint Gateway</div>
                <div className="text-xs text-slate-400">API Management Control Plane</div>
              </div>
            </div>
            <span className="lg:hidden font-mono text-[11px] text-slate-400">arahint.id</span>
          </div>

          <div className="hidden lg:block space-y-4">
            <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-white leading-tight">
              Production Gateway Access
            </h1>
            <p className="text-sm text-slate-300 leading-relaxed max-w-md">
              Authenticate to manage multi-tenant API routing, Post-Quantum TLS profiles, Policy
              Studio pipelines, and OAuth2 credentials.
            </p>
          </div>

          {/* Strict 2-Tier Access Architecture Summary */}
          <div className="hidden lg:block space-y-4 pt-2 border-t border-[#272947]">
            <div className="flex items-start gap-3.5">
              <div className="w-8 h-8 rounded-md bg-[#232542] border border-[#32355E] flex items-center justify-center shrink-0 mt-0.5">
                <KeyRound className="w-4 h-4 text-indigo-400" />
              </div>
              <div>
                <h2 className="text-sm font-semibold text-white">
                  1. Administrator Account (Full Access)
                </h2>
                <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                  Initialized once on fresh deployment with Email &amp; Password. Required to create
                  tenants, import OpenAPI specs, edit policies, deploy APIs, or manage OAuth2
                  clients.
                </p>
              </div>
            </div>

            <div className="flex items-start gap-3.5">
              <div className="w-8 h-8 rounded-md bg-[#232542] border border-[#32355E] flex items-center justify-center shrink-0 mt-0.5">
                <Eye className="w-4 h-4 text-amber-400" />
              </div>
              <div>
                <h2 className="text-sm font-semibold text-white">
                  2. Google SSO (Strict Read-Only)
                </h2>
                <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                  Allows stakeholders and auditors to inspect configurations, API docs, and audit
                  trails. Write operations are disabled in both the UI and Firestore security rules.
                </p>
              </div>
            </div>
          </div>
        </div>

        <div className="hidden lg:flex pt-8 mt-8 border-t border-[#272947] flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
          <span className="inline-flex items-center gap-1.5 font-mono">
            <ShieldCheck className="w-3.5 h-3.5 text-indigo-400" />
            ML-KEM-768 · Zero-Dummy Production Build
          </span>
          <span className="font-mono">arahint.id</span>
        </div>
      </aside>

      {/* Right Authentication Workspace */}
      <main className="flex-1 flex items-center justify-center p-6 sm:p-10 lg:p-14">
        <div className="w-full max-w-lg space-y-6">
          {errorMessage && (
            <div
              role="alert"
              data-testid="auth-error-banner"
              className="flex items-start gap-3 p-4 rounded-xl border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 text-xs text-red-700 dark:text-red-300"
            >
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <p className="leading-relaxed">{errorMessage}</p>
            </div>
          )}

          {/* OPTION 1: Initial Admin Setup OR Admin Sign In */}
          <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xs overflow-hidden">
            <div className="px-6 py-5 border-b border-slate-200 dark:border-slate-800 flex items-start justify-between gap-3">
              <div className="flex items-start gap-2.5 min-w-0">
                {adminMode === 'bootstrap' && !bootstrapInitialized ? (
                  <UserPlus className="w-4 h-4 text-indigo-600 dark:text-indigo-400 shrink-0 mt-1" />
                ) : (
                  <Lock className="w-4 h-4 text-indigo-600 dark:text-indigo-400 shrink-0 mt-1" />
                )}
                <div className="min-w-0">
                  <h2
                    data-testid="admin-auth-heading"
                    className="text-base font-semibold text-slate-900 dark:text-slate-100"
                  >
                    {checkingBootstrap
                      ? 'Checking Admin Setup...'
                      : adminMode === 'bootstrap' && !bootstrapInitialized
                        ? 'Init Create Admin Account'
                        : 'Administrator Sign In'}
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    {checkingBootstrap
                      ? 'Verifying one-time bootstrap lock in Firestore'
                      : adminMode === 'bootstrap' && !bootstrapInitialized
                        ? 'First-time setup: create the primary administrator credentials.'
                        : bootstrapInitialized
                          ? 'Initial admin configured. Sign in with administrator email and password.'
                          : 'Sign in with your existing administrator credentials.'}
                  </p>
                </div>
              </div>

              {!checkingBootstrap && !bootstrapInitialized && (
                <button
                  type="button"
                  data-testid="toggle-admin-auth-mode"
                  onClick={() => {
                    setErrorMessage(null);
                    setAdminMode((prev) => (prev === 'bootstrap' ? 'login' : 'bootstrap'));
                  }}
                  className="text-xs font-medium text-indigo-600 dark:text-indigo-400 hover:underline whitespace-nowrap shrink-0 mt-0.5"
                >
                  {adminMode === 'bootstrap' ? 'Sign in instead' : 'Init admin setup'}
                </button>
              )}
            </div>

            {checkingBootstrap ? (
              <div className="p-6 space-y-3 animate-pulse">
                <div className="h-9 bg-slate-100 dark:bg-slate-800 rounded-lg" />
                <div className="h-9 bg-slate-100 dark:bg-slate-800 rounded-lg" />
                <div className="h-10 bg-slate-200 dark:bg-slate-800 rounded-lg" />
              </div>
            ) : (
              <form onSubmit={handleAdminSubmit} className="p-6 space-y-4" noValidate>
                {adminMode === 'bootstrap' && !bootstrapInitialized && (
                  <div>
                    <label
                      htmlFor="admin-display-name"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      Administrator Name
                    </label>
                    <input
                      id="admin-display-name"
                      type="text"
                      required
                      value={displayName}
                      onChange={(e) => setDisplayName(e.target.value)}
                      placeholder="e.g. Platform Architect"
                      autoComplete="name"
                      className="w-full px-3.5 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-indigo-600"
                    />
                  </div>
                )}

                <div>
                  <label
                    htmlFor="admin-email"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                  >
                    Admin Email
                  </label>
                  <input
                    id="admin-email"
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="admin@company.id"
                    autoComplete="email"
                    className="w-full px-3.5 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-indigo-600"
                  />
                </div>

                <div>
                  <label
                    htmlFor="admin-password"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                  >
                    Password
                  </label>
                  <div className="relative">
                    <input
                      id="admin-password"
                      type={showPassword ? 'text' : 'password'}
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder={
                        adminMode === 'bootstrap' && !bootstrapInitialized
                          ? 'Min. 10 chars (A-Z, a-z, 0-9)'
                          : 'Enter admin password'
                      }
                      autoComplete={
                        adminMode === 'bootstrap' && !bootstrapInitialized
                          ? 'new-password'
                          : 'current-password'
                      }
                      className="w-full pl-3.5 pr-10 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-indigo-600"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      aria-label={showPassword ? 'Hide password' : 'Show password'}
                      className="absolute right-2.5 top-2.5 p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                    >
                      {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>

                {adminMode === 'bootstrap' && !bootstrapInitialized && (
                  <div>
                    <label
                      htmlFor="admin-confirm-password"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      Confirm Password
                    </label>
                    <input
                      id="admin-confirm-password"
                      data-testid="admin-confirm-password-input"
                      type={showPassword ? 'text' : 'password'}
                      required
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="Re-enter admin password"
                      autoComplete="new-password"
                      className="w-full px-3.5 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-indigo-600"
                    />
                  </div>
                )}

                <button
                  type="submit"
                  data-testid="admin-auth-submit-btn"
                  disabled={submittingAdmin || submittingGoogle}
                  className="w-full py-2.5 px-4 text-sm font-medium rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white transition-colors disabled:opacity-50"
                >
                  {submittingAdmin
                    ? adminMode === 'bootstrap' && !bootstrapInitialized
                      ? 'Initializing Admin Account...'
                      : 'Signing In...'
                    : adminMode === 'bootstrap' && !bootstrapInitialized
                      ? 'Create Initial Admin Account'
                      : 'Sign In as Administrator'}
                </button>

                {adminMode === 'bootstrap' && !bootstrapInitialized && (
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                    Security lock: after the first administrator is created, self-registration is
                    permanently disabled at the Firestore rules layer.
                  </p>
                )}
              </form>
            )}
          </section>

          {/* Divider */}
          <div className="relative flex items-center justify-center">
            <div className="border-t border-slate-200 dark:border-slate-800 w-full" />
            <span className="bg-[#F5F6FA] dark:bg-slate-950 px-3 text-xs font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap">
              Or view-only access
            </span>
            <div className="border-t border-slate-200 dark:border-slate-800 w-full" />
          </div>

          {/* OPTION 2: Google SSO (Strict Read-Only) */}
          <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Google SSO — Read-Only Viewer
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 leading-relaxed">
                  Inspect tenants, APIs, Policy Studio, documentation, and audit logs without edit
                  or deployment permissions.
                </p>
              </div>
              <span className="text-[11px] font-mono font-semibold text-amber-700 dark:text-amber-400 bg-amber-50 dark:bg-amber-950/50 border border-amber-200 dark:border-amber-800 px-2 py-0.5 rounded shrink-0">
                READ-ONLY
              </span>
            </div>

            <button
              type="button"
              data-testid="google-sso-readonly-btn"
              onClick={handleGoogleReadOnlyLogin}
              disabled={submittingGoogle || submittingAdmin}
              className="w-full inline-flex items-center justify-center gap-2.5 py-2.5 px-4 text-sm font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors disabled:opacity-50"
            >
              <svg className="w-4 h-4 shrink-0" viewBox="0 0 24 24" aria-hidden="true">
                <path
                  fill="#4285F4"
                  d="M23.745 12.27c0-.79-.07-1.54-.19-2.27h-11.3v4.51h6.47c-.29 1.48-1.14 2.73-2.4 3.58v3h3.86c2.26-2.09 3.56-5.17 3.56-8.82z"
                />
                <path
                  fill="#34A853"
                  d="M12.255 24c3.24 0 5.95-1.08 7.93-2.91l-3.86-3c-1.08.72-2.45 1.16-4.07 1.16-3.13 0-5.78-2.11-6.73-4.96h-3.98v3.09C3.515 21.3 7.565 24 12.255 24z"
                />
                <path
                  fill="#FBBC05"
                  d="M5.525 14.29c-.25-.72-.38-1.49-.38-2.29s.14-1.57.38-2.29V6.62h-3.98a11.86 11.86 0 000 10.76l3.98-3.09z"
                />
                <path
                  fill="#EA4335"
                  d="M12.255 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C18.205 1.19 15.495 0 12.255 0c-4.69 0-8.74 2.7-10.71 6.62l3.98 3.09c.95-2.85 3.6-4.96 6.73-4.96z"
                />
              </svg>
              <span>
                {submittingGoogle ? 'Connecting to Google...' : 'Login with Google SSO (Read-Only)'}
              </span>
            </button>
          </section>
        </div>
      </main>
    </div>
  );
};
