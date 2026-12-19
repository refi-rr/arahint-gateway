import { AuthProviderType, UserRole } from '../types/gateway';

export interface SessionIdentityInput {
  providerIds: string[];
  isRegisteredAdmin: boolean;
}

export interface ResolvedSession {
  role: UserRole;
  provider: AuthProviderType;
  canMutate: boolean;
}

export interface BootstrapValidationResult {
  ok: boolean;
  error?: string;
}

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/**
 * Resolves the effective production role from Firebase Auth provider metadata
 * and the server-enforced Firestore `/admins/{uid}` registry.
 *
 * Policy:
 * - Google SSO (`google.com`) is strictly `readonly` and can NEVER mutate workspace state.
 * - Admin privileges require Email/Password authentication AND a matching `/admins/{uid}` record.
 */
export function resolveSessionRole(input: SessionIdentityInput): ResolvedSession {
  const isGoogleSignIn =
    input.providerIds.includes('google.com') && !input.providerIds.includes('password');

  if (isGoogleSignIn) {
    return {
      role: 'readonly',
      provider: 'google',
      canMutate: false,
    };
  }

  if (input.providerIds.includes('password') && input.isRegisteredAdmin) {
    return {
      role: 'admin',
      provider: 'password',
      canMutate: true,
    };
  }

  return {
    role: 'readonly',
    provider: input.providerIds.includes('google.com') ? 'google' : 'password',
    canMutate: false,
  };
}

export function canMutateWorkspace(role: UserRole): boolean {
  return role === 'admin';
}

export function validateAdminBootstrapForm(input: {
  displayName: string;
  email: string;
  password: string;
  confirmPassword: string;
}): BootstrapValidationResult {
  const displayName = input.displayName.trim();
  const email = input.email.trim();
  const { password, confirmPassword } = input;

  if (displayName.length < 2 || displayName.length > 100) {
    return { ok: false, error: 'Admin display name must be between 2 and 100 characters.' };
  }
  if (!EMAIL_PATTERN.test(email) || email.length > 200) {
    return { ok: false, error: 'Enter a valid corporate admin email address.' };
  }
  if (password.length < 10) {
    return { ok: false, error: 'Admin password must be at least 10 characters long.' };
  }
  if (!/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/[0-9]/.test(password)) {
    return {
      ok: false,
      error: 'Admin password must include uppercase, lowercase, and numeric characters.',
    };
  }
  if (password !== confirmPassword) {
    return { ok: false, error: 'Password confirmation does not match.' };
  }
  return { ok: true };
}

export function validateAdminLoginForm(input: {
  email: string;
  password: string;
}): BootstrapValidationResult {
  const email = input.email.trim();
  if (!EMAIL_PATTERN.test(email)) {
    return { ok: false, error: 'Enter a valid admin email address.' };
  }
  if (!input.password) {
    return { ok: false, error: 'Enter your admin password.' };
  }
  return { ok: true };
}
