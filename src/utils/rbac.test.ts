import test from 'node:test';
import assert from 'node:assert/strict';
import {
  canMutateWorkspace,
  resolveSessionRole,
  validateAdminBootstrapForm,
  validateAdminLoginForm,
} from './rbac';

test('Google SSO always resolves to strict readonly even if admin flag is true', () => {
  const session = resolveSessionRole({
    providerIds: ['google.com'],
    isRegisteredAdmin: true,
  });
  assert.equal(session.role, 'readonly');
  assert.equal(session.provider, 'google');
  assert.equal(session.canMutate, false);
  assert.equal(canMutateWorkspace(session.role), false);
});

test('Password user registered in admins collection resolves to admin', () => {
  const session = resolveSessionRole({
    providerIds: ['password'],
    isRegisteredAdmin: true,
  });
  assert.equal(session.role, 'admin');
  assert.equal(session.provider, 'password');
  assert.equal(session.canMutate, true);
  assert.equal(canMutateWorkspace(session.role), true);
});

test('Password user NOT registered in admins collection resolves to readonly', () => {
  const session = resolveSessionRole({
    providerIds: ['password'],
    isRegisteredAdmin: false,
  });
  assert.equal(session.role, 'readonly');
  assert.equal(session.canMutate, false);
});

test('validateAdminBootstrapForm enforces strong admin credentials and matching confirmation', () => {
  assert.equal(
    validateAdminBootstrapForm({
      displayName: 'A',
      email: 'admin@arahint.id',
      password: 'Password123',
      confirmPassword: 'Password123',
    }).ok,
    false
  );

  assert.equal(
    validateAdminBootstrapForm({
      displayName: 'Platform Admin',
      email: 'invalid-email',
      password: 'Password123',
      confirmPassword: 'Password123',
    }).ok,
    false
  );

  assert.equal(
    validateAdminBootstrapForm({
      displayName: 'Platform Admin',
      email: 'admin@arahint.id',
      password: 'short',
      confirmPassword: 'short',
    }).ok,
    false
  );

  assert.equal(
    validateAdminBootstrapForm({
      displayName: 'Platform Admin',
      email: 'admin@arahint.id',
      password: 'Password123',
      confirmPassword: 'Password999',
    }).ok,
    false
  );

  assert.equal(
    validateAdminBootstrapForm({
      displayName: 'Platform Admin',
      email: 'admin@arahint.id',
      password: 'Password123',
      confirmPassword: 'Password123',
    }).ok,
    true
  );
});

test('validateAdminLoginForm validates email and non-empty password', () => {
  assert.equal(validateAdminLoginForm({ email: 'bad', password: 'abc' }).ok, false);
  assert.equal(validateAdminLoginForm({ email: 'admin@arahint.id', password: '' }).ok, false);
  assert.equal(validateAdminLoginForm({ email: 'admin@arahint.id', password: 'secret' }).ok, true);
});
