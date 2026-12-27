import { describe, it, expect } from 'vitest';
import { evaluateSessionKickPermission } from '../../src/services/session-manager.service';

describe('Security: Session Manager Role-Hierarchy Kickout RBAC', () => {
  it('blocks least-privilege USER and AUDITOR roles from kicking out any session', () => {
    const userRes = evaluateSessionKickPermission(
      { actorId: 'u-1', orgRole: 'USER', permissions: ['read_secrets'] },
      'USER',
    );
    expect(userRes.allowed).toBe(false);

    const auditorRes = evaluateSessionKickPermission(
      { actorId: 'u-2', orgRole: 'AUDITOR', permissions: ['access_all_projects', 'read_audit', 'verify_audit'] },
      'USER',
    );
    expect(auditorRes.allowed).toBe(false);
  });

  it('allows ADMIN to kick USER, AUDITOR, and ADMIN sessions, but forbids ADMIN from kicking OWNER sessions', () => {
    const adminActor = {
      actorId: 'admin-1',
      orgRole: 'ADMIN',
      permissions: ['invite_users', 'read_audit'],
    };

    expect(evaluateSessionKickPermission(adminActor, 'USER').allowed).toBe(true);
    expect(evaluateSessionKickPermission(adminActor, 'AUDITOR').allowed).toBe(true);
    expect(evaluateSessionKickPermission(adminActor, 'ADMIN').allowed).toBe(true);

    const kickOwner = evaluateSessionKickPermission(adminActor, 'OWNER');
    expect(kickOwner.allowed).toBe(false);
    expect(kickOwner.reason).toContain('OWNER');
  });

  it('allows OWNER to kick any member tier including ADMIN and other OWNER sessions', () => {
    const ownerActor = {
      actorId: 'owner-1',
      orgRole: 'OWNER',
      permissions: ['invite_users', 'manage_tenant'],
    };

    expect(evaluateSessionKickPermission(ownerActor, 'USER').allowed).toBe(true);
    expect(evaluateSessionKickPermission(ownerActor, 'AUDITOR').allowed).toBe(true);
    expect(evaluateSessionKickPermission(ownerActor, 'ADMIN').allowed).toBe(true);
    expect(evaluateSessionKickPermission(ownerActor, 'OWNER').allowed).toBe(true);
  });

  it('prevents lower-tier custom role with invite_users from kicking higher-tier base roles', () => {
    const auditorWithInvite = {
      actorId: 'custom-auditor',
      orgRole: 'AUDITOR',
      permissions: ['invite_users', 'read_audit'],
    };

    expect(evaluateSessionKickPermission(auditorWithInvite, 'USER').allowed).toBe(true);
    expect(evaluateSessionKickPermission(auditorWithInvite, 'ADMIN').allowed).toBe(false);
    expect(evaluateSessionKickPermission(auditorWithInvite, 'OWNER').allowed).toBe(false);
  });
});
