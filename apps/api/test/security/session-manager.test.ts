import { describe, it, expect, vi, afterEach } from 'vitest';
import jwt from 'jsonwebtoken';
import type { Request, Response, NextFunction } from 'express';
import prisma from '../../src/lib/prisma';
import { config } from '../../src/config/env';
import { authenticate } from '../../src/middlewares/auth';
import { authService } from '../../src/services/user-auth';
import {
  evaluateSessionKickPermission,
  sessionManagerService,
} from '../../src/services/session-manager.service';
import { SYSTEM_SETTING_DEFINITIONS, systemSettingsService } from '../../src/services/system-settings.service';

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

  it('defines dedicated Session Management settings under sessions category and exposes public defaults', () => {
    const sessionDefs = SYSTEM_SETTING_DEFINITIONS.filter(d => d.category === 'sessions');
    const keys = sessionDefs.map(d => d.key);

    expect(keys).toContain('ACCESS_TOKEN_TTL_MINUTES');
    expect(keys).toContain('SESSION_IDLE_TIMEOUT_MINUTES');
    expect(keys).toContain('INVALIDATE_SESSIONS_ON_RESTART');
    expect(keys).toContain('MAX_ACTIVE_SESSIONS_PER_USER');

    const restartDef = sessionDefs.find(d => d.key === 'INVALIDATE_SESSIONS_ON_RESTART');
    expect(restartDef?.defaultValue()).toBe('true');

    const maxConcDef = sessionDefs.find(d => d.key === 'MAX_ACTIVE_SESSIONS_PER_USER');
    expect(maxConcDef?.defaultValue()).toBe('0');

    const pubAnon = systemSettingsService.getPublicConfig();
    expect(pubAnon.invalidateSessionsOnRestart).toBe(true);
    expect(pubAnon.allowPasswordLogin).toBe(true);
    expect(pubAnon.allowOtpLogin).toBe(true);
    expect('vaultReadOnlyMode' in pubAnon).toBe(false);
    expect('maxActiveSessionsPerUser' in pubAnon).toBe(false);

    const allowOtpDef = SYSTEM_SETTING_DEFINITIONS.find(d => d.key === 'ALLOW_OTP_LOGIN');
    expect(allowOtpDef?.category).toBe('security');
    expect(allowOtpDef?.defaultValue()).toBe('true');

    const pubAuth = systemSettingsService.getPublicConfig({ includeAuthenticated: true });
    expect(pubAuth.invalidateSessionsOnRestart).toBe(true);
    expect(pubAuth.maxActiveSessionsPerUser).toBe(0);

    const providerDef = SYSTEM_SETTING_DEFINITIONS.find(d => d.key === 'SMTP_PROVIDER');
    expect(providerDef?.category).toBe('smtp');
    expect(providerDef?.valueType).toBe('select');
    expect(providerDef?.options).toEqual(
      expect.arrayContaining(['CUSTOM', 'AWS_SES', 'SENDGRID', 'MAILGUN', 'POSTMARK', 'GMAIL', 'MICROSOFT_365']),
    );
    expect(providerDef?.defaultValue()).toBe('CUSTOM');
  });

  it('resolves single active SMTP provider presets safely (AWS SES, SendGrid) without false ready state', () => {
    vi.spyOn(systemSettingsService, 'get').mockImplementation((key, fallback = '') => {
      if (key === 'SMTP_PROVIDER') return 'SENDGRID';
      if (key === 'SMTP_HOST') return '';
      if (key === 'SMTP_USER') return '';
      if (key === 'SMTP_PASS') return 'SG.fake-key';
      if (key === 'SMTP_FROM') return 'ops@example.com';
      return fallback;
    });
    vi.spyOn(systemSettingsService, 'getNumber').mockImplementation((key, fallback = 0) =>
      key === 'SMTP_PORT' ? 587 : fallback,
    );
    vi.spyOn(systemSettingsService, 'getBoolean').mockReturnValue(false);

    const sg = systemSettingsService.buildSmtpTransport();
    expect(sg.provider).toBe('SENDGRID');
    expect(sg.host).toBe('smtp.sendgrid.net');
    expect(sg.user).toBe('apikey');
    expect(sg.configured).toBe(true);
    vi.restoreAllMocks();

    vi.spyOn(systemSettingsService, 'get').mockImplementation((key, fallback = '') => {
      if (key === 'SMTP_PROVIDER') return 'AWS_SES';
      return fallback;
    });
    const sesMissing = systemSettingsService.buildSmtpTransport();
    expect(sesMissing.provider).toBe('AWS_SES');
    expect(sesMissing.host).toBe('email-smtp.us-east-1.amazonaws.com');
    expect(sesMissing.configured).toBe(false);
    vi.restoreAllMocks();
  });

  describe('Middleware Session Validation on Container Restart / Missing UserSession', () => {
    afterEach(() => {
      vi.restoreAllMocks();
    });

    it('rejects a Bearer JWT carrying a jti when its userSession record is missing or revoked', async () => {
      vi.spyOn(systemSettingsService, 'getBoolean').mockImplementation((key, fallback) =>
        key === 'ENABLE_GLOBAL_IP_RESTRICTION' ? false : Boolean(fallback),
      );
      vi.spyOn(authService, 'isJtiRevoked').mockResolvedValue(false);
      vi.spyOn(prisma.user, 'findUnique').mockResolvedValue({
        id: 'user-1',
        email: 'ops@example.com',
        tokenEpoch: 1,
        tokensValidAfter: null,
      } as any);
      const findSessionSpy = vi.spyOn(prisma.userSession, 'findUnique').mockResolvedValue(null);

      const token = jwt.sign(
        { sub: 'user-1', email: 'ops@example.com', tenantId: 'org-1', epoch: 1, jti: 'missing-jti' },
        config.JWT_SECRET,
        { expiresIn: '1h' },
      );

      const makeRes = () => {
        const res: Partial<Response> & { statusCode?: number; body?: any } = {};
        res.status = vi.fn().mockImplementation((code: number) => {
          res.statusCode = code;
          return res as Response;
        });
        res.json = vi.fn().mockImplementation((payload: any) => {
          res.body = payload;
          return res as Response;
        });
        return res as Response & { statusCode?: number; body?: any };
      };

      const req = {
        headers: { authorization: `Bearer ${token}` },
        socket: { remoteAddress: '127.0.0.1' },
      } as unknown as Request;
      const resMissing = makeRes();
      const nextMissing = vi.fn() as unknown as NextFunction;

      await authenticate(req, resMissing, nextMissing);
      expect(resMissing.statusCode).toBe(401);
      expect(resMissing.body?.error).toContain('Session not found or invalidated');
      expect(nextMissing).not.toHaveBeenCalled();

      findSessionSpy.mockResolvedValueOnce({
        id: 'sess-1',
        revokedAt: new Date(),
        expiresAt: new Date(Date.now() + 60_000),
        lastActiveAt: new Date(),
      } as any);

      const resRevoked = makeRes();
      const nextRevoked = vi.fn() as unknown as NextFunction;
      await authenticate(req, resRevoked, nextRevoked);
      expect(resRevoked.statusCode).toBe(401);
      expect(resRevoked.body?.error).toContain('terminated or expired');
      expect(nextRevoked).not.toHaveBeenCalled();
    });
  });

  describe('Extended Control Plane Settings & Emergency Global Purge', () => {
    afterEach(() => {
      vi.restoreAllMocks();
    });

    it('registers all 47 control-plane setting definitions including external share, JIT, passport & trash guardrails', () => {
      expect(SYSTEM_SETTING_DEFINITIONS.length).toBe(47);
      const keys = new Set(SYSTEM_SETTING_DEFINITIONS.map(d => d.key));
      for (const expectedKey of [
        'MAINTENANCE_BANNER_TEXT',
        'ALLOW_EXTERNAL_SHARE_LINKS',
        'REQUIRE_EXTERNAL_SHARE_PIN',
        'MAX_EXTERNAL_SHARE_VIEWS',
        'MAX_JIT_DURATION_HOURS',
        'REQUIRE_PASSPORT_IP_ALLOWLIST',
        'MAX_PASSPORT_TOKEN_TTL',
        'TRASH_RETENTION_DAYS',
        'ENABLE_SCHEDULED_SECURITY_DIGEST',
      ]) {
        expect(keys.has(expectedKey)).toBe(true);
      }

      const maxTtlDef = SYSTEM_SETTING_DEFINITIONS.find(d => d.key === 'MAX_PASSPORT_TOKEN_TTL');
      expect(maxTtlDef?.valueType).toBe('select');
      expect(maxTtlDef?.options).toEqual(['15m', '1h', '4h', '12h', '24h']);
      expect(maxTtlDef?.defaultValue()).toBe('24h');

      const pubAuth = systemSettingsService.getPublicConfig({ includeAuthenticated: true }) as Record<string, unknown>;
      expect(pubAuth.allowExternalShareLinks).toBe(true);
      expect(pubAuth.maxExternalShareViews).toBe(10);
      expect(pubAuth.maxJitDurationHours).toBe(168);
      expect(pubAuth.trashRetentionDays).toBe(30);
    });

    it('revokes all active non-caller sessions and increments tokenEpoch across users globally', async () => {
      const findSpy = vi.spyOn(prisma.userSession, 'findMany').mockResolvedValue([
        { id: 's-1', userId: 'u-2', jti: 'jti-2', refreshJti: 'rjti-2' },
        { id: 's-2', userId: 'u-3', jti: 'jti-3', refreshJti: null },
      ] as any);
      const updateSessSpy = vi.spyOn(prisma.userSession, 'updateMany').mockResolvedValue({ count: 2 });
      const updateUserSpy = vi.spyOn(prisma.user, 'updateMany').mockResolvedValue({ count: 2 });
      const revokedJtis: string[] = [];

      const summary = await sessionManagerService.revokeAllActiveGlobally(
        'owner-1',
        async jti => {
          revokedJtis.push(jti);
        },
        { keepCurrentJti: 'owner-current-jti' },
      );

      expect(findSpy).toHaveBeenCalledOnce();
      expect(updateSessSpy).toHaveBeenCalledOnce();
      expect(updateUserSpy).toHaveBeenCalledWith({
        where: { id: { not: 'owner-1' } },
        data: { tokenEpoch: { increment: 1 }, tokensValidAfter: expect.any(Date) },
      });
      expect(summary.revokedSessionsCount).toBe(2);
      expect(summary.affectedUsersCount).toBe(2);
      expect(revokedJtis).toEqual(['jti-2', 'rjti-2', 'jti-3']);
    });
  });
});
