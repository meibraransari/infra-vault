/**
 * Machine Identity Controller — Passport Management
 *
 * Admin-only operations for creating, listing, and revoking Machine Identity Passports.
 *
 * Operations constraint: The unhashed Passport token string operates write-once on creation.
 * After that, only metadata is accessible.
 */

import { Request, Response } from 'express';
import { machineIdentityService } from '../services/machine-identity.service';
import { cacheService } from '../services/cache.service';
import { SecretService } from '../services/secret-service';
import { getAuthContext } from '../utils/request';
import { parseAllowlistEntries, validateAllowlist } from '../utils/ip-allowlist';
import { safeLogAuditEvent } from '../services/audit.service';
import { systemSettingsService } from '../services/system-settings.service';
import { logger } from '../utils/logger';
import { identityIdSchema, tenantIdSchema } from '../schemas/common-schema';

const secretService = new SecretService();

/** POST /:tenantId/passports */
export async function createPassport(req: Request, res: Response): Promise<void> {
  try {
    const { tenantId } = req.params;
    const { name, scopes, expiresAt, allowedIps } = req.body;
    const authCtx = getAuthContext(req);

    const tenantCheck = tenantIdSchema.safeParse(tenantId);
    if (!tenantCheck.success) {
      res.status(400).json({ error: 'Invalid tenantId' });
      return;
    }

    if (!name || !scopes || !Array.isArray(scopes) || scopes.length === 0) {
      res.status(400).json({
        error: 'name (string) and scopes (string[]) are required',
      });
      return;
    }

    // Validate scope format: "env:action" — env can be any word (supports custom envs)
    const validScopePattern = /^(\*|[\w-]+):(read|write|\*)$/;
    for (const scope of scopes) {
      if (!validScopePattern.test(scope)) {
        res.status(400).json({
          error: `Invalid scope format: "${scope}". Expected "env:action" (e.g., "dev:read", "prod:write", "preview-1:read", "*:read")`,
        });
        return;
      }
    }

    const parsedIps = parseAllowlistEntries(allowedIps);
    let normalizedIps: string[] = [];
    if (parsedIps.length > 0) {
      const ipCheck = validateAllowlist(parsedIps);
      if (!ipCheck.valid) {
        res.status(400).json({
          error: `Invalid allowedIps entry: ${ipCheck.invalid.join('; ')}`,
        });
        return;
      }
      normalizedIps = ipCheck.normalized;
    }

    if (systemSettingsService.getBoolean('REQUIRE_PASSPORT_IP_ALLOWLIST', false) && normalizedIps.length === 0) {
      await safeLogAuditEvent({
        tenantId: tenantCheck.data,
        actorId: authCtx.actorId,
        actorType: authCtx.actorType,
        action: 'PASSPORT_IP_ALLOWLIST_REQUIRED',
        resourceType: 'MACHINE_IDENTITY',
        resourceId: name,
        metadata: { name, reason: 'REQUIRE_PASSPORT_IP_ALLOWLIST=true' },
      });
      res.status(400).json({
        error: 'System policy requires at least one allowed IP or CIDR subnet for every Machine Passport (REQUIRE_PASSPORT_IP_ALLOWLIST=true).',
      });
      return;
    }

    const passport = await machineIdentityService.createPassport(
      tenantCheck.data,
      name,
      scopes,
      expiresAt ? new Date(expiresAt) : undefined,
      undefined,
      normalizedIps,
    );

    await cacheService.deleteByPrefix(`passports:${tenantCheck.data}:`);

    // Audit log — never log the token
    await secretService.logAudit(
      tenantId, authCtx.actorId, 'CREATE', passport.identityId,
      { name, scopes, allowedIps: normalizedIps, expiresAt: passport.expiresAt },
      authCtx.actorType,
      'MACHINE_IDENTITY',
    );

    logger.audit('Machine Identity created', {
      tenantId,
      identityId: passport.identityId,
      name,
      scopes,
      allowedIps: normalizedIps,
    });

    // GLASS VAULT: Raw token returned ONCE. Admin must save it now.
    res.status(201).json({
      message: 'Machine Identity created. Save this passport — the token will NOT be shown again.',
      passport,
    });
  } catch (err: any) {
    logger.error('[MachineIdentity:Create] Error', { code: err.code || 'unknown' });
    res.status(500).json({ error: 'Internal Server Error' });
  }
}

/** GET /:tenantId/passports */
export async function listPassports(req: Request, res: Response): Promise<void> {
  try {
    const { tenantId } = req.params;
    const tenantCheck = tenantIdSchema.safeParse(tenantId);
    if (!tenantCheck.success) {
      res.status(400).json({ error: 'Invalid tenantId' });
      return;
    }

    const cacheKey = `passports:${tenantCheck.data}:list`;
    const cached = await cacheService.getJSON<{ data: Awaited<ReturnType<typeof machineIdentityService.listPassports>> }>(cacheKey);
    if (cached) {
      res.json(cached);
      return;
    }

    const identities = await machineIdentityService.listPassports(tenantCheck.data);
    const payload = { data: identities };
    await cacheService.setJSON(cacheKey, payload, 30);

    res.json(payload);
  } catch (err: any) {
    logger.error('[MachineIdentity:List] Error', { code: err.code || 'unknown' });
    res.status(500).json({ error: 'Internal Server Error' });
  }
}

/** GET /:tenantId/passports/:identityId */
export async function getPassport(req: Request, res: Response): Promise<void> {
  try {
    const { tenantId, identityId } = req.params;
    const tenantCheck = tenantIdSchema.safeParse(tenantId);
    const identityCheck = identityIdSchema.safeParse(identityId);
    if (!tenantCheck.success || !identityCheck.success) {
      res.status(400).json({ error: 'Invalid path parameters' });
      return;
    }

    const authCtx = getAuthContext(req);
    const identity = await machineIdentityService.getPassport(tenantCheck.data, identityCheck.data);

    await safeLogAuditEvent({
      tenantId: tenantCheck.data,
      actorId: authCtx.actorId,
      actorType: authCtx.actorType,
      action: 'PASSPORT_VIEW',
      resourceType: 'MACHINE_IDENTITY',
      resourceId: identity.id,
      metadata: { identityName: identity.name },
    });

    res.json({ data: identity });
  } catch (err: any) {
    if (err.message === 'Machine Identity not found') {
      res.status(404).json({ error: 'Machine Identity not found' });
      return;
    }
    logger.error('[MachineIdentity:Get] Error', { code: err.code || 'unknown' });
    res.status(500).json({ error: 'Internal Server Error' });
  }
}

/** PATCH /:tenantId/passports/:identityId */
export async function updatePassport(req: Request, res: Response): Promise<void> {
  try {
    const { tenantId, identityId } = req.params;
    const authCtx = getAuthContext(req);
    const tenantCheck = tenantIdSchema.safeParse(tenantId);
    const identityCheck = identityIdSchema.safeParse(identityId);
    if (!tenantCheck.success || !identityCheck.success) {
      res.status(400).json({ error: 'Invalid path parameters' });
      return;
    }

    const updates: { name?: string; scopes?: string[]; allowedIps?: string[] } = {};

    if (req.body.name !== undefined) {
      const cleanName = String(req.body.name || '').trim();
      if (!cleanName) {
        res.status(400).json({ error: 'name cannot be empty' });
        return;
      }
      updates.name = cleanName;
    }

    if (req.body.scopes !== undefined) {
      if (!Array.isArray(req.body.scopes) || req.body.scopes.length === 0) {
        res.status(400).json({ error: 'scopes must be a non-empty string[]' });
        return;
      }
      const validScopePattern = /^(\*|[\w-]+):(read|write|\*)$/;
      for (const scope of req.body.scopes) {
        if (!validScopePattern.test(scope)) {
          res.status(400).json({ error: `Invalid scope format: "${scope}"` });
          return;
        }
      }
      updates.scopes = req.body.scopes;
    }

    if (req.body.allowedIps !== undefined) {
      const parsedIps = parseAllowlistEntries(req.body.allowedIps);
      if (parsedIps.length > 0) {
        const ipCheck = validateAllowlist(parsedIps);
        if (!ipCheck.valid) {
          res.status(400).json({ error: `Invalid allowedIps entry: ${ipCheck.invalid.join('; ')}` });
          return;
        }
        updates.allowedIps = ipCheck.normalized;
      } else {
        if (systemSettingsService.getBoolean('REQUIRE_PASSPORT_IP_ALLOWLIST', false)) {
          await safeLogAuditEvent({
            tenantId: tenantCheck.data,
            actorId: authCtx.actorId,
            actorType: authCtx.actorType,
            action: 'PASSPORT_IP_ALLOWLIST_REQUIRED',
            resourceType: 'MACHINE_IDENTITY',
            resourceId: identityCheck.data,
            metadata: { reason: 'Cannot clear allowedIps when REQUIRE_PASSPORT_IP_ALLOWLIST=true' },
          });
          res.status(400).json({
            error: 'System policy prevents clearing allowedIps while REQUIRE_PASSPORT_IP_ALLOWLIST is enabled.',
          });
          return;
        }
        updates.allowedIps = [];
      }
    }

    const updated = await machineIdentityService.updatePassport(
      tenantCheck.data,
      identityCheck.data,
      updates,
    );

    await cacheService.deleteByPrefix(`passports:${tenantCheck.data}:`);

    await secretService.logAudit(
      tenantCheck.data,
      authCtx.actorId,
      'UPDATE',
      updated.id,
      { name: updated.name, scopes: updated.scopes, allowedIps: updated.allowedIps },
      authCtx.actorType,
      'MACHINE_IDENTITY',
    );

    res.json({ data: updated });
  } catch (err: any) {
    if (err.message === 'Machine Identity not found') {
      res.status(404).json({ error: 'Machine Identity not found' });
      return;
    }
    logger.error('[MachineIdentity:Update] Error', { code: err.code || 'unknown' });
    res.status(500).json({ error: 'Internal Server Error' });
  }
}

/** DELETE /:tenantId/passports/:identityId */
export async function revokePassport(req: Request, res: Response): Promise<void> {
  try {
    const { tenantId, identityId } = req.params;
    const authCtx = getAuthContext(req);
    const tenantCheck = tenantIdSchema.safeParse(tenantId);
    const identityCheck = identityIdSchema.safeParse(identityId);
    if (!tenantCheck.success || !identityCheck.success) {
      res.status(400).json({ error: 'Invalid path parameters' });
      return;
    }

    await machineIdentityService.revokePassport(tenantCheck.data, identityCheck.data, authCtx.actorId);
    await cacheService.deleteByPrefix(`passports:${tenantCheck.data}:`);

    await secretService.logAudit(
      tenantCheck.data, authCtx.actorId, 'REVOKE', identityCheck.data,
      { reason: 'Admin revoked Machine Identity' },
      authCtx.actorType,
      'MACHINE_IDENTITY',
    );

    logger.audit('Machine Identity revoked', { tenantId, identityId, revokedBy: authCtx.actorId });

    res.json({ success: true, message: 'Machine Identity revoked. All associated tokens are now invalid.' });
  } catch (err: any) {
    if (err.message === 'Machine Identity not found') {
      res.status(404).json({ error: 'Machine Identity not found' });
      return;
    }
    logger.error('[MachineIdentity:Revoke] Error', { code: err.code || 'unknown' });
    res.status(500).json({ error: 'Internal Server Error' });
  }
}
