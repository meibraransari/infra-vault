/**
 * Machine Identity Controller — Passport Management
 *
 * The raw passport token leaves the server exactly once, in the response that creates it. After
 * that only metadata is available.
 *
 * A passport acts with its own scopes, so whoever creates or changes one can only put into it what
 * they may do themselves in that project.
 */

import { Request, Response } from 'express';
import { z } from 'zod';
import { AuthContext } from '../middlewares/auth';
import { machineIdentityService } from '../services/machine-identity.service';
import { safeLogAuditEvent } from '../services/audit.service';
import { systemSettingsService } from '../services/system-settings.service';
import { createPassportSchema, identityIdSchema, tenantIdSchema, updatePassportSchema } from '../schemas/common-schema';
import { parseAllowlistEntries, validateAllowlist } from '../utils/ip-allowlist';
import { assertProjectAccess, limitToOwnEnd, ProjectAccessResult } from '../utils/project-access';
import { getAuthContext } from '../utils/request';
import { logger } from '../utils/logger';

function sendInvalid(res: Response, error: z.ZodError): void {
  const issue = error.issues[0];
  const field = issue?.path.join('.');
  res.status(400).json({
    error: field ? `${field}: ${issue.message}` : 'Invalid passport payload',
    details: error.flatten(),
  });
}

function parseAllowedIps(input: string | string[] | null | undefined): { ips: string[] } | { error: string } {
  const entries = parseAllowlistEntries(input);
  if (entries.length === 0) return { ips: [] };
  const check = validateAllowlist(entries);
  if (!check.valid) return { error: `Invalid allowedIps entry: ${check.invalid.join('; ')}` };
  return { ips: check.normalized };
}

/** A machine with "write" can create, change and delete, so its creator needs all of that. */
async function mayDelegate(authCtx: AuthContext, projectId: string, scopes: string[]): Promise<ProjectAccessResult> {
  const actions = new Set(scopes.map(scope => scope.split(':')[1]));
  let result = await assertProjectAccess(authCtx, projectId, 'VIEWER');
  if (result.allowed && (actions.has('read') || actions.has('*'))) {
    result = await assertProjectAccess(authCtx, projectId, 'VIEWER', ['read_secrets']);
  }
  if (result.allowed && (actions.has('write') || actions.has('*'))) {
    result = await assertProjectAccess(authCtx, projectId, 'EDITOR', ['manage_secrets']);
    if (result.allowed) result = await assertProjectAccess(authCtx, projectId, 'ADMIN', ['delete_secrets']);
  }
  return result;
}

async function refuseDelegation(
  res: Response,
  authCtx: AuthContext,
  tenantId: string,
  resourceId: string,
  denial: Extract<ProjectAccessResult, { allowed: false }>,
  metadata: Record<string, unknown>,
): Promise<void> {
  if (denial.status !== 404) {
    await safeLogAuditEvent({
      tenantId,
      actorId: authCtx.actorId,
      actorType: authCtx.actorType,
      action: 'PASSPORT_GRANT_DENIED',
      resourceType: 'MACHINE_IDENTITY',
      resourceId,
      metadata: { ...metadata, reason: denial.error },
    });
  }
  res.status(denial.status).json({
    error: denial.status === 404 ? denial.error : `You cannot give a passport access you do not have. ${denial.error}`,
  });
}

async function refuseMissingAllowlist(
  res: Response,
  authCtx: AuthContext,
  tenantId: string,
  resourceId: string,
): Promise<void> {
  await safeLogAuditEvent({
    tenantId,
    actorId: authCtx.actorId,
    actorType: authCtx.actorType,
    action: 'PASSPORT_IP_ALLOWLIST_REQUIRED',
    resourceType: 'MACHINE_IDENTITY',
    resourceId,
    metadata: { reason: 'REQUIRE_PASSPORT_IP_ALLOWLIST=true' },
  });
  res.status(400).json({
    error: 'System policy requires at least one allowed IP or CIDR subnet for every Machine Passport (REQUIRE_PASSPORT_IP_ALLOWLIST=true).',
  });
}

/** POST /:tenantId/passports */
export async function createPassport(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(req.params.tenantId);
  if (!tenantCheck.success) {
    res.status(400).json({ error: 'Invalid tenantId' });
    return;
  }
  const parsed = createPassportSchema.safeParse(req.body);
  if (!parsed.success) {
    sendInvalid(res, parsed.error);
    return;
  }
  const allowlist = parseAllowedIps(parsed.data.allowedIps);
  if ('error' in allowlist) {
    res.status(400).json({ error: allowlist.error });
    return;
  }

  try {
    const { name, scopes, projectId } = parsed.data;
    if (allowlist.ips.length === 0 && systemSettingsService.getBoolean('REQUIRE_PASSPORT_IP_ALLOWLIST')) {
      await refuseMissingAllowlist(res, authCtx, tenantCheck.data, name);
      return;
    }
    const expiresAt = parsed.data.expiresAt ? new Date(parsed.data.expiresAt) : null;
    const delegation = limitToOwnEnd(await mayDelegate(authCtx, projectId, scopes), expiresAt);
    if (!delegation.allowed) {
      await refuseDelegation(res, authCtx, tenantCheck.data, name, delegation, { name, scopes, projectId });
      return;
    }

    const passport = await machineIdentityService.createPassport({
      tenantId: tenantCheck.data,
      projectId,
      name,
      scopes,
      allowedIps: allowlist.ips,
      expiresAt: expiresAt ?? undefined,
    });

    // Never log the token. A problem with the log must not swallow the only copy of it either.
    await safeLogAuditEvent({
      tenantId: tenantCheck.data,
      projectId,
      actorId: authCtx.actorId,
      actorType: authCtx.actorType,
      action: 'CREATE',
      resourceType: 'MACHINE_IDENTITY',
      resourceId: passport.identityId,
      metadata: { name, scopes, projectId, allowedIps: allowlist.ips, expiresAt: passport.expiresAt },
    });
    logger.audit('Machine Identity created', { tenantId: tenantCheck.data, identityId: passport.identityId, projectId });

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
  const tenantCheck = tenantIdSchema.safeParse(req.params.tenantId);
  if (!tenantCheck.success) {
    res.status(400).json({ error: 'Invalid tenantId' });
    return;
  }
  try {
    res.json({ data: await machineIdentityService.listPassports(tenantCheck.data) });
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
  const { tenantId, identityId } = req.params;
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(tenantId);
  const identityCheck = identityIdSchema.safeParse(identityId);
  if (!tenantCheck.success || !identityCheck.success) {
    res.status(400).json({ error: 'Invalid path parameters' });
    return;
  }
  const parsed = updatePassportSchema.safeParse(req.body);
  if (!parsed.success) {
    sendInvalid(res, parsed.error);
    return;
  }

  const updates: { name?: string; scopes?: string[]; projectId?: string; allowedIps?: string[] } = {};
  if (parsed.data.name !== undefined) updates.name = parsed.data.name;
  if (parsed.data.scopes !== undefined) updates.scopes = parsed.data.scopes;
  if (parsed.data.projectId !== undefined) updates.projectId = parsed.data.projectId;
  if (parsed.data.allowedIps !== undefined) {
    const allowlist = parseAllowedIps(parsed.data.allowedIps);
    if ('error' in allowlist) {
      res.status(400).json({ error: allowlist.error });
      return;
    }
    updates.allowedIps = allowlist.ips;
  }
  if (Object.keys(updates).length === 0) {
    res.status(400).json({ error: 'Nothing to change' });
    return;
  }

  try {
    const current = await machineIdentityService.getPassport(tenantCheck.data, identityCheck.data);
    const next = { ...current, ...updates };

    if (next.allowedIps.length === 0 && systemSettingsService.getBoolean('REQUIRE_PASSPORT_IP_ALLOWLIST')) {
      await refuseMissingAllowlist(res, authCtx, tenantCheck.data, current.id);
      return;
    }

    // Both what the passport opens now and what it will open afterwards. A project that was deleted
    // in the meantime does not stop anybody from moving the passport to another one.
    if (current.projectId && current.projectId !== next.projectId) {
      const before = await mayDelegate(authCtx, current.projectId, current.scopes);
      if (!before.allowed && before.status !== 404) {
        await refuseDelegation(res, authCtx, tenantCheck.data, current.id, before, { projectId: current.projectId });
        return;
      }
    }
    if (next.projectId) {
      const after = limitToOwnEnd(await mayDelegate(authCtx, next.projectId, next.scopes), current.expiresAt);
      if (!after.allowed) {
        await refuseDelegation(res, authCtx, tenantCheck.data, current.id, after, {
          scopes: next.scopes,
          projectId: next.projectId,
        });
        return;
      }
    }

    const updated = await machineIdentityService.updatePassport(tenantCheck.data, identityCheck.data, updates);

    await safeLogAuditEvent({
      tenantId: tenantCheck.data,
      projectId: updated.projectId,
      actorId: authCtx.actorId,
      actorType: authCtx.actorType,
      action: 'UPDATE',
      resourceType: 'MACHINE_IDENTITY',
      resourceId: updated.id,
      metadata: {
        name: updated.name,
        scopes: updated.scopes,
        projectId: updated.projectId,
        allowedIps: updated.allowedIps,
        previous: { scopes: current.scopes, projectId: current.projectId, allowedIps: current.allowedIps },
      },
    });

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

    await safeLogAuditEvent({
      tenantId: tenantCheck.data,
      actorId: authCtx.actorId,
      actorType: authCtx.actorType,
      action: 'REVOKE',
      resourceType: 'MACHINE_IDENTITY',
      resourceId: identityCheck.data,
      metadata: { reason: 'Admin revoked Machine Identity' },
    });
    logger.audit('Machine Identity revoked', {
      tenantId: tenantCheck.data,
      identityId: identityCheck.data,
      revokedBy: authCtx.actorId,
    });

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
