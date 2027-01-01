import { Request, Response } from 'express';
import prisma from '../lib/prisma';
import { isWithinReach, shareService, withinReach } from '../services/share.service';
import { outsideAccountWarning } from '../services/access-policy';
import { RequestError } from '../utils/client-error';
import { getAuthContext } from '../utils/request';
import { AuthContext } from '../middlewares/auth';
import { auditDenial, holdsPermission } from '../middlewares/rbac';
import { PermissionKey } from '../config/permissions';
import { logger } from '../utils/logger';
import { assertProjectAccess, findShareReach, limitToOwnEnd, ShareReach } from '../utils/project-access';
import {
  createExternalLinkSchema,
  createFolderShareSchema,
  createScopeShareSchema,
  createShareSchema,
  revealExternalLinkSchema,
  updateShareSchema,
  uuidSchema,
} from '../schemas/common-schema';
import { ZodSchema } from '../schemas/secret-schema';

function sendShareMutationError(res: Response, err: unknown, fallbackMessage: string): void {
  const message = err instanceof Error ? err.message : '';
  if (
    message === 'Target user not found' ||
    message === 'Credential not found' ||
    message === 'Project not found' ||
    message === 'Share not found' ||
    message === 'Folder share not found' ||
    message === 'Scope share not found' ||
    message.includes('not found')
  ) {
    res.status(404).json({ error: message });
    return;
  }
  if (message.includes('disabled by system policy') || message.includes('disabled by administrator policy')) {
    res.status(403).json({ error: message });
    return;
  }
  if (
    message.includes('Cannot share') ||
    message.includes('Cannot update a revoked') ||
    message.includes('required') ||
    message.includes('requires a PIN') ||
    message.includes('cannot be empty') ||
    message.includes('exceeds') ||
    message.includes('Invalid expiration') ||
    message.includes('must be in the future')
  ) {
    res.status(400).json({ error: message });
    return;
  }
  res.status(500).json({ error: fallbackMessage });
}

async function refuse(
  res: Response,
  authCtx: AuthContext,
  { status, error }: { status: number; error: string },
  details: Record<string, unknown>,
): Promise<true> {
  await auditDenial(res.req, authCtx, { requiredPermission: 'share_secrets', ...details, reason: error });
  res.status(status).json({ error });
  return true;
}

/** Nobody can hand out more than they may do themselves, or for longer. */
async function refuseIfNotAllowedToShare(
  res: Response,
  authCtx: AuthContext,
  projectId: string,
  permission: 'READ' | 'WRITE',
  until: Date,
  environments?: string[] | 'ALL',
): Promise<boolean> {
  const envArg = Array.isArray(environments) ? environments : undefined;
  const checks = [
    await assertProjectAccess(authCtx, projectId, 'ADMIN', ['share_secrets'], undefined, envArg),
    await assertProjectAccess(authCtx, projectId, 'VIEWER', ['read_secrets'], undefined, envArg),
    ...(permission === 'WRITE'
      ? [await assertProjectAccess(authCtx, projectId, 'EDITOR', ['manage_secrets'], undefined, envArg)]
      : []),
  ];
  for (const access of checks) {
    const check = limitToOwnEnd(access, until);
    if (!check.allowed) return refuse(res, authCtx, check, { projectId, permission });
    if (environments === 'ALL' && access.allowed && access.allowedEnvironments !== null) {
      return refuse(
        res,
        authCtx,
        {
          status: 403,
          error: `Forbidden: Your project access is restricted to [${access.allowedEnvironments.join(', ')}]; you cannot grant a project-wide share`,
        },
        { projectId, permission },
      );
    }
  }
  return false;
}

async function refuseUnconfirmedRecipient(
  res: Response,
  authCtx: AuthContext,
  share: { email: string; confirmExistingAccount?: boolean },
): Promise<boolean> {
  if (share.confirmExistingAccount || !authCtx.tenantId) return false;
  const warning = await outsideAccountWarning(share.email, authCtx.tenantId);
  if (!warning) return false;
  res.status(409).json({ error: warning, code: 'EXISTING_ACCOUNT' });
  return true;
}

/** The same rule for shares of the whole organization. */
async function refuseIfNotAllowedToShareAll(
  res: Response,
  authCtx: AuthContext,
  permission: 'READ' | 'WRITE',
): Promise<boolean> {
  const forbid = (error: string) => refuse(res, authCtx, { status: 403, error }, { scopeLevel: 'TENANT', permission });
  if ((await findShareReach(authCtx)) !== undefined) {
    return forbid('Forbidden: Sharing the whole organization requires access to all projects');
  }
  const needed: PermissionKey[] = permission === 'WRITE' ? ['read_secrets', 'manage_secrets'] : ['read_secrets'];
  const missing = needed.filter(p => !holdsPermission(authCtx, p));
  if (missing.length === 0) return false;
  return forbid(`Forbidden: Granting ${permission} access requires the '${missing.join("' and '")}' permission`);
}

/**
 * Extending a share or changing its permission is limited like creating it. A share that does not
 * exist, or that the caller does not manage, is left to the service, which answers with "not found".
 */
async function refuseShareUpdate(
  res: Response,
  authCtx: AuthContext,
  reach: ShareReach,
  share: {
    projectId: string | null;
    /** Null for a share that opens a whole project or organization. */
    environment: string | null;
    permission: 'READ' | 'WRITE';
    expiresAt: Date;
    sharedWithUserId: string;
  } | null,
  updates: { permission?: 'READ' | 'WRITE'; expiresAt?: Date | string },
): Promise<boolean> {
  if (!share || !isWithinReach(reach, share) || (!updates.permission && !updates.expiresAt)) return false;
  if (share.sharedWithUserId === authCtx.actorId) {
    // It would outlast the role that allows this
    const error = 'Forbidden: You cannot change a share that was given to you';
    return refuse(res, authCtx, { status: 403, error }, { projectId: share.projectId });
  }
  const permission = updates.permission ?? share.permission;
  return share.projectId
    ? refuseIfNotAllowedToShare(
        res,
        authCtx,
        share.projectId,
        permission,
        new Date(updates.expiresAt ?? share.expiresAt),
        share.environment ? [share.environment] : 'ALL',
      )
    : refuseIfNotAllowedToShareAll(res, authCtx, permission);
}

/** The shares and links of one credential are for people who may share it, in the environment it is in. */
async function refuseIfNotAllowedToSeeShares(
  res: Response,
  authCtx: AuthContext,
  projectId: string,
  secretId: string,
): Promise<boolean> {
  const secret = await prisma.secret.findFirst({
    where: { id: secretId, projectId, tenantId: authCtx.tenantId },
    select: { environment: true },
  });
  const access = await assertProjectAccess(
    authCtx,
    projectId,
    'ADMIN',
    ['share_secrets'],
    undefined,
    secret ? [secret.environment] : undefined,
  );
  return access.allowed ? false : refuse(res, authCtx, access, { projectId, secretId });
}

const PUBLIC_SHARE_ERRORS: Record<string, number> = {
  'External share links are disabled by administrator policy': 403,
  'Invalid PIN code': 403,
  'Share link not found': 404,
  'This share link has been revoked': 410,
  'This share link has expired': 410,
  'This one-time share link has already been burned': 410,
};

/** Visitors without an account only see these messages, never internal errors. */
function sendPublicShareError(res: Response, err: unknown): void {
  const message = err instanceof Error ? err.message : '';
  const status = PUBLIC_SHARE_ERRORS[message];
  if (!status) logger.error('[Share] External link request failed', { error: err instanceof Error ? err.name : 'unknown' });
  res.status(status || 500).json({ error: status ? message : 'Share link unavailable' });
}

/** POST /api/v1/vault/:projectId/secrets/:secretId/shares */
export async function createCredentialShare(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || !authCtx.tenantId) {
    res.status(403).json({ error: 'Only human organization admins can share credentials' });
    return;
  }

  const projectCheck = uuidSchema.safeParse(req.params.projectId);
  const secretCheck = uuidSchema.safeParse(req.params.secretId);
  if (!projectCheck.success || !secretCheck.success) {
    res.status(400).json({ error: 'Invalid projectId or secretId' });
    return;
  }


  const parsed = createShareSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid share payload', details: parsed.error.flatten() });
    return;
  }
  const targetSecret = await prisma.secret.findFirst({
    where: { id: secretCheck.data, projectId: projectCheck.data, tenantId: authCtx.tenantId, isDeleted: false },
    select: { environment: true },
  });
  const expiresAt = new Date(parsed.data.expiresAt);
  if (
    await refuseIfNotAllowedToShare(
      res,
      authCtx,
      projectCheck.data,
      parsed.data.permission,
      expiresAt,
      targetSecret ? [targetSecret.environment] : undefined,
    )
  )
    return;

  try {
    if (await refuseUnconfirmedRecipient(res, authCtx, parsed.data)) return;
    const share = await shareService.createOrUpdateShare({
      tenantId: authCtx.tenantId,
      projectId: projectCheck.data,
      secretId: secretCheck.data,
      sharedByUserId: authCtx.actorId,
      targetEmail: parsed.data.email,
      permission: parsed.data.permission,
      expiresAt,
      note: parsed.data.note,
    });

    res.status(201).json({ share });
  } catch (err: any) {
    sendShareMutationError(res, err, 'Failed to create credential share');
  }
}

/** GET /api/v1/vault/:projectId/secrets/:secretId/shares */
export async function listCredentialShares(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (!authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }

  const projectCheck = uuidSchema.safeParse(req.params.projectId);
  const secretCheck = uuidSchema.safeParse(req.params.secretId);
  if (!projectCheck.success || !secretCheck.success) {
    res.status(400).json({ error: 'Invalid projectId or secretId' });
    return;
  }

  if (await refuseIfNotAllowedToSeeShares(res, authCtx, projectCheck.data, secretCheck.data)) return;

  try {
    const shares = await shareService.listSharesForSecret(
      authCtx.tenantId,
      secretCheck.data,
      projectCheck.data,
    );
    res.json({ data: shares });
  } catch (err: any) {
    if (err.message === 'Credential not found') {
      res.status(404).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to list shares' });
  }
}

/** GET /api/v1/shares/granted */
export async function listGrantedShares(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (!authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }

  const projectIdRaw = typeof req.query.projectId === 'string' ? req.query.projectId : undefined;
  const projectCheck = projectIdRaw ? uuidSchema.safeParse(projectIdRaw) : null;
  if (projectCheck && !projectCheck.success) {
    res.status(400).json({ error: 'Invalid projectId filter' });
    return;
  }

  try {
    const shares = await shareService.listGrantedShares(
      authCtx.tenantId,
      projectCheck?.data,
      await findShareReach(authCtx),
    );
    res.json({ data: shares });
  } catch {
    res.status(500).json({ error: 'Failed to list granted shares' });
  }
}

/** PATCH /api/v1/shares/:shareId — Extend expiry or change READ/WRITE permission */
export async function updateCredentialShare(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (!authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }

  const shareCheck = uuidSchema.safeParse(req.params.shareId);
  if (!shareCheck.success) {
    res.status(400).json({ error: 'Invalid shareId' });
    return;
  }

  const parsed = updateShareSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid update payload', details: parsed.error.flatten() });
    return;
  }
  const { permission, expiresAt, note } = parsed.data;
  if (!permission && !expiresAt && note === undefined) {
    res.status(400).json({ error: 'Provide permission, expiresAt, or note to update' });
    return;
  }

  const reach = await findShareReach(authCtx);
  const current = await prisma.credentialShare.findFirst({
    where: { id: shareCheck.data, tenantId: authCtx.tenantId, ...withinReach(reach) },
    select: {
      projectId: true,
      permission: true,
      expiresAt: true,
      sharedWithUserId: true,
      secret: { select: { environment: true } },
    },
  });
  const share = current && { ...current, environment: current.secret.environment };
  if (await refuseShareUpdate(res, authCtx, reach, share, parsed.data)) return;

  try {
    const share = await shareService.updateShare(authCtx.tenantId, shareCheck.data, authCtx.actorId, {
      permission,
      expiresAt: expiresAt ? new Date(expiresAt) : undefined,
      note,
    }, reach);
    res.json({ share });
  } catch (err: any) {
    sendShareMutationError(res, err, 'Failed to update share');
  }
}

/** GET /api/v1/shares/external/granted */
export async function listGrantedExternalLinks(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (!authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }

  const projectIdRaw = typeof req.query.projectId === 'string' ? req.query.projectId : undefined;
  const projectCheck = projectIdRaw ? uuidSchema.safeParse(projectIdRaw) : null;
  if (projectCheck && !projectCheck.success) {
    res.status(400).json({ error: 'Invalid projectId filter' });
    return;
  }

  try {
    const links = await shareService.listGrantedExternalLinks(
      authCtx.tenantId,
      projectCheck?.data,
      await findShareReach(authCtx),
    );
    res.json({ data: links });
  } catch {
    res.status(500).json({ error: 'Failed to list external share links' });
  }
}

/** DELETE /api/v1/shares/:shareId */
export async function revokeCredentialShare(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (!authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }

  const shareCheck = uuidSchema.safeParse(req.params.shareId);
  if (!shareCheck.success) {
    res.status(400).json({ error: 'Invalid shareId' });
    return;
  }

  try {
    await shareService.revokeShare(authCtx.tenantId, shareCheck.data, authCtx.actorId, await findShareReach(authCtx));
    res.json({ success: true });
  } catch (err: any) {
    if (err.message === 'Share not found') {
      res.status(404).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to revoke share' });
  }
}

/** GET /api/v1/shares/received */
export async function listReceivedShares(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || !authCtx.actorId) {
    res.status(403).json({ error: 'Only human users can view received shares' });
    return;
  }

  try {
    const shares = await shareService.listReceivedShares(authCtx.actorId, authCtx.tenantId);
    res.json({ data: shares });
  } catch {
    res.status(500).json({ error: 'Failed to list received shares' });
  }
}

/** GET /api/v1/shares/received/:shareId/value */
export async function getReceivedShareValue(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || !authCtx.actorId) {
    res.status(403).json({ error: 'Only human users can access received shares' });
    return;
  }

  const shareCheck = uuidSchema.safeParse(req.params.shareId);
  if (!shareCheck.success) {
    res.status(400).json({ error: 'Invalid shareId' });
    return;
  }

  try {
    const data = await shareService.accessReceivedShareValue(authCtx.actorId, shareCheck.data, authCtx.tenantId);
    res.setHeader('Cache-Control', 'no-store, max-age=0');
    res.setHeader('Pragma', 'no-cache');
    res.json(data);
  } catch (err: any) {
    if (err.message === 'Shared credential not found') {
      res.status(404).json({ error: err.message });
      return;
    }
    if (err.message === 'This share has been revoked' || err.message === 'This share has expired') {
      res.status(403).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to decrypt shared credential' });
  }
}

/** PUT /api/v1/shares/received/:shareId/value */
export async function updateReceivedShareValue(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || !authCtx.actorId) {
    res.status(403).json({ error: 'Only human users can update shared credentials' });
    return;
  }

  const shareCheck = uuidSchema.safeParse(req.params.shareId);
  if (!shareCheck.success) {
    res.status(400).json({ error: 'Invalid shareId' });
    return;
  }

  try {
    const validated = ZodSchema.secret.update(req.body);
    if (!validated.value && !validated.payload) {
      res.status(400).json({ error: 'Either value or payload is required' });
      return;
    }
    const updated = await shareService.updateReceivedShareValue(
      authCtx.actorId,
      shareCheck.data,
      {
        value: validated.value,
        payload: validated.payload,
      },
      authCtx.tenantId,
    );
    res.json({ success: true, credential: updated });
  } catch (err: any) {
    if (err.name === 'ZodError') {
      res.status(400).json({ error: 'Validation failed', details: err.issues });
      return;
    }
    if (err.message === 'Shared credential not found') {
      res.status(404).json({ error: err.message });
      return;
    }
    if (
      err.message === 'This share has been revoked' ||
      err.message === 'This share has expired' ||
      err.message === 'Share is read-only'
    ) {
      res.status(403).json({ error: err.message });
      return;
    }
    if (err instanceof RequestError) {
      res.status(err.status).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to update shared credential' });
  }
}

// ─── Folder-Level Micro-Shares ─────────────────────────────────────────────

/** POST /api/v1/vault/:projectId/folders/shares */
export async function createFolderShare(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || !authCtx.tenantId) {
    res.status(403).json({ error: 'Only human organization admins can share folders' });
    return;
  }
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  if (!projCheck.success) {
    res.status(400).json({ error: 'Invalid projectId' });
    return;
  }
  const parsed = createFolderShareSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid folder share payload', details: parsed.error.flatten() });
    return;
  }
  const expiresAt = new Date(parsed.data.expiresAt);
  if (
    await refuseIfNotAllowedToShare(
      res,
      authCtx,
      projCheck.data,
      parsed.data.permission,
      expiresAt,
      [parsed.data.environment],
    )
  )
    return;

  try {
    if (await refuseUnconfirmedRecipient(res, authCtx, parsed.data)) return;
    const share = await shareService.createOrUpdateFolderShare({
      tenantId: authCtx.tenantId,
      projectId: projCheck.data,
      environment: parsed.data.environment,
      folderPath: parsed.data.folderPath,
      sharedByUserId: authCtx.actorId,
      targetEmail: parsed.data.email,
      permission: parsed.data.permission,
      expiresAt,
      note: parsed.data.note,
    });
    res.status(201).json({ share });
  } catch (err: any) {
    sendShareMutationError(res, err, 'Failed to create folder share');
  }
}

/** GET /api/v1/shares/folders/granted */
export async function listGrantedFolderShares(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (!authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }
  const projectIdRaw = typeof req.query.projectId === 'string' ? req.query.projectId : undefined;
  const projectCheck = projectIdRaw ? uuidSchema.safeParse(projectIdRaw) : null;
  if (projectCheck && !projectCheck.success) {
    res.status(400).json({ error: 'Invalid projectId' });
    return;
  }

  try {
    const data = await shareService.listFolderSharesForOrg(
      authCtx.tenantId,
      projectCheck?.data,
      await findShareReach(authCtx),
    );
    res.json({ data });
  } catch {
    res.status(500).json({ error: 'Failed to list folder shares' });
  }
}

/** PATCH /api/v1/shares/folders/:folderShareId */
export async function updateFolderShare(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (!authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }
  const idCheck = uuidSchema.safeParse(req.params.folderShareId);
  if (!idCheck.success) {
    res.status(400).json({ error: 'Invalid folderShareId' });
    return;
  }
  const parsed = updateShareSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid update payload', details: parsed.error.flatten() });
    return;
  }
  const reach = await findShareReach(authCtx);
  const current = await prisma.folderShare.findFirst({
    where: { id: idCheck.data, tenantId: authCtx.tenantId, ...withinReach(reach) },
    select: { projectId: true, environment: true, permission: true, expiresAt: true, sharedWithUserId: true },
  });
  if (await refuseShareUpdate(res, authCtx, reach, current, parsed.data)) return;
  try {
    const share = await shareService.updateFolderShare(authCtx.tenantId, idCheck.data, authCtx.actorId, {
      permission: parsed.data.permission,
      expiresAt: parsed.data.expiresAt ? new Date(parsed.data.expiresAt) : undefined,
      note: parsed.data.note,
    }, reach);
    res.json({ share });
  } catch (err: any) {
    sendShareMutationError(res, err, 'Failed to update folder share');
  }
}

/** DELETE /api/v1/shares/folders/:folderShareId */
export async function revokeFolderShare(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (!authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }
  const idCheck = uuidSchema.safeParse(req.params.folderShareId);
  if (!idCheck.success) {
    res.status(400).json({ error: 'Invalid folderShareId' });
    return;
  }
  try {
    await shareService.revokeFolderShare(authCtx.tenantId, idCheck.data, authCtx.actorId, await findShareReach(authCtx));
    res.json({ success: true });
  } catch (err: any) {
    if (err.message === 'Folder share not found') {
      res.status(404).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to revoke folder share' });
  }
}

/** GET /api/v1/shares/folders/received */
export async function listReceivedFolderShares(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || !authCtx.actorId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }
  try {
    const data = await shareService.listReceivedFolderShares(authCtx.actorId, authCtx.tenantId);
    res.json({ data });
  } catch {
    res.status(500).json({ error: 'Failed to list received folder shares' });
  }
}

/** GET /api/v1/shares/folders/received/:folderShareId/secrets/:secretId/value */
export async function getFolderShareSecretValue(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || !authCtx.actorId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }
  const fsCheck = uuidSchema.safeParse(req.params.folderShareId);
  const secCheck = uuidSchema.safeParse(req.params.secretId);
  if (!fsCheck.success || !secCheck.success) {
    res.status(400).json({ error: 'Invalid identifiers' });
    return;
  }
  try {
    const data = await shareService.accessFolderShareSecretValue(
      authCtx.actorId,
      fsCheck.data,
      secCheck.data,
      authCtx.tenantId,
    );
    res.setHeader('Cache-Control', 'no-store, max-age=0');
    res.setHeader('Pragma', 'no-cache');
    res.json(data);
  } catch (err: any) {
    if (err.message.includes('not found')) {
      res.status(404).json({ error: err.message });
      return;
    }
    if (err.message.includes('revoked') || err.message.includes('expired')) {
      res.status(403).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to access folder credential' });
  }
}

/** PUT /api/v1/shares/folders/received/:folderShareId/secrets/:secretId/value */
export async function updateFolderShareSecretValue(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || !authCtx.actorId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }
  const fsCheck = uuidSchema.safeParse(req.params.folderShareId);
  const secCheck = uuidSchema.safeParse(req.params.secretId);
  if (!fsCheck.success || !secCheck.success) {
    res.status(400).json({ error: 'Invalid identifiers' });
    return;
  }
  try {
    const validated = ZodSchema.secret.update(req.body);
    if (!validated.value && !validated.payload) {
      res.status(400).json({ error: 'Either value or payload is required' });
      return;
    }
    const credential = await shareService.updateFolderShareSecretValue(
      authCtx.actorId,
      fsCheck.data,
      secCheck.data,
      {
        value: validated.value,
        payload: validated.payload,
      },
      authCtx.tenantId,
    );
    res.json({ success: true, credential });
  } catch (err: any) {
    if (err.name === 'ZodError') {
      res.status(400).json({ error: 'Validation failed', details: err.issues });
      return;
    }
    if (err.message.includes('not found')) {
      res.status(404).json({ error: err.message });
      return;
    }
    if (err.message.includes('revoked') || err.message.includes('expired') || err.message.includes('read-only')) {
      res.status(403).json({ error: err.message });
      return;
    }
    if (err instanceof RequestError) {
      res.status(err.status).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to update folder credential' });
  }
}

// ─── Tenant / Project / Environment Scope Shares ─────────────────────────

/** POST /api/v1/shares/scopes */
export async function createScopeShare(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || !authCtx.tenantId) {
    res.status(403).json({ error: 'Only human organization admins can create scope shares' });
    return;
  }
  const parsed = createScopeShareSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid scope share payload', details: parsed.error.flatten() });
    return;
  }
  const expiresAt = new Date(parsed.data.expiresAt);
  if (parsed.data.scopeLevel === 'TENANT') {
    if (await refuseIfNotAllowedToShareAll(res, authCtx, parsed.data.permission)) return;
  } else if (!parsed.data.projectId) {
    res.status(400).json({ error: 'projectId is required for PROJECT/ENVIRONMENT share' });
    return;
  } else if (
    await refuseIfNotAllowedToShare(
      res,
      authCtx,
      parsed.data.projectId,
      parsed.data.permission,
      expiresAt,
      parsed.data.scopeLevel === 'PROJECT'
        ? 'ALL'
        : parsed.data.environment
          ? [parsed.data.environment]
          : undefined,
    )
  ) {
    return;
  }
  try {
    if (await refuseUnconfirmedRecipient(res, authCtx, parsed.data)) return;
    const share = await shareService.createOrUpdateScopeShare({
      tenantId: authCtx.tenantId,
      scopeLevel: parsed.data.scopeLevel,
      projectId: parsed.data.projectId,
      environment: parsed.data.environment,
      sharedByUserId: authCtx.actorId,
      targetEmail: parsed.data.email,
      permission: parsed.data.permission,
      expiresAt,
      note: parsed.data.note,
    });
    res.status(201).json({ share });
  } catch (err: any) {
    sendShareMutationError(res, err, 'Failed to create scope share');
  }
}

/** GET /api/v1/shares/scopes/granted */
export async function listGrantedScopeShares(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (!authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }
  const projectIdRaw = typeof req.query.projectId === 'string' ? req.query.projectId : undefined;
  const projectCheck = projectIdRaw ? uuidSchema.safeParse(projectIdRaw) : null;
  if (projectCheck && !projectCheck.success) {
    res.status(400).json({ error: 'Invalid projectId' });
    return;
  }
  try {
    const data = await shareService.listScopeSharesForOrg(
      authCtx.tenantId,
      projectCheck?.data,
      await findShareReach(authCtx),
    );
    res.json({ data });
  } catch {
    res.status(500).json({ error: 'Failed to list scope shares' });
  }
}

/** PATCH /api/v1/shares/scopes/:scopeShareId */
export async function updateScopeShare(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (!authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }
  const idCheck = uuidSchema.safeParse(req.params.scopeShareId);
  if (!idCheck.success) {
    res.status(400).json({ error: 'Invalid scopeShareId' });
    return;
  }
  const parsed = updateShareSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid update payload', details: parsed.error.flatten() });
    return;
  }
  const reach = await findShareReach(authCtx);
  const current = await prisma.scopeShare.findFirst({
    where: { id: idCheck.data, tenantId: authCtx.tenantId, ...withinReach(reach) },
    select: { projectId: true, environment: true, permission: true, expiresAt: true, sharedWithUserId: true },
  });
  if (await refuseShareUpdate(res, authCtx, reach, current, parsed.data)) return;
  try {
    const share = await shareService.updateScopeShare(authCtx.tenantId, idCheck.data, authCtx.actorId, {
      permission: parsed.data.permission,
      expiresAt: parsed.data.expiresAt ? new Date(parsed.data.expiresAt) : undefined,
      note: parsed.data.note,
    }, reach);
    res.json({ share });
  } catch (err: any) {
    sendShareMutationError(res, err, 'Failed to update scope share');
  }
}

/** DELETE /api/v1/shares/scopes/:scopeShareId */
export async function revokeScopeShare(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (!authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }
  const idCheck = uuidSchema.safeParse(req.params.scopeShareId);
  if (!idCheck.success) {
    res.status(400).json({ error: 'Invalid scopeShareId' });
    return;
  }
  try {
    await shareService.revokeScopeShare(authCtx.tenantId, idCheck.data, authCtx.actorId, await findShareReach(authCtx));
    res.json({ success: true });
  } catch (err: any) {
    if (err.message === 'Scope share not found') {
      res.status(404).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to revoke scope share' });
  }
}

/** GET /api/v1/shares/scopes/received */
export async function listReceivedScopeShares(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || !authCtx.actorId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }
  try {
    const data = await shareService.listReceivedScopeShares(authCtx.actorId, authCtx.tenantId);
    res.json({ data });
  } catch {
    res.status(500).json({ error: 'Failed to list received scope shares' });
  }
}

/** GET /api/v1/shares/scopes/received/:scopeShareId/secrets/:secretId/value */
export async function getScopeShareSecretValue(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || !authCtx.actorId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }
  const ssCheck = uuidSchema.safeParse(req.params.scopeShareId);
  const secCheck = uuidSchema.safeParse(req.params.secretId);
  if (!ssCheck.success || !secCheck.success) {
    res.status(400).json({ error: 'Invalid identifiers' });
    return;
  }
  try {
    const data = await shareService.accessScopeShareSecretValue(
      authCtx.actorId,
      ssCheck.data,
      secCheck.data,
      authCtx.tenantId,
    );
    res.setHeader('Cache-Control', 'no-store, max-age=0');
    res.setHeader('Pragma', 'no-cache');
    res.json(data);
  } catch (err: any) {
    if (err.message.includes('not found')) {
      res.status(404).json({ error: err.message });
      return;
    }
    if (err.message.includes('revoked') || err.message.includes('expired')) {
      res.status(403).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to access scope credential' });
  }
}

/** PUT /api/v1/shares/scopes/received/:scopeShareId/secrets/:secretId/value */
export async function updateScopeShareSecretValue(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || !authCtx.actorId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }
  const ssCheck = uuidSchema.safeParse(req.params.scopeShareId);
  const secCheck = uuidSchema.safeParse(req.params.secretId);
  if (!ssCheck.success || !secCheck.success) {
    res.status(400).json({ error: 'Invalid identifiers' });
    return;
  }
  try {
    const validated = ZodSchema.secret.update(req.body);
    if (!validated.value && !validated.payload) {
      res.status(400).json({ error: 'Either value or payload is required' });
      return;
    }
    const credential = await shareService.updateScopeShareSecretValue(
      authCtx.actorId,
      ssCheck.data,
      secCheck.data,
      {
        value: validated.value,
        payload: validated.payload,
      },
      authCtx.tenantId,
    );
    res.json({ success: true, credential });
  } catch (err: any) {
    if (err.name === 'ZodError') {
      res.status(400).json({ error: 'Validation failed', details: err.issues });
      return;
    }
    if (err.message.includes('not found')) {
      res.status(404).json({ error: err.message });
      return;
    }
    if (err.message.includes('revoked') || err.message.includes('expired') || err.message.includes('read-only')) {
      res.status(403).json({ error: err.message });
      return;
    }
    if (err instanceof RequestError) {
      res.status(err.status).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to update scope credential' });
  }
}

// ─── External One-Time Burn-After-Reading Links ───────────────────────────

/** POST /api/v1/vault/:projectId/secrets/:secretId/external-links */
export async function createExternalLink(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || !authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  const secCheck = uuidSchema.safeParse(req.params.secretId);
  if (!projCheck.success || !secCheck.success) {
    res.status(400).json({ error: 'Invalid projectId or secretId' });
    return;
  }
  const parsed = createExternalLinkSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid external link payload', details: parsed.error.flatten() });
    return;
  }
  const targetSecret = await prisma.secret.findFirst({
    where: { id: secCheck.data, projectId: projCheck.data, tenantId: authCtx.tenantId, isDeleted: false },
    select: { environment: true },
  });
  const expiresAt = new Date(parsed.data.expiresAt);
  if (
    await refuseIfNotAllowedToShare(
      res,
      authCtx,
      projCheck.data,
      'READ',
      expiresAt,
      targetSecret ? [targetSecret.environment] : undefined,
    )
  )
    return;

  try {
    const link = await shareService.createExternalShareLink({
      tenantId: authCtx.tenantId,
      projectId: projCheck.data,
      secretId: secCheck.data,
      createdByUserId: authCtx.actorId,
      expiresAt,
      maxViews: parsed.data.maxViews,
      pin: parsed.data.pin,
      note: parsed.data.note,
    });
    res.status(201).json({ link });
  } catch (err: any) {
    sendShareMutationError(res, err, 'Failed to create external share link');
  }
}

/** GET /api/v1/vault/:projectId/secrets/:secretId/external-links */
export async function listExternalLinks(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (!authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  const secCheck = uuidSchema.safeParse(req.params.secretId);
  if (!projCheck.success || !secCheck.success) {
    res.status(400).json({ error: 'Invalid projectId or secretId' });
    return;
  }
  if (await refuseIfNotAllowedToSeeShares(res, authCtx, projCheck.data, secCheck.data)) return;
  try {
    const data = await shareService.listExternalShareLinks(authCtx.tenantId, secCheck.data, projCheck.data);
    res.json({ data });
  } catch {
    res.status(500).json({ error: 'Failed to list external links' });
  }
}

/** DELETE /api/v1/shares/external/:linkId */
export async function revokeExternalLink(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (!authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }
  const idCheck = uuidSchema.safeParse(req.params.linkId);
  if (!idCheck.success) {
    res.status(400).json({ error: 'Invalid linkId' });
    return;
  }
  try {
    await shareService.revokeExternalShareLink(authCtx.tenantId, idCheck.data, authCtx.actorId, await findShareReach(authCtx));
    res.json({ success: true });
  } catch (err: any) {
    if (err.message === 'External share link not found') {
      res.status(404).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to revoke link' });
  }
}

/** GET /api/v1/public/share/:token */
export async function getPublicShareMeta(req: Request, res: Response): Promise<void> {
  const token = req.params.token;
  if (!token || !token.startsWith('ext_')) {
    res.status(404).json({ error: 'Share link not found' });
    return;
  }
  try {
    const meta = await shareService.getExternalShareMeta(token);
    res.setHeader('Cache-Control', 'no-store, max-age=0');
    res.setHeader('Pragma', 'no-cache');
    res.json(meta);
  } catch (err) {
    sendPublicShareError(res, err);
  }
}

/** POST /api/v1/public/share/:token/reveal */
export async function revealPublicShare(req: Request, res: Response): Promise<void> {
  const token = req.params.token;
  if (!token || !token.startsWith('ext_')) {
    res.status(404).json({ error: 'Share link not found' });
    return;
  }
  const parsed = revealExternalLinkSchema.safeParse(req.body || {});
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid request' });
    return;
  }
  try {
    const data = await shareService.revealExternalShareLink(token, parsed.data.pin);
    res.setHeader('Cache-Control', 'no-store, max-age=0');
    res.setHeader('Pragma', 'no-cache');
    res.json(data);
  } catch (err) {
    sendPublicShareError(res, err);
  }
}

/** POST /api/v1/public/share/:token/acknowledge-close */
export async function acknowledgePublicShareClose(req: Request, res: Response): Promise<void> {
  const token = req.params.token;
  if (!token || !token.startsWith('ext_')) {
    res.status(404).json({ error: 'Share link not found' });
    return;
  }
  const copiedConfirmed = req.body?.copiedConfirmed === true;
  if (!copiedConfirmed) {
    res.status(400).json({ error: 'Please check the confirmation box confirming you have copied this credential.' });
    return;
  }
  try {
    const receipt = await shareService.acknowledgeExternalShareClose(token, true);
    res.json(receipt);
  } catch (err) {
    sendPublicShareError(res, err);
  }
}

/** POST /api/v1/shares/revoke-user */
export async function revokeAllSharesForUser(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || !authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }

  let targetUserId = typeof req.body?.userId === 'string' ? req.body.userId.trim() : '';
  const targetEmail = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';

  if (!targetUserId && targetEmail) {
    const u = await prisma.user.findUnique({ where: { email: targetEmail }, select: { id: true } });
    if (!u) {
      // Same answer as for somebody without shares: this is no way to look up accounts
      res.json({ success: true, totalRevoked: 0, credentialShares: 0, folderShares: 0, scopeShares: 0 });
      return;
    }
    targetUserId = u.id;
  }

  const idCheck = uuidSchema.safeParse(targetUserId);
  if (!idCheck.success) {
    res.status(400).json({ error: 'Valid userId or email is required' });
    return;
  }

  try {
    const summary = await shareService.revokeAllSharesForUserInTenant(
      authCtx.tenantId,
      idCheck.data,
      authCtx.actorId,
      typeof req.body?.reason === 'string' && req.body.reason.trim()
        ? req.body.reason.trim().slice(0, 300)
        : 'Manual admin user-share revocation',
      await findShareReach(authCtx),
    );
    res.json({ success: true, ...summary });
  } catch {
    res.status(500).json({ error: 'Failed to revoke user shares' });
  }
}

/** GET /api/v1/shares/recipients?q=<keyword> */
export async function listShareRecipients(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || !authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }

  const q = typeof req.query.q === 'string' ? req.query.q.slice(0, 120) : '';
  const limit = Number(req.query.limit) || 150;

  try {
    const recipients = await shareService.listShareRecipients({
      tenantId: authCtx.tenantId,
      actorId: authCtx.actorId,
      query: q,
      limit,
    });
    res.json({ data: recipients });
  } catch {
    res.status(500).json({ error: 'Failed to load share recipients' });
  }
}
