import { Request, Response } from 'express';
import prisma from '../lib/prisma';
import { auditDenial } from '../middlewares/rbac';
import {
  addTemporaryRole,
  assertCanGrantProjectRole,
  endExpiredAccess,
  PROJECT_MEMBERSHIP_FIELDS,
} from '../utils/project-access';
import { getAuthContext, isActiveTenant } from '../utils/request';
import { safeLogAuditEvent } from '../services/audit.service';
import { systemSettingsService } from '../services/system-settings.service';
import {
  createAccessRequestSchema,
  reviewAccessRequestSchema,
  tenantIdSchema,
  uuidSchema,
} from '../schemas/common-schema';

class NotAMemberError extends Error {}
class AccessChangedError extends Error {}

/** POST /api/v1/organizations/:tenantId/projects/:projectId/access-requests */
export async function createAccessRequest(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const orgCheck = tenantIdSchema.safeParse(req.params.tenantId);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  if (!orgCheck.success || !projCheck.success) {
    res.status(400).json({ error: 'Invalid organization or project ID' });
    return;
  }
  if (!isActiveTenant(authCtx, orgCheck.data)) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const parsed = createAccessRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid access request payload', details: parsed.error.flatten() });
    return;
  }

  const maxJitHours = Math.max(1, systemSettingsService.getNumber('MAX_JIT_DURATION_HOURS'));
  if (parsed.data.durationHours > maxJitHours) {
    await safeLogAuditEvent({
      tenantId: orgCheck.data,
      projectId: projCheck.data,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'JIT_DURATION_EXCEEDED',
      resourceType: 'ACCESS_REQUEST',
      resourceId: projCheck.data,
      metadata: {
        requestedHours: parsed.data.durationHours,
        maxJitHours,
        requestedRole: parsed.data.requestedRole,
      },
    });
    res.status(400).json({
      error: `Requested duration (${parsed.data.durationHours}h) exceeds system MAX_JIT_DURATION_HOURS policy (${maxJitHours}h).`,
    });
    return;
  }

  try {
    const project = await prisma.project.findFirst({
      where: { id: projCheck.data, tenantId: orgCheck.data, isDeleted: false },
      select: { id: true, name: true },
    });
    if (!project) {
      res.status(404).json({ error: 'Project not found' });
      return;
    }

    const request = await prisma.accessRequest.create({
      data: {
        tenantId: orgCheck.data,
        projectId: project.id,
        requesterUserId: authCtx.actorId,
        requestedRole: parsed.data.requestedRole,
        durationHours: parsed.data.durationHours,
        reason: parsed.data.reason,
        status: 'PENDING',
      },
      include: {
        requesterUser: { select: { id: true, email: true } },
        project: { select: { id: true, name: true } },
      },
    });

    await safeLogAuditEvent({
      tenantId: orgCheck.data,
      projectId: project.id,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'JIT_REQUEST_CREATE',
      resourceType: 'ACCESS_REQUEST',
      resourceId: request.id,
      metadata: {
        requestedRole: parsed.data.requestedRole,
        durationHours: parsed.data.durationHours,
        projectName: project.name,
      },
    });

    res.status(201).json({ request });
  } catch {
    res.status(500).json({ error: 'Failed to create access request' });
  }
}

/** GET /api/v1/organizations/:tenantId/access-requests */
export async function listAccessRequests(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const orgCheck = tenantIdSchema.safeParse(req.params.tenantId);
  if (!orgCheck.success) {
    res.status(400).json({ error: 'Invalid organization ID' });
    return;
  }
  if (!isActiveTenant(authCtx, orgCheck.data)) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const isAdmin = authCtx.orgRole === 'OWNER' || (authCtx.permissions || []).includes('invite_users');

  try {
    const requests = await prisma.accessRequest.findMany({
      where: {
        tenantId: orgCheck.data,
        ...(isAdmin ? {} : { requesterUserId: authCtx.actorId }),
      },
      orderBy: { createdAt: 'desc' },
      include: {
        project: { select: { id: true, name: true } },
        requesterUser: { select: { id: true, email: true } },
        reviewedBy: { select: { id: true, email: true } },
      },
    });

    res.json({ data: requests });
  } catch {
    res.status(500).json({ error: 'Failed to list access requests' });
  }
}

/** POST /api/v1/organizations/:tenantId/access-requests/:requestId/review */
export async function reviewAccessRequest(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const orgCheck = tenantIdSchema.safeParse(req.params.tenantId);
  const reqCheck = uuidSchema.safeParse(req.params.requestId);
  if (!orgCheck.success || !reqCheck.success) {
    res.status(400).json({ error: 'Invalid organization or request ID' });
    return;
  }
  if (!isActiveTenant(authCtx, orgCheck.data)) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const parsed = reviewAccessRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid decision' });
    return;
  }

  try {
    const existing = await prisma.accessRequest.findFirst({
      where: { id: reqCheck.data, tenantId: orgCheck.data },
      include: { requesterUser: { select: { email: true } }, project: { select: { name: true } } },
    });
    if (!existing) {
      res.status(404).json({ error: 'Access request not found' });
      return;
    }
    if (existing.status !== 'PENDING') {
      res.status(400).json({ error: 'Access request has already been reviewed' });
      return;
    }

    if (
      parsed.data.decision === 'APPROVED' &&
      existing.requesterUserId === authCtx.actorId &&
      !systemSettingsService.getBoolean('ALLOW_SELF_JIT_APPROVAL')
    ) {
      await safeLogAuditEvent({
        tenantId: orgCheck.data,
        projectId: existing.projectId,
        actorId: authCtx.actorId,
        actorType: 'USER',
        action: 'JIT_SELF_APPROVAL_DENIED',
        resourceType: 'ACCESS_REQUEST',
        resourceId: existing.id,
        metadata: { requesterEmail: existing.requesterUser.email, reason: 'ALLOW_SELF_JIT_APPROVAL disabled' },
      });
      res.status(403).json({
        error: 'Dual-control policy active: administrators cannot approve their own JIT elevation requests (ALLOW_SELF_JIT_APPROVAL=false).',
      });
      return;
    }

    const expiresAt =
      parsed.data.decision === 'APPROVED'
        ? new Date(Date.now() + existing.durationHours * 3600 * 1000)
        : null;
    const key = { userId_projectId: { userId: existing.requesterUserId, projectId: existing.projectId } };
    let limit: string[] = [];
    if (expiresAt) {
      await endExpiredAccess({ userId: existing.requesterUserId, projectId: existing.projectId });
      // The temporary role works where the own one does: a limit to some environments stays
      const current = await prisma.projectMember.findUnique({ where: key, select: { allowedEnvironments: true } });
      limit = current?.allowedEnvironments ?? [];
      const grant = await assertCanGrantProjectRole(authCtx, existing.projectId, existing.requestedRole, expiresAt, limit);
      if (!grant.allowed) {
        if (grant.status !== 404) {
          const metadata = {
            attempted: 'approval of temporary access',
            requestId: existing.id,
            requestedRole: existing.requestedRole,
            reason: grant.error,
          };
          await auditDenial(req, authCtx, metadata, existing.projectId);
        }
        res.status(grant.status).json({ error: grant.error });
        return;
      }
    }

    // Taking the request out of PENDING decides who reviews it: of two reviewers only one gets through.
    const outcome = await prisma.$transaction(async tx => {
      const claimed = await tx.accessRequest.updateMany({
        where: { id: existing.id, status: 'PENDING' },
        data: { status: parsed.data.decision, reviewedById: authCtx.actorId, reviewedAt: new Date(), expiresAt },
      });
      if (claimed.count !== 1) return 'already-reviewed' as const;

      if (parsed.data.decision === 'APPROVED') {
        // Someone who left the organization after asking does not come back through the approval.
        const member = await tx.userTenant.findUnique({
          where: { userId_tenantId: { userId: existing.requesterUserId, tenantId: orgCheck.data } },
          select: { suspendedAt: true },
        });
        if (!member || member.suspendedAt) throw new NotAMemberError();

        const current = await tx.projectMember.findUnique({ where: key, select: PROJECT_MEMBERSHIP_FIELDS });
        // The reviewer's own access was compared with these environments
        if ((current?.allowedEnvironments ?? []).join() !== limit.join()) throw new AccessChangedError();
        const access = addTemporaryRole(current, existing.requestedRole, expiresAt as Date);
        await tx.projectMember.upsert({
          where: key,
          create: { userId: existing.requesterUserId, projectId: existing.projectId, ...access },
          update: access,
        });
      }
      return tx.accessRequest.findUniqueOrThrow({ where: { id: existing.id } });
    });
    if (outcome === 'already-reviewed') {
      res.status(400).json({ error: 'Access request has already been reviewed' });
      return;
    }
    const updated = outcome;

    await safeLogAuditEvent({
      tenantId: orgCheck.data,
      projectId: existing.projectId,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: parsed.data.decision === 'APPROVED' ? 'JIT_APPROVE' : 'JIT_DENY',
      resourceType: 'ACCESS_REQUEST',
      resourceId: existing.id,
      metadata: {
        requesterEmail: existing.requesterUser.email,
        projectName: existing.project.name,
        requestedRole: existing.requestedRole,
        durationHours: existing.durationHours,
        ...(expiresAt && {
          expiresAt: expiresAt.toISOString(),
          allowedEnvironments: limit.length > 0 ? limit : ['ALL'],
        }),
      },
    });

    res.json({ request: updated });
  } catch (err) {
    if (err instanceof NotAMemberError) {
      res.status(409).json({ error: 'The requester is no longer a member of this organization' });
      return;
    }
    if (err instanceof AccessChangedError) {
      res.status(409).json({ error: 'The access of the requester was changed a moment ago. Review the request again' });
      return;
    }
    res.status(500).json({ error: 'Failed to review access request' });
  }
}
