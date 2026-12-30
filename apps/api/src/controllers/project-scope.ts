/**
 * Opens the project, environment or credential a request names. Each function validates the path,
 * runs the project access check and either returns what was approved or answers the request itself
 * and returns null.
 */

import { Request, Response } from 'express';
import prisma from '../lib/prisma';
import { AuthContext } from '../middlewares/auth';
import { MachineAction } from '../services/machine-identity.service';
import { environmentSchema, uuidSchema } from '../schemas/common-schema';
import { assertProjectAccess, MachineRequirement, ProjectAccessLevel } from '../utils/project-access';
import { getAuthContext } from '../utils/request';

export interface ProjectScope {
  authCtx: AuthContext;
  tenantId: string;
  projectId: string;
  allowedEnvironments?: string[] | null;
}

export function refuse(res: Response, denial: { status: number; error: string; code?: string }): null {
  res.status(denial.status).json({ error: denial.error, ...(denial.code ? { code: denial.code } : {}) });
  return null;
}

/** `machine` says what a passport needs. Without it the function is closed to machine identities. */
export async function openProject(
  req: Request,
  res: Response,
  level: ProjectAccessLevel,
  permissions: string[] = [],
  machine?: MachineRequirement,
  environments?: string[],
): Promise<ProjectScope | null> {
  const projectId = uuidSchema.safeParse(req.params.projectId);
  if (!projectId.success) return refuse(res, { status: 400, error: 'Invalid projectId' });

  const authCtx = getAuthContext(req);
  const access = await assertProjectAccess(authCtx, projectId.data, level, permissions, machine, environments);
  if (!access.allowed) return refuse(res, access);
  return {
    authCtx,
    tenantId: access.tenantId,
    projectId: access.projectId,
    allowedEnvironments: access.allowedEnvironments,
  };
}

export async function openEnvironment(
  req: Request,
  res: Response,
  level: ProjectAccessLevel,
  permissions: string[] = [],
  machineAction?: MachineAction,
): Promise<(ProjectScope & { environment: string }) | null> {
  const environment = environmentSchema.safeParse(req.params.environment);
  if (!environment.success || !uuidSchema.safeParse(req.params.projectId).success) {
    return refuse(res, { status: 400, error: 'Invalid projectId or environment' });
  }
  const scope = await openProject(
    req,
    res,
    level,
    permissions,
    machineAction && { action: machineAction, environments: [environment.data] },
    [environment.data],
  );
  return scope && { ...scope, environment: environment.data };
}

/**
 * What a passport or environment-restricted user may do with a credential depends on the environment it is in.
 */
export async function openCredential(
  req: Request,
  res: Response,
  level: ProjectAccessLevel,
  permissions: string[] = [],
  machineAction?: MachineAction,
): Promise<(ProjectScope & { secretId: string }) | null> {
  const projectId = uuidSchema.safeParse(req.params.projectId);
  const secretId = uuidSchema.safeParse(req.params.secretId);
  if (!projectId.success || !secretId.success) {
    return refuse(res, { status: 400, error: 'Invalid projectId or secretId' });
  }

  const authCtx = getAuthContext(req);
  const target = await prisma.secret.findFirst({
    where: { id: secretId.data, projectId: projectId.data, tenantId: authCtx.tenantId },
    select: { environment: true },
  });

  let machine: MachineRequirement | undefined;
  if (authCtx.actorType !== 'USER' && machineAction) {
    machine = { action: machineAction, environments: target ? [target.environment] : [] };
  }

  const access = await assertProjectAccess(
    authCtx,
    projectId.data,
    level,
    permissions,
    machine,
    target ? [target.environment] : undefined,
  );
  if (!access.allowed) {
    return refuse(res, access.code === 'PASSPORT_SCOPE' ? { status: 404, error: 'Credential not found' } : access);
  }
  return {
    authCtx,
    tenantId: access.tenantId,
    projectId: access.projectId,
    secretId: secretId.data,
    allowedEnvironments: access.allowedEnvironments,
  };
}
