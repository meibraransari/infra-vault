import { Request, Response } from 'express';
import prisma from '../lib/prisma';
import { getAuthContext } from '../utils/request';
import { buildChannelDispatch, detectChannelType, webhookService } from '../services/webhook.service';
import { maintenanceService } from '../services/maintenance.service';
import { safeLogAuditEvent } from '../services/audit.service';
import { createWebhookSchema, tenantIdSchema, updateWebhookSchema, uuidSchema, webhookChannelTypeSchema } from '../schemas/common-schema';

/** GET /api/v1/organizations/:tenantId/webhooks */
export async function listWebhooks(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const orgCheck = tenantIdSchema.safeParse(req.params.tenantId);
  if (!orgCheck.success) {
    res.status(400).json({ error: 'Invalid organization ID' });
    return;
  }
  if (authCtx.tenantId && authCtx.tenantId !== orgCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  try {
    const data = await webhookService.listWebhooks(orgCheck.data);
    res.json({ data });
  } catch {
    res.status(500).json({ error: 'Failed to list webhooks' });
  }
}

/** POST /api/v1/organizations/:tenantId/webhooks */
export async function createWebhook(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const orgCheck = tenantIdSchema.safeParse(req.params.tenantId);
  if (!orgCheck.success) {
    res.status(400).json({ error: 'Invalid organization ID' });
    return;
  }
  if (authCtx.tenantId && authCtx.tenantId !== orgCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const parsed = createWebhookSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid webhook payload', details: parsed.error.flatten() });
    return;
  }

  try {
    const webhook = await webhookService.createWebhook(orgCheck.data, parsed.data);
    await safeLogAuditEvent({
      tenantId: orgCheck.data,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'WEBHOOK_CREATE',
      resourceType: 'WEBHOOK',
      resourceId: webhook.id,
      metadata: { name: webhook.name, channelType: webhook.channelType, events: webhook.events },
    });
    res.status(201).json({ webhook });
  } catch (err: any) {
    res.status(400).json({ error: err?.message || 'Failed to create webhook' });
  }
}

/** PATCH /api/v1/organizations/:tenantId/webhooks/:webhookId */
export async function updateWebhook(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const orgCheck = tenantIdSchema.safeParse(req.params.tenantId);
  const hookCheck = uuidSchema.safeParse(req.params.webhookId);
  if (!orgCheck.success || !hookCheck.success) {
    res.status(400).json({ error: 'Invalid identifiers' });
    return;
  }
  if (authCtx.tenantId && authCtx.tenantId !== orgCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const parsed = updateWebhookSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid webhook update payload', details: parsed.error.flatten() });
    return;
  }

  try {
    const webhook = await webhookService.updateWebhook(orgCheck.data, hookCheck.data, parsed.data);
    await safeLogAuditEvent({
      tenantId: orgCheck.data,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'WEBHOOK_UPDATE',
      resourceType: 'WEBHOOK',
      resourceId: webhook.id,
      metadata: {
        name: webhook.name,
        channelType: webhook.channelType,
        events: webhook.events,
        isActive: webhook.isActive,
      },
    });
    res.json({ webhook });
  } catch (err: any) {
    if (err.message === 'Webhook not found') {
      res.status(404).json({ error: err.message });
      return;
    }
    res.status(400).json({ error: err?.message || 'Failed to update webhook' });
  }
}

/** DELETE /api/v1/organizations/:tenantId/webhooks/:webhookId */
export async function deleteWebhook(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const orgCheck = tenantIdSchema.safeParse(req.params.tenantId);
  const hookCheck = uuidSchema.safeParse(req.params.webhookId);
  if (!orgCheck.success || !hookCheck.success) {
    res.status(400).json({ error: 'Invalid identifiers' });
    return;
  }
  if (authCtx.tenantId && authCtx.tenantId !== orgCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  try {
    const deleted = await webhookService.deleteWebhook(orgCheck.data, hookCheck.data);
    await safeLogAuditEvent({
      tenantId: orgCheck.data,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'WEBHOOK_DELETE',
      resourceType: 'WEBHOOK',
      resourceId: hookCheck.data,
      metadata: { name: deleted.name, channelType: deleted.channelType },
    });
    res.json({ success: true });
  } catch (err: any) {
    if (err.message === 'Webhook not found') {
      res.status(404).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to delete webhook' });
  }
}

/** POST /api/v1/organizations/:tenantId/webhooks/:webhookId/ping */
export async function pingWebhook(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const orgCheck = tenantIdSchema.safeParse(req.params.tenantId);
  const hookCheck = uuidSchema.safeParse(req.params.webhookId);
  if (!orgCheck.success || !hookCheck.success) {
    res.status(400).json({ error: 'Invalid identifiers' });
    return;
  }
  if (authCtx.tenantId && authCtx.tenantId !== orgCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  try {
    const result = await webhookService.sendTestPing(orgCheck.data, hookCheck.data);
    await safeLogAuditEvent({
      tenantId: orgCheck.data,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'WEBHOOK_PING',
      resourceType: 'WEBHOOK',
      resourceId: hookCheck.data,
      metadata: {
        name: result.name,
        channelType: result.channelType,
        ok: result.ok,
        status: result.status,
      },
    });
    res.json(result);
  } catch (err: any) {
    res.status(400).json({ error: err?.message || 'Ping failed' });
  }
}

/** POST /api/v1/organizations/:tenantId/webhooks/digest */
export async function triggerSecurityDigest(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const orgCheck = tenantIdSchema.safeParse(req.params.tenantId);
  if (!orgCheck.success) {
    res.status(400).json({ error: 'Invalid organization ID' });
    return;
  }
  if (authCtx.tenantId && authCtx.tenantId !== orgCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  try {
    const summary = await maintenanceService.sendOrganizationSecurityDigest(orgCheck.data, authCtx.actorId);
    res.json({ success: true, summary });
  } catch (err: any) {
    res.status(500).json({ error: err?.message || 'Failed to dispatch security digest' });
  }
}

/** POST /api/v1/organizations/:tenantId/webhooks/preview */
export async function previewWebhookPayload(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const orgCheck = tenantIdSchema.safeParse(req.params.tenantId);
  if (!orgCheck.success) {
    res.status(400).json({ error: 'Invalid organization ID' });
    return;
  }
  if (authCtx.tenantId && authCtx.tenantId !== orgCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const rawUrl = typeof req.body?.url === 'string' && req.body.url.trim()
    ? req.body.url.trim()
    : 'https://example.invalid/webhook';
  const chanCheck = req.body?.channelType
    ? webhookChannelTypeSchema.safeParse(req.body.channelType)
    : null;
  if (chanCheck && !chanCheck.success) {
    res.status(400).json({ error: 'Invalid channelType' });
    return;
  }

  const resolvedChannel = detectChannelType(rawUrl, chanCheck?.data);
  const sampleEvent = typeof req.body?.event === 'string' && req.body.event.trim()
    ? req.body.event.trim().toUpperCase()
    : 'ROTATE';
  const channelName = typeof req.body?.name === 'string' && req.body.name.trim()
    ? req.body.name.trim()
    : 'sample-alert-channel';

  const tenant = await prisma.tenant.findUnique({
    where: { id: orgCheck.data },
    select: { name: true },
  });

  const dispatch = buildChannelDispatch(resolvedChannel, rawUrl, {
    event: sampleEvent,
    timestamp: new Date().toISOString(),
    organizationId: orgCheck.data,
    organizationName: tenant?.name || 'Organization',
    actorLabel: `${authCtx.actorType}:${authCtx.actorId.slice(0, 8)}`,
    resourceType: 'SECRET',
    resourceId: 'PROD_DB_PASSWORD',
    projectId: null,
    payload: {
      metadata: {
        environment: 'production',
        version: 4,
        channelName,
      },
    },
  });

  let parsedBody: unknown = dispatch.body;
  try {
    parsedBody = JSON.parse(dispatch.body);
  } catch {
    // keep raw string
  }

  const maskedHeaders: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-InfraVault-Event': sampleEvent,
    'X-InfraVault-Channel': resolvedChannel,
    'X-InfraVault-Signature': 'sha256=<HMAC_SHA256_WITH_SIGNING_SECRET>',
    ...(dispatch.extraHeaders['DD-API-KEY'] ? { 'DD-API-KEY': '<EXTRACTED_FROM_URL_QUERY>' } : {}),
  };

  await safeLogAuditEvent({
    tenantId: orgCheck.data,
    actorId: authCtx.actorId,
    actorType: 'USER',
    action: 'WEBHOOK_PREVIEW',
    resourceType: 'WEBHOOK',
    resourceId: channelName,
    metadata: { channelType: resolvedChannel, sampleEvent },
  });

  res.json({
    channelType: resolvedChannel,
    headers: maskedHeaders,
    payload: parsedBody,
  });
}
