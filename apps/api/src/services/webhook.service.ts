import crypto from 'crypto';
import dns from 'dns/promises';
import net from 'net';
import prisma from '../lib/prisma';
import { logger } from '../utils/logger';
import { isIpAllowed } from '../utils/ip-allowlist';
import { systemSettingsService } from './system-settings.service';

export type WebhookChannelType = 'SLACK' | 'GOOGLE_CHAT' | 'CUSTOM';

const PRIVATE_CIDR_TARGETS = [
  '127.0.0.0/8',
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '169.254.0.0/16',
  '100.64.0.0/10',
  '::1/128',
  'fc00::/7',
  'fe80::/10',
];

function isAllowedWebhookUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false;
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    // Always block cloud metadata IP and localhost loopback SSRF targets
    if (
      host === '169.254.169.254' ||
      host === 'metadata.google.internal' ||
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '0.0.0.0' ||
      host === '::1' ||
      host.endsWith('.internal')
    ) {
      return false;
    }

    const allowInternal = systemSettingsService.getBoolean('ALLOW_INTERNAL_WEBHOOK_URLS', false);
    if (!allowInternal && isIpAllowed(host, PRIVATE_CIDR_TARGETS)) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export async function assertSafeWebhookTarget(rawUrl: string): Promise<boolean> {
  if (!isAllowedWebhookUrl(rawUrl)) return false;
  const allowInternal = systemSettingsService.getBoolean('ALLOW_INTERNAL_WEBHOOK_URLS', false);
  if (allowInternal) return true;

  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (net.isIP(host)) {
      return !isIpAllowed(host, PRIVATE_CIDR_TARGETS);
    }
    const records = await dns.lookup(host, { all: true });
    if (!records || records.length === 0) return false;
    return records.every(rec => !isIpAllowed(rec.address, PRIVATE_CIDR_TARGETS));
  } catch {
    return false;
  }
}

export function detectChannelType(url: string, explicit?: WebhookChannelType): WebhookChannelType {
  if (explicit) return explicit;
  const lower = url.trim().toLowerCase();
  if (lower.includes('hooks.slack.com')) return 'SLACK';
  if (lower.includes('chat.googleapis.com')) return 'GOOGLE_CHAT';
  return 'CUSTOM';
}

function summarizeMetadata(metadata: unknown): string {
  if (!metadata || typeof metadata !== 'object') return '—';
  const entries = Object.entries(metadata as Record<string, unknown>)
    .filter(([, v]) => v !== undefined && v !== null && v !== '')
    .slice(0, 6)
    .map(([k, v]) => {
      const valStr = Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : String(v);
      return `${k}: ${valStr}`;
    });
  return entries.length > 0 ? entries.join(' · ') : '—';
}

function buildChannelBody(
  channelType: string,
  params: {
    event: string;
    timestamp: string;
    organizationId: string;
    organizationName?: string | null;
    actorLabel?: string | null;
    resourceType?: string | null;
    resourceId?: string | null;
    projectId?: string | null;
    payload: Record<string, unknown>;
  },
): string {
  const orgLabel = params.organizationName || params.organizationId;
  const resourceLabel = [params.resourceType, params.resourceId].filter(Boolean).join(': ') || 'Event';
  const actor = params.actorLabel || String(params.payload.actorId || 'system');
  const metaSummary = summarizeMetadata(
    params.payload.metadata && typeof params.payload.metadata === 'object'
      ? params.payload.metadata
      : params.payload,
  );
  const title = `🛡️ Infra Vault Alert · ${params.event}`;
  const textSummary = `[Infra Vault] ${params.event} on ${orgLabel} (${resourceLabel}) by ${actor} — ${metaSummary}`;

  if (channelType === 'SLACK') {
    return JSON.stringify({
      text: textSummary,
      blocks: [
        {
          type: 'header',
          text: { type: 'plain_text', text: title, emoji: true },
        },
        {
          type: 'section',
          fields: [
            { type: 'mrkdwn', text: `*Organization:*\n${orgLabel}` },
            { type: 'mrkdwn', text: `*Actor:*\n\`${actor}\`` },
            { type: 'mrkdwn', text: `*Resource:*\n\`${resourceLabel}\`` },
            { type: 'mrkdwn', text: `*Timestamp:*\n${params.timestamp}` },
          ],
        },
        {
          type: 'context',
          elements: [{ type: 'mrkdwn', text: `*Details:* ${metaSummary}` }],
        },
      ],
    });
  }

  if (channelType === 'GOOGLE_CHAT') {
    return JSON.stringify({
      text: `*${title}*\n• *Organization:* ${orgLabel}\n• *Actor:* \`${actor}\`\n• *Resource:* \`${resourceLabel}\`\n• *Details:* ${metaSummary}\n• *Time:* ${params.timestamp}`,
    });
  }

  return JSON.stringify({
    event: params.event,
    summary: textSummary,
    timestamp: params.timestamp,
    organizationId: params.organizationId,
    organizationName: orgLabel,
    actor,
    resourceType: params.resourceType || null,
    resourceId: params.resourceId || null,
    projectId: params.projectId || null,
    data: params.payload,
  });
}

export class WebhookService {
  async createWebhook(
    tenantId: string,
    input: {
      name: string;
      url: string;
      channelType?: WebhookChannelType;
      events: string[];
      isActive?: boolean;
    },
  ) {
    if (!(await assertSafeWebhookTarget(input.url))) {
      throw new Error('Invalid or disallowed webhook URL (resolved to private/metadata IP)');
    }

    const channelType = detectChannelType(input.url, input.channelType);
    const signingSecret = `whsec_${crypto.randomBytes(24).toString('hex')}`;

    return prisma.webhookEndpoint.create({
      data: {
        tenantId,
        name: input.name.trim(),
        channelType,
        url: input.url.trim(),
        events: input.events,
        signingSecret,
        isActive: input.isActive ?? true,
      },
      select: {
        id: true,
        name: true,
        channelType: true,
        url: true,
        events: true,
        signingSecret: true,
        isActive: true,
        createdAt: true,
      },
    });
  }

  async listWebhooks(tenantId: string) {
    return prisma.webhookEndpoint.findMany({
      where: { tenantId },
      orderBy: { createdAt: 'desc' },
      select: {
        id: true,
        name: true,
        channelType: true,
        url: true,
        events: true,
        isActive: true,
        lastTriggeredAt: true,
        lastStatus: true,
        lastError: true,
        createdAt: true,
      },
    });
  }

  async updateWebhook(
    tenantId: string,
    webhookId: string,
    updates: {
      name?: string;
      url?: string;
      channelType?: WebhookChannelType;
      events?: string[];
      isActive?: boolean;
    },
  ) {
    const existing = await prisma.webhookEndpoint.findFirst({
      where: { id: webhookId, tenantId },
    });
    if (!existing) throw new Error('Webhook not found');

    if (updates.url !== undefined && !(await assertSafeWebhookTarget(updates.url))) {
      throw new Error('Invalid or disallowed webhook URL (resolved to private/metadata IP)');
    }

    const nextUrl = updates.url !== undefined ? updates.url.trim() : existing.url;
    const nextChannelType = updates.channelType
      ? updates.channelType
      : updates.url !== undefined
        ? detectChannelType(nextUrl)
        : existing.channelType;

    return prisma.webhookEndpoint.update({
      where: { id: existing.id },
      data: {
        ...(updates.name !== undefined ? { name: updates.name.trim() } : {}),
        ...(updates.url !== undefined ? { url: nextUrl } : {}),
        channelType: nextChannelType,
        ...(updates.events !== undefined ? { events: updates.events } : {}),
        ...(updates.isActive !== undefined ? { isActive: updates.isActive } : {}),
      },
      select: {
        id: true,
        name: true,
        channelType: true,
        url: true,
        events: true,
        isActive: true,
        lastTriggeredAt: true,
        lastStatus: true,
        lastError: true,
        createdAt: true,
      },
    });
  }

  async deleteWebhook(tenantId: string, webhookId: string) {
    const res = await prisma.webhookEndpoint.deleteMany({
      where: { id: webhookId, tenantId },
    });
    if (res.count === 0) throw new Error('Webhook not found');
  }

  async dispatchEvent(
    tenantId: string,
    event: string,
    payload: Record<string, unknown>,
  ): Promise<void> {
    try {
      const hooks = await prisma.webhookEndpoint.findMany({
        where: {
          tenantId,
          isActive: true,
        },
      });

      const matching = hooks.filter(
        h => h.events.includes('*') || h.events.includes(event),
      );

      if (matching.length === 0) return;

      const timestamp = new Date().toISOString();
      const [tenant, actorUser] = await Promise.all([
        prisma.tenant.findUnique({ where: { id: tenantId }, select: { name: true } }),
        typeof payload.actorId === 'string' && payload.actorType === 'USER'
          ? prisma.user.findUnique({ where: { id: payload.actorId }, select: { email: true, displayName: true } }).catch(() => null)
          : Promise.resolve(null),
      ]);

      const actorLabel = actorUser
        ? actorUser.displayName
          ? `${actorUser.displayName} (${actorUser.email})`
          : actorUser.email
        : typeof payload.actorId === 'string'
          ? `${payload.actorType || 'ACTOR'}:${payload.actorId}`
          : 'system';

      await Promise.allSettled(
        matching.map(async hook => {
          if (!(await assertSafeWebhookTarget(hook.url))) return;
          const body = buildChannelBody(hook.channelType || detectChannelType(hook.url), {
            event,
            timestamp,
            organizationId: tenantId,
            organizationName: tenant?.name,
            actorLabel,
            resourceType: typeof payload.resourceType === 'string' ? payload.resourceType : null,
            resourceId: typeof payload.resourceId === 'string' ? payload.resourceId : null,
            projectId: typeof payload.projectId === 'string' ? payload.projectId : null,
            payload,
          });
          const sig = crypto
            .createHmac('sha256', hook.signingSecret)
            .update(body)
            .digest('hex');

          try {
            const controller = new AbortController();
            const timer = setTimeout(() => controller.abort(), 5000);
            const res = await fetch(hook.url, {
              method: 'POST',
              headers: {
                'Content-Type': 'application/json',
                'X-InfraVault-Event': event,
                'X-InfraVault-Signature': `sha256=${sig}`,
              },
              body,
              redirect: 'error',
              signal: controller.signal,
            });
            clearTimeout(timer);

            const errText = !res.ok ? `HTTP ${res.status}` : null;
            await prisma.webhookEndpoint.update({
              where: { id: hook.id },
              data: { lastTriggeredAt: new Date(), lastStatus: res.status, lastError: errText },
            });
          } catch (err) {
            const msg = err instanceof Error ? err.message : 'Network error';
            logger.warn('[Webhook] Delivery failed', {
              webhookId: hook.id,
              channelType: hook.channelType,
              error: msg,
            });
            await prisma.webhookEndpoint
              .update({
                where: { id: hook.id },
                data: { lastTriggeredAt: new Date(), lastStatus: 0, lastError: msg },
              })
              .catch(() => {});
          }
        }),
      );
    } catch {
      // Never block primary API requests on webhook failure
    }
  }

  async sendTestPing(tenantId: string, webhookId: string) {
    const hook = await prisma.webhookEndpoint.findFirst({
      where: { id: webhookId, tenantId },
    });
    if (!hook) throw new Error('Webhook not found');
    if (!(await assertSafeWebhookTarget(hook.url))) throw new Error('Disallowed webhook URL');

    const tenant = await prisma.tenant.findUnique({ where: { id: tenantId }, select: { name: true } });
    const channelType = hook.channelType || detectChannelType(hook.url);
    const body = buildChannelBody(channelType, {
      event: 'PING',
      timestamp: new Date().toISOString(),
      organizationId: tenantId,
      organizationName: tenant?.name,
      actorLabel: 'Alert Connectivity Check',
      resourceType: 'WEBHOOK',
      resourceId: hook.name,
      payload: {
        message: 'Infra Vault webhook connectivity check succeeded',
        channelType,
      },
    });
    const sig = crypto
      .createHmac('sha256', hook.signingSecret)
      .update(body)
      .digest('hex');

    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      const res = await fetch(hook.url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-InfraVault-Event': 'PING',
          'X-InfraVault-Signature': `sha256=${sig}`,
        },
        body,
        redirect: 'error',
        signal: controller.signal,
      });
      clearTimeout(timer);

      const errText = !res.ok ? `HTTP ${res.status}` : null;
      await prisma.webhookEndpoint.update({
        where: { id: hook.id },
        data: { lastTriggeredAt: new Date(), lastStatus: res.status, lastError: errText },
      });

      return { status: res.status, ok: res.ok, error: errText };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Request failed';
      await prisma.webhookEndpoint.update({
        where: { id: hook.id },
        data: { lastTriggeredAt: new Date(), lastStatus: 0, lastError: msg },
      });
      return { status: 0, ok: false, error: msg };
    }
  }
}

export const webhookService = new WebhookService();
