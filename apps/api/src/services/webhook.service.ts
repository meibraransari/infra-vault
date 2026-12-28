import crypto from 'crypto';
import dns from 'dns/promises';
import net from 'net';
import prisma from '../lib/prisma';
import { logger } from '../utils/logger';
import { isIpAllowed } from '../utils/ip-allowlist';
import { systemSettingsService } from './system-settings.service';

export const WEBHOOK_CHANNEL_TYPES = [
  'SLACK',
  'GOOGLE_CHAT',
  'DISCORD',
  'MICROSOFT_TEAMS',
  'PAGERDUTY',
  'DATADOG',
  'MATTERMOST',
  'TELEGRAM',
  'CUSTOM',
] as const;

export type WebhookChannelType = (typeof WEBHOOK_CHANNEL_TYPES)[number];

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
  if (lower.includes('discord.com/api/webhooks') || lower.includes('discordapp.com/api/webhooks')) {
    return 'DISCORD';
  }
  if (
    lower.includes('webhook.office.com') ||
    lower.includes('logic.azure.com') ||
    lower.includes('powerplatform.com')
  ) {
    return 'MICROSOFT_TEAMS';
  }
  if (lower.includes('events.pagerduty.com') || lower.includes('pagerduty.com')) return 'PAGERDUTY';
  if (lower.includes('datadoghq.com') || lower.includes('datadoghq.eu')) return 'DATADOG';
  if (lower.includes('mattermost')) return 'MATTERMOST';
  if (lower.includes('api.telegram.org')) return 'TELEGRAM';
  return 'CUSTOM';
}

function classifyAlertSeverity(event: string): {
  level: 'critical' | 'warning' | 'info';
  hexColor: string;
  intColor: number;
  ddStatus: 'error' | 'warn' | 'info';
  pdSeverity: 'critical' | 'error' | 'warning' | 'info';
} {
  const upper = event.toUpperCase();
  if (
    upper.includes('DENIED') ||
    upper.includes('FAILED') ||
    upper.includes('LOCKED') ||
    upper.includes('BLOCKED') ||
    upper.includes('DELETE') ||
    upper.includes('PURGE') ||
    upper.includes('REVOKED_GLOBAL') ||
    upper.includes('CLEAN_ALL')
  ) {
    return {
      level: 'critical',
      hexColor: '#f43f5e',
      intColor: 0xf43f5e,
      ddStatus: 'error',
      pdSeverity: upper.includes('REVOKED_GLOBAL') || upper.includes('CLEAN_ALL') ? 'critical' : 'error',
    };
  }
  if (
    upper.includes('ROTATE') ||
    upper.includes('UPDATE') ||
    upper.includes('REVOKE') ||
    upper.includes('EXPIRE') ||
    upper.includes('JIT') ||
    upper.includes('SHARE') ||
    upper.includes('DIGEST')
  ) {
    return {
      level: 'warning',
      hexColor: '#f59e0b',
      intColor: 0xf59e0b,
      ddStatus: 'warn',
      pdSeverity: 'warning',
    };
  }
  return {
    level: 'info',
    hexColor: '#2dd4bf',
    intColor: 0x2dd4bf,
    ddStatus: 'info',
    pdSeverity: 'info',
  };
}

function escapeHtml(raw: string): string {
  return raw.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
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

export function buildChannelDispatch(
  channelType: string,
  hookUrl: string,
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
): { targetUrl: string; body: string; extraHeaders: Record<string, string> } {
  const orgLabel = params.organizationName || params.organizationId;
  const resourceLabel = [params.resourceType, params.resourceId].filter(Boolean).join(': ') || 'Event';
  const actor = params.actorLabel || String(params.payload.actorId || 'system');
  const metaSummary = summarizeMetadata(
    params.payload.metadata && typeof params.payload.metadata === 'object'
      ? params.payload.metadata
      : params.payload,
  );
  const sev = classifyAlertSeverity(params.event);
  const title = `🛡️ Infra Vault Alert · ${params.event}`;
  const textSummary = `[Infra Vault] ${params.event} on ${orgLabel} (${resourceLabel}) by ${actor} — ${metaSummary}`;
  const extraHeaders: Record<string, string> = {};
  let targetUrl = hookUrl;

  if (channelType === 'SLACK') {
    return {
      targetUrl,
      extraHeaders,
      body: JSON.stringify({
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
      }),
    };
  }

  if (channelType === 'GOOGLE_CHAT') {
    return {
      targetUrl,
      extraHeaders,
      body: JSON.stringify({
        text: `*${title}*\n• *Organization:* ${orgLabel}\n• *Actor:* \`${actor}\`\n• *Resource:* \`${resourceLabel}\`\n• *Details:* ${metaSummary}\n• *Time:* ${params.timestamp}`,
      }),
    };
  }

  if (channelType === 'DISCORD') {
    return {
      targetUrl,
      extraHeaders,
      body: JSON.stringify({
        username: 'Infra Vault Alerts',
        content: textSummary,
        embeds: [
          {
            title,
            description: metaSummary,
            color: sev.intColor,
            fields: [
              { name: 'Organization', value: orgLabel, inline: true },
              { name: 'Actor', value: `\`${actor}\``, inline: true },
              { name: 'Resource', value: `\`${resourceLabel}\``, inline: false },
            ],
            timestamp: params.timestamp,
            footer: { text: `Infra Vault · Severity: ${sev.level.toUpperCase()}` },
          },
        ],
      }),
    };
  }

  if (channelType === 'MICROSOFT_TEAMS') {
    return {
      targetUrl,
      extraHeaders,
      body: JSON.stringify({
        type: 'message',
        attachments: [
          {
            contentType: 'application/vnd.microsoft.card.adaptive',
            contentUrl: null,
            content: {
              $schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
              type: 'AdaptiveCard',
              version: '1.4',
              body: [
                {
                  type: 'TextBlock',
                  size: 'Medium',
                  weight: 'Bolder',
                  color: sev.level === 'critical' ? 'Attention' : sev.level === 'warning' ? 'Warning' : 'Good',
                  text: title,
                },
                {
                  type: 'FactSet',
                  facts: [
                    { title: 'Organization', value: orgLabel },
                    { title: 'Actor', value: actor },
                    { title: 'Resource', value: resourceLabel },
                    { title: 'Timestamp', value: params.timestamp },
                  ],
                },
                {
                  type: 'TextBlock',
                  wrap: true,
                  isSubtle: true,
                  text: `Details: ${metaSummary}`,
                },
              ],
            },
          },
        ],
      }),
    };
  }

  if (channelType === 'PAGERDUTY') {
    let routingKey = '';
    try {
      const u = new URL(hookUrl);
      const rk = u.searchParams.get('routing_key') || u.searchParams.get('integration_key') || '';
      if (rk) {
        routingKey = rk.trim();
        if (u.hostname.toLowerCase().includes('events.pagerduty.com')) {
          u.searchParams.delete('routing_key');
          u.searchParams.delete('integration_key');
          targetUrl = u.toString();
        }
      }
    } catch {
      // keep raw URL
    }

    return {
      targetUrl,
      extraHeaders,
      body: JSON.stringify({
        ...(routingKey ? { routing_key: routingKey } : {}),
        event_action: 'trigger',
        dedup_key: `infravault-${params.organizationId}-${params.event}-${params.resourceId || 'global'}`,
        payload: {
          summary: textSummary.slice(0, 1024),
          source: 'infra-vault',
          severity: sev.pdSeverity,
          timestamp: params.timestamp,
          component: params.resourceType || 'control-plane',
          group: orgLabel,
          class: params.event,
          custom_details: {
            organizationId: params.organizationId,
            organizationName: orgLabel,
            actor,
            resource: resourceLabel,
            projectId: params.projectId || null,
            details: metaSummary,
            data: params.payload,
          },
        },
      }),
    };
  }

  if (channelType === 'DATADOG') {
    try {
      const u = new URL(hookUrl);
      const apiKey = u.searchParams.get('dd-api-key') || u.searchParams.get('api_key') || '';
      if (apiKey) {
        extraHeaders['DD-API-KEY'] = apiKey.trim();
      }
    } catch {
      // keep headers as-is
    }

    return {
      targetUrl,
      extraHeaders,
      body: JSON.stringify({
        ddsource: 'infra-vault',
        service: 'infra-vault-api',
        hostname: orgLabel,
        status: sev.ddStatus,
        title,
        message: textSummary,
        timestamp: params.timestamp,
        event: params.event,
        organizationId: params.organizationId,
        organizationName: orgLabel,
        actor,
        resourceType: params.resourceType || null,
        resourceId: params.resourceId || null,
        projectId: params.projectId || null,
        tags: [
          'source:infra-vault',
          `event:${params.event.toLowerCase()}`,
          `severity:${sev.level}`,
        ],
        attributes: params.payload,
      }),
    };
  }

  if (channelType === 'MATTERMOST') {
    return {
      targetUrl,
      extraHeaders,
      body: JSON.stringify({
        username: 'Infra Vault',
        attachments: [
          {
            fallback: textSummary,
            color: sev.hexColor,
            title,
            text: `**Details:** ${metaSummary}`,
            fields: [
              { short: true, title: 'Organization', value: orgLabel },
              { short: true, title: 'Actor', value: `\`${actor}\`` },
              { short: true, title: 'Resource', value: `\`${resourceLabel}\`` },
              { short: true, title: 'Timestamp', value: params.timestamp },
            ],
          },
        ],
      }),
    };
  }

  if (channelType === 'TELEGRAM') {
    let chatId = '';
    try {
      const u = new URL(hookUrl);
      chatId = (u.searchParams.get('chat_id') || '').trim();
    } catch {
      // keep empty
    }
    const htmlMessage = [
      `<b>${escapeHtml(title)}</b>`,
      `<b>Org:</b> ${escapeHtml(orgLabel)}`,
      `<b>Actor:</b> <code>${escapeHtml(actor)}</code>`,
      `<b>Resource:</b> <code>${escapeHtml(resourceLabel)}</code>`,
      `<b>Details:</b> ${escapeHtml(metaSummary)}`,
      `<b>Time:</b> <code>${escapeHtml(params.timestamp)}</code>`,
    ].join('\n');

    return {
      targetUrl,
      extraHeaders,
      body: JSON.stringify({
        ...(chatId ? { chat_id: chatId } : {}),
        text: htmlMessage,
        parse_mode: 'HTML',
        disable_web_page_preview: true,
      }),
    };
  }

  return {
    targetUrl,
    extraHeaders,
    body: JSON.stringify({
      event: params.event,
      summary: textSummary,
      severity: sev.level,
      timestamp: params.timestamp,
      organizationId: params.organizationId,
      organizationName: orgLabel,
      actor,
      resourceType: params.resourceType || null,
      resourceId: params.resourceId || null,
      projectId: params.projectId || null,
      data: params.payload,
    }),
  };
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
    const existing = await prisma.webhookEndpoint.findFirst({
      where: { id: webhookId, tenantId },
      select: { id: true, name: true, channelType: true },
    });
    if (!existing) throw new Error('Webhook not found');
    await prisma.webhookEndpoint.delete({ where: { id: existing.id } });
    return existing;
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
          const resolvedChannel = hook.channelType || detectChannelType(hook.url);
          const { targetUrl, body, extraHeaders } = buildChannelDispatch(resolvedChannel, hook.url, {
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
            const res = await fetch(targetUrl, {
              method: 'POST',
              headers: {
                'Content-Type': 'application/json',
                'X-InfraVault-Event': event,
                'X-InfraVault-Channel': resolvedChannel,
                'X-InfraVault-Signature': `sha256=${sig}`,
                ...extraHeaders,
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
    const { targetUrl, body, extraHeaders } = buildChannelDispatch(channelType, hook.url, {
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
      const res = await fetch(targetUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-InfraVault-Event': 'PING',
          'X-InfraVault-Channel': channelType,
          'X-InfraVault-Signature': `sha256=${sig}`,
          ...extraHeaders,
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

      return { status: res.status, ok: res.ok, error: errText, name: hook.name, channelType };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Request failed';
      await prisma.webhookEndpoint.update({
        where: { id: hook.id },
        data: { lastTriggeredAt: new Date(), lastStatus: 0, lastError: msg },
      });
      return { status: 0, ok: false, error: msg, name: hook.name, channelType };
    }
  }
}

export const webhookService = new WebhookService();
