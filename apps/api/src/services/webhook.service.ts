import crypto from 'crypto';
import prisma from '../lib/prisma';
import { findActorNames } from '../utils/actor-names';
import { logger } from '../utils/logger';
import { encryptionContext, encryptionService } from './encryption';
import { systemSettingsService } from './system-settings.service';
import { postWebhook, resolveWebhookTarget, systemNetwork, WebhookNetwork, WebhookTargetError } from './webhook-transport';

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

const ENCRYPTED_PREFIX = 'enc:';

const allowsInternalTargets = (): boolean => systemSettingsService.getBoolean('ALLOW_INTERNAL_WEBHOOK_URLS');

export async function assertSafeWebhookTarget(rawUrl: string, network?: WebhookNetwork): Promise<boolean> {
  try {
    await resolveWebhookTarget(rawUrl, allowsInternalTargets(), network);
    return true;
  } catch {
    return false;
  }
}

/** Receiver URLs usually contain the key that allows posting to them, so lists show only their ends. */
export function maskWebhookUrl(rawUrl: string): string {
  try {
    const url = new URL(rawUrl);
    const secretPart = `${url.pathname}${url.search}`;
    return secretPart.length <= 1 ? rawUrl : `${url.origin}/••••${secretPart.slice(-4)}`;
  } catch {
    return '••••';
  }
}

function sealSigningSecret(tenantId: string, webhookId: string, secret: string): string {
  return (
    ENCRYPTED_PREFIX +
    JSON.stringify(encryptionService.encrypt(secret, encryptionContext.webhookSigning(tenantId, webhookId)))
  );
}

function openSigningSecret(hook: { id: string; tenantId: string; signingSecret: string }): string {
  // Webhooks from earlier versions keep a plain value until "crypto:upgrade" has run
  if (!hook.signingSecret.startsWith(ENCRYPTED_PREFIX)) return hook.signingSecret;
  const result = encryptionService.decrypt(
    JSON.parse(hook.signingSecret.slice(ENCRYPTED_PREFIX.length)),
    encryptionContext.webhookSigning(hook.tenantId, hook.id),
  );
  if (!result.keyValid) throw new WebhookTargetError('The signing secret cannot be decrypted');
  return result.decryptedData;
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
    upper.includes('EXPORT') ||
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

/** Providers refuse messages that are too long, and then nobody would get the alert. */
const shortenText = (text: string, length: number): string =>
  text.length > length ? `${text.slice(0, length - 1).replace(/[\uD800-\uDBFF]$/, '')}…` : text;

function summarizeMetadata(metadata: unknown): string {
  if (!metadata || typeof metadata !== 'object') return '—';
  const entries = Object.entries(metadata as Record<string, unknown>)
    .filter(([, v]) => v !== undefined && v !== null && v !== '')
    .slice(0, 8)
    .map(([k, v]) => {
      const valStr = Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : String(v);
      return `${k}: ${shortenText(valStr, 240)}`;
    });
  return entries.length > 0 ? shortenText(entries.join(' · '), 1000) : '—';
}

const CHAT_CHANNELS = new Set(['SLACK', 'GOOGLE_CHAT', 'DISCORD', 'MICROSOFT_TEAMS', 'MATTERMOST']);

/**
 * Names, reasons and file names are written by users. In a chat message they could become a link
 * with a false label, or call everybody in the channel, and all of it would seem to come from us.
 */
const asPlainText = (text: string): string =>
  text
    .replace(/[\p{Cc}\p{Zl}\p{Zp}\u202A-\u202E\u2066-\u2069]+/gu, ' ')
    .replace(/</g, '‹')
    .replace(/>/g, '›')
    .replace(/\](?=[([])/g, '] ')
    .replace(/@(?=(?:everyone|channel|here|all)\b)/gi, '@\u200B');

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
  const show = (text: string) => shortenText(CHAT_CHANNELS.has(channelType) ? asPlainText(text) : text, 250);
  const orgLabel = show(params.organizationName || params.organizationId);
  const resourceLabel = show([params.resourceType, params.resourceId].filter(Boolean).join(': ') || 'Event');
  const actor = show(params.actorLabel || String(params.payload.actorId || 'system'));
  const summary = summarizeMetadata(
    params.payload.metadata && typeof params.payload.metadata === 'object'
      ? params.payload.metadata
      : params.payload,
  );
  const metaSummary = CHAT_CHANNELS.has(channelType) ? asPlainText(summary) : summary;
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
        allowed_mentions: { parse: [] },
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
  constructor(private readonly network: WebhookNetwork = systemNetwork) {}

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
    await resolveWebhookTarget(input.url, allowsInternalTargets(), this.network);

    const channelType = detectChannelType(input.url, input.channelType);
    const signingSecret = `whsec_${crypto.randomBytes(24).toString('hex')}`;

    const id = crypto.randomUUID();

    const created = await prisma.webhookEndpoint.create({
      data: {
        id,
        tenantId,
        name: input.name.trim(),
        channelType,
        url: input.url.trim(),
        events: input.events,
        signingSecret: sealSigningSecret(tenantId, id, signingSecret),
        isActive: input.isActive ?? true,
      },
      select: {
        id: true,
        name: true,
        channelType: true,
        url: true,
        events: true,
        isActive: true,
        createdAt: true,
      },
    });
    // The only time the signing secret is shown
    return { ...created, url: maskWebhookUrl(created.url), signingSecret };
  }

  async listWebhooks(tenantId: string) {
    const hooks = await prisma.webhookEndpoint.findMany({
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
    return hooks.map(hook => ({ ...hook, url: maskWebhookUrl(hook.url) }));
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

    // A form that was not touched sends the masked address back
    const newUrl = updates.url?.trim() === maskWebhookUrl(existing.url) ? undefined : updates.url?.trim();
    if (newUrl !== undefined) {
      await resolveWebhookTarget(newUrl, allowsInternalTargets(), this.network);
    }

    const nextUrl = newUrl ?? existing.url;
    const nextChannelType = updates.channelType
      ? updates.channelType
      : newUrl !== undefined
        ? detectChannelType(nextUrl)
        : existing.channelType;

    const updated = await prisma.webhookEndpoint.update({
      where: { id: existing.id },
      data: {
        ...(updates.name !== undefined ? { name: updates.name.trim() } : {}),
        ...(newUrl !== undefined ? { url: newUrl } : {}),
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
    return { ...updated, url: maskWebhookUrl(updated.url) };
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

      const actor = {
        tenantId,
        actorId: typeof payload.actorId === 'string' ? payload.actorId : null,
        actorType: String(payload.actorType || 'ACTOR'),
      };
      const actorLabel = actorUser
        ? actorUser.displayName
          ? `${actorUser.displayName} (${actorUser.email})`
          : actorUser.email
        : ((await findActorNames([actor]))(actor) ?? (actor.actorId ? `${actor.actorType}:${actor.actorId}` : 'system'));

      await Promise.allSettled(
        matching.map(async hook => {
          await this.deliver(hook, event, {
            timestamp,
            organizationName: tenant?.name,
            actorLabel,
            resourceType: typeof payload.resourceType === 'string' ? payload.resourceType : null,
            resourceId: typeof payload.resourceId === 'string' ? payload.resourceId : null,
            projectId: typeof payload.projectId === 'string' ? payload.projectId : null,
            payload,
          });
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

    const tenant = await prisma.tenant.findUnique({ where: { id: tenantId }, select: { name: true } });
    const channelType = hook.channelType || detectChannelType(hook.url);
    const result = await this.deliver(hook, 'PING', {
      timestamp: new Date().toISOString(),
      organizationName: tenant?.name,
      actorLabel: 'Alert Connectivity Check',
      resourceType: 'WEBHOOK',
      resourceId: hook.name,
      payload: {
        message: 'Infra Vault webhook connectivity check succeeded',
        channelType,
      },
    });
    return { ...result, name: hook.name, channelType };
  }

  /** The one way out for test and real deliveries. Never throws; the outcome is stored on the webhook. */
  private async deliver(
    hook: { id: string; tenantId: string; url: string; channelType: string; signingSecret: string },
    event: string,
    params: Omit<Parameters<typeof buildChannelDispatch>[2], 'event' | 'organizationId'>,
  ): Promise<{ status: number; ok: boolean; error: string | null }> {
    const channelType = hook.channelType || detectChannelType(hook.url);
    let status = 0;
    let error: string | null = null;
    try {
      const { targetUrl, body, extraHeaders } = buildChannelDispatch(channelType, hook.url, {
        ...params,
        event,
        organizationId: hook.tenantId,
      });
      const signature = crypto.createHmac('sha256', openSigningSecret(hook)).update(body).digest('hex');
      const response = await postWebhook(
        targetUrl,
        {
          allowInternal: allowsInternalTargets(),
          body,
          headers: {
            'Content-Type': 'application/json',
            'User-Agent': 'InfraVault-Webhook',
            'X-InfraVault-Event': event,
            'X-InfraVault-Channel': channelType,
            'X-InfraVault-Signature': `sha256=${signature}`,
            ...extraHeaders,
          },
        },
        this.network,
      );
      status = response.status;
      if (status < 200 || status > 299) error = `HTTP ${status}`;
    } catch (err) {
      // Network errors can contain addresses, so only their code is kept
      error =
        err instanceof WebhookTargetError ? err.message : (err as NodeJS.ErrnoException)?.code || 'Request failed';
      logger.warn('[Webhook] Delivery failed', { webhookId: hook.id, channelType, error });
    }
    await prisma.webhookEndpoint
      .update({
        where: { id: hook.id },
        data: { lastTriggeredAt: new Date(), lastStatus: status, lastError: error },
      })
      .catch(() => undefined);
    return { status, ok: error === null, error };
  }
}

export const webhookService = new WebhookService();
