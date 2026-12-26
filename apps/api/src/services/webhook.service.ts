import crypto from 'crypto';
import prisma from '../lib/prisma';
import { logger } from '../utils/logger';

function isAllowedWebhookUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false;
    const host = parsed.hostname.toLowerCase();
    // Block cloud metadata IP and localhost loopback SSRF targets
    if (
      host === '169.254.169.254' ||
      host === 'metadata.google.internal' ||
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '::1'
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export class WebhookService {
  async createWebhook(tenantId: string, input: { name: string; url: string; events: string[] }) {
    if (!isAllowedWebhookUrl(input.url)) {
      throw new Error('Invalid or disallowed webhook URL');
    }

    const signingSecret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
    return prisma.webhookEndpoint.create({
      data: {
        tenantId,
        name: input.name.trim(),
        url: input.url.trim(),
        events: input.events,
        signingSecret,
        isActive: true,
      },
      select: {
        id: true,
        name: true,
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
        url: true,
        events: true,
        isActive: true,
        lastTriggeredAt: true,
        lastStatus: true,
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

      const body = JSON.stringify({
        event,
        timestamp: new Date().toISOString(),
        organizationId: tenantId,
        data: payload,
      });

      await Promise.allSettled(
        matching.map(async hook => {
          if (!isAllowedWebhookUrl(hook.url)) return;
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
              signal: controller.signal,
            });
            clearTimeout(timer);

            await prisma.webhookEndpoint.update({
              where: { id: hook.id },
              data: { lastTriggeredAt: new Date(), lastStatus: res.status },
            });
          } catch (err) {
            logger.warn('[Webhook] Delivery failed', {
              webhookId: hook.id,
              error: err instanceof Error ? err.message : 'unknown',
            });
            await prisma.webhookEndpoint
              .update({
                where: { id: hook.id },
                data: { lastTriggeredAt: new Date(), lastStatus: 0 },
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
    if (!isAllowedWebhookUrl(hook.url)) throw new Error('Disallowed webhook URL');

    const body = JSON.stringify({
      event: 'PING',
      timestamp: new Date().toISOString(),
      organizationId: tenantId,
      data: { message: 'Infra Vault webhook connectivity check' },
    });
    const sig = crypto
      .createHmac('sha256', hook.signingSecret)
      .update(body)
      .digest('hex');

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
      signal: controller.signal,
    });
    clearTimeout(timer);

    await prisma.webhookEndpoint.update({
      where: { id: hook.id },
      data: { lastTriggeredAt: new Date(), lastStatus: res.status },
    });

    return { status: res.status, ok: res.ok };
  }
}

export const webhookService = new WebhookService();
