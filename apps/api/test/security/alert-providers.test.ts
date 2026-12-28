import { describe, it, expect } from 'vitest';
import {
  WEBHOOK_CHANNEL_TYPES,
  buildChannelDispatch,
  detectChannelType,
} from '../../src/services/webhook.service';
import { webhookChannelTypeSchema } from '../../src/schemas/common-schema';

describe('Alerts: Multi-Provider Webhook Formatting & Auto-Detection', () => {
  const sampleParams = {
    event: 'LOGIN_FAILED',
    timestamp: '2026-12-28T03:00:00.000Z',
    organizationId: 'org-1',
    organizationName: 'Acme FinTech',
    actorLabel: 'admin@acme.local',
    resourceType: 'AUTH',
    resourceId: 'user-1',
    projectId: null,
    payload: {
      metadata: { ipAddress: '192.168.1.50', reason: 'Invalid TOTP code' },
    },
  };

  it('validates all 9 alert provider channel types in Zod schema and exports', () => {
    expect(WEBHOOK_CHANNEL_TYPES).toEqual([
      'SLACK',
      'GOOGLE_CHAT',
      'DISCORD',
      'MICROSOFT_TEAMS',
      'PAGERDUTY',
      'DATADOG',
      'MATTERMOST',
      'TELEGRAM',
      'CUSTOM',
    ]);
    for (const ch of WEBHOOK_CHANNEL_TYPES) {
      expect(webhookChannelTypeSchema.safeParse(ch).success).toBe(true);
    }
  });

  it('auto-detects provider types from webhook endpoint URLs', () => {
    expect(detectChannelType('https://hooks.slack.com/services/T1/B1/X1')).toBe('SLACK');
    expect(detectChannelType('https://chat.googleapis.com/v1/spaces/1/messages?key=a')).toBe('GOOGLE_CHAT');
    expect(detectChannelType('https://discord.com/api/webhooks/123/abc')).toBe('DISCORD');
    expect(detectChannelType('https://acme.webhook.office.com/webhookb2/xyz')).toBe('MICROSOFT_TEAMS');
    expect(detectChannelType('https://events.pagerduty.com/v2/enqueue?routing_key=rk123')).toBe('PAGERDUTY');
    expect(detectChannelType('https://http-intake.logs.datadoghq.com/api/v2/logs?dd-api-key=dd123')).toBe('DATADOG');
    expect(detectChannelType('https://mattermost.acme.com/hooks/mm123')).toBe('MATTERMOST');
    expect(detectChannelType('https://api.telegram.org/bot123:abc/sendMessage?chat_id=-10099')).toBe('TELEGRAM');
    expect(detectChannelType('https://siem.company.com/hooks/infra-vault')).toBe('CUSTOM');
  });

  it('formats native payloads and headers for Discord, Teams, PagerDuty, Datadog, Mattermost, and Telegram', () => {
    const discord = buildChannelDispatch('DISCORD', 'https://discord.com/api/webhooks/1/2', sampleParams);
    const discordBody = JSON.parse(discord.body);
    expect(discordBody.embeds[0].title).toContain('LOGIN_FAILED');
    expect(discordBody.embeds[0].color).toBe(0xf43f5e);

    const teams = buildChannelDispatch('MICROSOFT_TEAMS', 'https://acme.webhook.office.com/webhookb2/1', sampleParams);
    const teamsBody = JSON.parse(teams.body);
    expect(teamsBody.type).toBe('message');
    expect(teamsBody.attachments[0].content.type).toBe('AdaptiveCard');
    expect(teamsBody.attachments[0].content.version).toBe('1.4');

    const pd = buildChannelDispatch(
      'PAGERDUTY',
      'https://events.pagerduty.com/v2/enqueue?routing_key=pd_secret_key',
      sampleParams,
    );
    const pdBody = JSON.parse(pd.body);
    expect(pd.targetUrl).toBe('https://events.pagerduty.com/v2/enqueue');
    expect(pdBody.routing_key).toBe('pd_secret_key');
    expect(pdBody.event_action).toBe('trigger');
    expect(pdBody.payload.severity).toBe('error');

    const dd = buildChannelDispatch(
      'DATADOG',
      'https://http-intake.logs.datadoghq.com/api/v2/logs?dd-api-key=dd_secret_key',
      sampleParams,
    );
    const ddBody = JSON.parse(dd.body);
    expect(dd.extraHeaders['DD-API-KEY']).toBe('dd_secret_key');
    expect(ddBody.ddsource).toBe('infra-vault');
    expect(ddBody.status).toBe('error');

    const mm = buildChannelDispatch('MATTERMOST', 'https://mattermost.acme.com/hooks/123', sampleParams);
    const mmBody = JSON.parse(mm.body);
    expect(mmBody.attachments[0].color).toBe('#f43f5e');
    expect(mmBody.attachments[0].fields.length).toBeGreaterThanOrEqual(4);

    const tg = buildChannelDispatch(
      'TELEGRAM',
      'https://api.telegram.org/bot123:abc/sendMessage?chat_id=-1009988',
      sampleParams,
    );
    const tgBody = JSON.parse(tg.body);
    expect(tgBody.chat_id).toBe('-1009988');
    expect(tgBody.parse_mode).toBe('HTML');
    expect(tgBody.text).toContain('<b>');
  });
});
