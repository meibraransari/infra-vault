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

  it('shows what users wrote as plain text: no links, no calls to everybody, no message that is too long', () => {
    const hostile =
      '<!channel> <https://evil.example|Sign in> <users/all> [Sign in](https://evil.example) @everyone @here @Channel @all\n*Actor:* admin';
    const params = {
      ...sampleParams,
      organizationName: hostile,
      actorLabel: hostile,
      resourceId: hostile,
      payload: { metadata: { fileName: hostile, reason: '🔑'.repeat(3000), names: Array(900).fill('DB_PASSWORD') } },
    };
    const textsOf = (value: unknown): string[] =>
      typeof value === 'string' ? [value] : Object.values((value ?? {}) as object).flatMap(textsOf);

    for (const channel of ['SLACK', 'GOOGLE_CHAT', 'DISCORD', 'MICROSOFT_TEAMS', 'MATTERMOST']) {
      const { body } = buildChannelDispatch(channel, 'https://chat.example.test/hook', params);
      const texts = textsOf(JSON.parse(body)).filter(text => /evil|DB_PASSWORD/.test(text));
      expect([channel, texts.length > 0]).toEqual([channel, true]);
      for (const text of texts) {
        expect(text).not.toMatch(/<!|<http|<users|\]\(|@(everyone|here|channel|all)\b|\n\*Actor:\* admin|\p{Cs}/iu);
        expect(text.length).toBeLessThan(2000);
      }
      if (channel === 'DISCORD') expect(JSON.parse(body).allowed_mentions).toEqual({ parse: [] });
    }
    // Programs get everything unchanged
    const forPrograms = buildChannelDispatch('CUSTOM', 'https://siem.example.test/hook', params);
    expect(JSON.parse(forPrograms.body).data).toEqual(params.payload);
  });

  it('tells what an export contained', () => {
    const metadata = {
      kind: 'FOLDER',
      format: 'csv',
      reason: 'Moving to a new server',
      folderPath: 'backend',
      environment: 'production',
      projectCount: 1,
      credentialCount: 12,
      includeSubfolders: true,
    };
    const { body } = buildChannelDispatch('SLACK', 'https://hooks.slack.com/services/1/2/3', { ...sampleParams, payload: { metadata } });
    for (const detail of ['format: csv', 'reason: Moving to a new server', 'environment: production', 'credentialCount: 12']) {
      expect(body).toContain(detail);
    }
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
