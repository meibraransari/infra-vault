import assert from 'node:assert/strict';
import { beforeEach, test } from 'node:test';
import {
  bearerFor,
  clearToken,
  configureRenewal,
  heldToken,
  needsRenewal,
  renewAccessToken,
  replaceToken,
  startToken,
} from './session-token.ts';

let serial = 0;

function accessToken({ sub = 'user-1', tenantId = 'org-1', lifetime = 900 } = {}): string {
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
  serial += 1;
  return `${encode({ alg: 'HS256' })}.${encode({ sub, tenantId, iat: 1000, exp: 1000 + lifetime })}.signature${serial}`;
}

const answer = (status: number, body: unknown = {}) => new Response(JSON.stringify(body), { status });

beforeEach(() => clearToken());

test('a renewal replaces the token that is sent, not the one the pages know', async () => {
  const first = accessToken();
  const second = accessToken();
  startToken(first);
  configureRenewal(async () => answer(200, { accessToken: second }));

  assert.equal(await renewAccessToken(), 'renewed');
  assert.equal(heldToken(), first);
  assert.equal(bearerFor(first), second);
});

test('simultaneous callers share one renewal, which names the organization of this tab', async () => {
  startToken(accessToken({ tenantId: 'org-7' }));
  const asked: Array<string | undefined> = [];
  configureRenewal(async tenantId => {
    asked.push(tenantId);
    return answer(200, { accessToken: accessToken({ tenantId: 'org-7' }) });
  });

  const results = await Promise.all([renewAccessToken(), renewAccessToken(), renewAccessToken()]);
  assert.deepEqual(results, ['renewed', 'renewed', 'renewed']);
  assert.deepEqual(asked, ['org-7']);
});

test('a session of another user or organization is never continued silently', async () => {
  for (const other of [{ sub: 'user-2' }, { tenantId: 'org-2' }]) {
    const mine = accessToken();
    const theirs = accessToken(other);
    startToken(mine);
    configureRenewal(async () => answer(200, { accessToken: theirs }));

    assert.equal(await renewAccessToken(), 'changed');
    assert.equal(heldToken(), theirs);
    assert.equal(bearerFor(mine), mine);
  }
});

test('a renewal overtaken by another tab is tried again', async () => {
  startToken(accessToken());
  const answers = [answer(409), answer(200, { accessToken: accessToken() })];
  configureRenewal(async () => answers.shift()!);
  assert.equal(await renewAccessToken(), 'renewed');
});

test('only a refusal by the server counts as signed out', async () => {
  const outcomes: Array<[() => Promise<Response>, string]> = [
    [async () => answer(401), 'signed-out'],
    [async () => answer(429), 'unavailable'],
    [async () => answer(503), 'unavailable'],
    [async () => Promise.reject(new TypeError('Failed to fetch')), 'unavailable'],
  ];
  for (const [send, expected] of outcomes) {
    startToken(accessToken());
    configureRenewal(send);
    assert.equal(await renewAccessToken(), expected);
  }
});

test('signing out while a renewal is under way stays signed out', async () => {
  startToken(accessToken());
  configureRenewal(async () => {
    clearToken();
    return answer(200, { accessToken: accessToken() });
  });
  assert.equal(await renewAccessToken(), 'unavailable');
  assert.equal(heldToken(), null);
});

test('a token is renewed shortly before it runs out', context => {
  context.mock.timers.enable({ apis: ['Date'] });
  const token = accessToken({ lifetime: 900 });
  startToken(token);
  assert.equal(needsRenewal(token), false);
  context.mock.timers.tick(869_000);
  assert.equal(needsRenewal(token), false);
  context.mock.timers.tick(1_000);
  assert.equal(needsRenewal(token), true);

  replaceToken(accessToken({ lifetime: 900 }));
  assert.equal(heldToken(), token);
  assert.equal(needsRenewal(token), false);
});

test('an unreadable token is refused', () => {
  assert.throws(() => startToken('not-a-token'));
  assert.equal(heldToken(), null);
});
