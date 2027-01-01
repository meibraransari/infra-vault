import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { imagesInCompose, imagesInDockerfile, imagesInRelease, isPinned } from '../check-images.mjs';

const digest = `sha256:${'a'.repeat(64)}`;

test('only name:tag@digest counts as pinned', () => {
  assert.ok(isPinned(`node:24-alpine@${digest}`));
  assert.ok(isPinned(`registry.example.com:5000/team/app:1.0@${digest}`));
  for (const image of ['node:24-alpine', 'node', `node@${digest}`, 'node:24@sha256:abc', '(not set)']) {
    assert.ok(!isPinned(image), image);
  }
});

test('finds the images of a Dockerfile, not its own stages', () => {
  const text = 'FROM node:24 AS base\nFROM base AS build\nCOPY --from=build /a /b\nFROM --platform=linux/amd64 alpine:3\nCOPY --from=busybox:1 /c /d';
  assert.deepEqual(imagesInDockerfile(text), ['node:24', 'alpine:3', 'busybox:1']);
});

test('finds the images of a compose file and of a release', () => {
  assert.deepEqual(imagesInCompose("services:\n  a:\n    image: 'redis:8'\n  b:\n    image: ${API_IMAGE:-me/api:latest}\n"), ['redis:8']);
  assert.deepEqual(imagesInRelease(`API_IMAGE=me/api:1@${digest}\n`), [
    { name: 'API_IMAGE', image: `me/api:1@${digest}` },
    { name: 'WEB_IMAGE', image: '(not set)' },
    { name: 'TRAEFIK_IMAGE', image: '(not set)' },
  ]);
});

test('this repository uses pinned images only', () => {
  const script = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'check-images.mjs');
  const inventory = JSON.parse(execFileSync(process.execPath, [script], { encoding: 'utf8' }));
  assert.equal(inventory.length, 6);
});
