import assert from 'node:assert/strict';
import test from 'node:test';
import { listShareLevels, mayGiveShares, mayShareWholeProject } from './share-rights.ts';

const ALL = { canShare: true, canReveal: true, canEdit: true, allowedEnvironments: [] };

test('shares are offered only by those who may open the credentials themselves', () => {
  assert.equal(mayGiveShares(ALL), true);
  assert.equal(mayGiveShares({ ...ALL, canReveal: false }), false);
  assert.equal(mayGiveShares({ ...ALL, canShare: false }), false);
  assert.equal(mayGiveShares(null), false);
});

test('a whole project is offered only without a limit to some environments', () => {
  assert.equal(mayShareWholeProject(ALL), true);
  assert.equal(mayShareWholeProject({ ...ALL, allowedEnvironments: ['dev'] }), false);
  assert.equal(mayShareWholeProject({ ...ALL, canReveal: false }), false);
});

test('writing is offered only by those who may write', () => {
  assert.deepEqual(listShareLevels(true).map(({ value }) => value), ['READ', 'WRITE']);
  assert.deepEqual(listShareLevels(false).map(({ value }) => value), ['READ']);
  assert.deepEqual(listShareLevels().map(({ value }) => value), ['READ']);
});
