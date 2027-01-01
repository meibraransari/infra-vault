import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import test from 'node:test';
import { buildConnectionCommand, shellArgument } from './connection-command.ts';

const LOGIN = { host: 'db.internal', port: 5433, username: 'app', password: 'p@ss/w:rd#1%', database: 'shop' };
const TYPES = ['POSTGRES', 'MYSQL', 'REDIS', 'SSH_KEY'];
const commandFor = (type: string, change: Record<string, unknown> = {}) => buildConnectionCommand(type, { ...LOGIN, ...change })?.command ?? null;

test('a normal connection gives a command that works, also with special characters in the password', () => {
  assert.deepEqual(TYPES.map(type => commandFor(type)), [
    'psql "postgresql://app:p%40ss%2Fw%3Ard%231%25@db.internal:5433/shop"',
    "mysql -h db.internal -P 5433 -u 'app' -p'p@ss/w:rd#1%' -D 'shop'",
    "redis-cli -h db.internal -p 5433 --user 'app' -a 'p@ss/w:rd#1%'",
    'ssh app@db.internal -p 5433',
  ]);
  assert.equal(commandFor('SSH_KEY', { port: '' }), 'ssh app@db.internal');
  assert.equal(commandFor('POSTGRES', { host: 'fd00::12', password: '' }), 'psql "postgresql://app@[fd00::12]:5433/shop"');
  assert.equal(buildConnectionCommand('POSTGRES', null), null);
  assert.equal(commandFor('OAUTH'), null);
});

const ATTACKS = ["x'; echo HACKED; '", 'x"; echo HACKED; "', '$(echo HACKED)', '`echo HACKED`', 'x\necho HACKED\n', '\u0003echo HACKED\n',
  'x\u2019; echo HACKED; \u2019', 'x; echo HACKED', 'x & echo HACKED', '-oProxyCommand=echo HACKED', '--help', '!!', '$HOME', 'x\u001b[201~echo HACKED'];

test('no field can get another command into the terminal', () => {
  for (const type of TYPES) {
    for (const attack of ATTACKS) {
      for (const name of Object.keys(LOGIN)) {
        const command = commandFor(type, { [name]: attack });
        if (command === null) continue;
        assert.doesNotMatch(command, /[\p{Cc}\u2018-\u201b]/u);
        // What is left outside the quoted texts has nothing a shell would act on
        assert.match(command.replace(/'[^']*'|"[\w:/@%.~[\]-]*"/g, 'Q'), /^[\w .@:-]+$/, `${type} ${name}: ${command}`);
        assert.doesNotMatch(command, / -(oProxy|-help)/);
      }
    }
  }
});

test('a shell passes the values on unchanged', { skip: process.platform === 'win32' }, () => {
  const show = (command: string) => execFileSync('sh', ['-c', `mysql() { printf '%s\\n' "$@"; }; ${command}`], { encoding: 'utf8' });
  const password = 'a b$HOME`x`"!\\&|;<>*?';
  assert.ok(show(commandFor('MYSQL', { password }) ?? '').includes(`-p${password}\n`));
  for (const text of ['server 9/db', "it's", '--watch', 'plain/name']) {
    assert.equal(show(`mysql ${shellArgument(text)}`), `${text}\n`);
  }
});
