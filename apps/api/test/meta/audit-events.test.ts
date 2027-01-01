import { readdirSync, readFileSync } from 'fs';
import path from 'path';
import { describe, expect, it } from 'vitest';

/**
 * The web app offers audit events as alerts and as a filter. An alert for an event under another name
 * never fires, and nobody notices until it is needed. So the names are compared with the code that writes them.
 */
const SOURCE = path.resolve(__dirname, '../../src');
const code = readdirSync(SOURCE, { recursive: true })
  .map(String)
  .filter(file => file.endsWith('.ts') && !file.includes('test'))
  .map(file => readFileSync(path.join(SOURCE, file), 'utf8'))
  .join('\n');

const list = readFileSync(path.resolve(__dirname, '../../../frontend/src/lib/audit-events.ts'), 'utf8');
const offered = [...list.matchAll(/^ {4}\['([A-Z_]+)', '[^']+'\],$/gm)].map(([, name]) => name);

/** Not audit events: a decision, two kinds of items and a line of an import. */
const OTHER_ACTIONS = new Set(['APPROVED', 'VAULT_ENVIRONMENT', 'SECRET', 'ERROR']);

function findWrittenEvents(): string[] {
  const names = new Set<string>();
  const collect = (text: string) => {
    for (const [, prefix, name] of text.matchAll(/['"`](\$\{identity\.provider\}_)?([A-Z][A-Z_]+)['"`]/g)) {
      if (prefix) names.add(`OIDC_${name}`).add(`LDAP_${name}`);
      else if (!OTHER_ACTIONS.has(name)) names.add(name);
    }
  };
  // action: 'NAME', action: condition ? 'NAME' : 'OTHER_NAME'
  for (const [, value] of code.matchAll(/\baction:([^\n]+)/g)) collect(value);
  // audit(scope, 'NAME', 'the resource', …), this.audit(caller, isGone ? 'NAME' : 'OTHER_NAME', …)
  for (const [, values] of code.matchAll(/\b(?:audit|logSecrets)\(([^{;]{1,300})/g)) {
    collect(values.split(',').find(value => /'[A-Z][A-Z_]+'/.test(value)) ?? '');
  }
  return [...names].sort();
}

describe('the audit events the web app knows', () => {
  it('exist in the API', () => {
    expect(offered.length).toBeGreaterThan(150);
    expect(new Set(offered).size).toBe(offered.length);
    const inCode = (name: string) =>
      code.includes(`'${name}'`) || (/^(OIDC|LDAP)_/.test(name) && code.includes(`_${name.replace(/^[A-Z]+_/, '')}\``));
    expect(offered.filter(name => !inCode(name))).toEqual([]);
  });

  it('are all events the API writes', () => {
    const written = findWrittenEvents();
    expect(written.length).toBeGreaterThan(150);
    expect(written.filter(name => !offered.includes(name))).toEqual([]);
  });
});
