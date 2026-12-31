import { readFileSync } from 'fs';
import path from 'path';
import { describe, expect, it } from 'vitest';
import { fieldNames, requiredFields, sampleFields } from '../config/credential-fields';
import { CREDENTIAL_TYPES, SecretSchema } from '../schemas/secret-schema';
import {
  TransferError,
  FileCredential,
  MAX_CREDENTIALS_PER_FILE,
  readCredentialFile,
  sealDocument,
  writeCsv,
  writeEnv,
  writeJson,
  writeTemplate,
} from './credential-file';
import { parseCsv } from './csv';

const PASSPHRASE = 'correct horse battery staple';
const EXPORT_ID = '3f0d1c52-9f0e-4c58-9a55-0a1f7a1f8a11';

/** Values that spreadsheets, quoting rules and escapes tend to damage. */
const AWKWARD = [
  '=cmd|calc', '+1', '-1', '@SUM(A1)', "'quoted", "'=already guarded", "''=twice", '  =spaces first',
  'comma, semicolon; tab\tend', 'say "hi"', 'line1\nline2\r\nline3\n', ' spaces around ', '#hash', 'a #comment',
  '-----BEGIN KEY-----\nabc==\n-----END KEY-----\n', 'back\\slash\\n', "it's $HOME `id` \"x\"", 'päß wörd 🔐 密码',
  '{"json":["a",1]}', '1.23E+11', '0042', 'true', '\\', '"', "'",
];

const failure = async (content: string, passphrase?: string): Promise<TransferError> => {
  try {
    await readCredentialFile(content, passphrase);
  } catch (err) {
    if (err instanceof TransferError) return err;
    throw err;
  }
  throw new Error('The file was accepted');
};

const credentialsOf = async (content: string, passphrase?: string) => {
  const file = await readCredentialFile(content, passphrase);
  expect(file.rows.flatMap(row => row.problems)).toEqual([]);
  return file.rows.map(row => row.credential);
};

describe('credential field catalogue', () => {
  it('has the same types and fields as the forms of the web app', () => {
    const source = readFileSync(path.resolve(__dirname, '../../../frontend/src/lib/credential-types.ts'), 'utf8');
    const forms = new Map<string, string[]>();
    let type = '';
    for (const [, key, value, rest] of source.matchAll(/\b(id|value|key): '([A-Za-z0-9_]+)'([^\n]*)/g)) {
      if ((CREDENTIAL_TYPES as readonly string[]).includes(value)) forms.set((type = value), forms.get(value) ?? []);
      else if (key === 'key' && type) forms.get(type)!.push(`${value}${/required: true/.test(rest) ? '*' : ''}`);
    }
    expect(forms.size).toBe(CREDENTIAL_TYPES.length);
    for (const name of CREDENTIAL_TYPES) {
      const ours = fieldNames(name).map(field => `${field}${requiredFields(name).includes(field) ? '*' : ''}`);
      expect(ours.sort(), name).toEqual([...new Set(forms.get(name))].sort());
    }
  });

  it('has no field that a spreadsheet heading could confuse with another one', () => {
    const own = ['project', 'environment', 'env', 'folder', 'name', 'type', 'description', 'owner', 'rotationdays', 'classification'];
    const bySimpleName = new Map<string, string>();
    for (const field of CREDENTIAL_TYPES.flatMap(fieldNames)) {
      const simple = field.toLowerCase();
      expect(own).not.toContain(simple);
      expect(bySimpleName.get(simple) ?? field).toBe(field);
      bySimpleName.set(simple, field);
    }
  });
});

describe('credential files', () => {
  const everyType = CREDENTIAL_TYPES.map((type): FileCredential => {
    const { value, ...fields } = sampleFields(type);
    return {
      project: 'Shop, "main"',
      environment: 'production',
      folder: 'apps/web shop',
      name: `${type}_1`,
      type,
      description: '=not a formula',
      metadata: { owner: 'team', rotationDays: 90, tags: ['a', 'b'], nested: { on: true } },
      ...(value ? { value } : {}),
      fields: Object.fromEntries(Object.entries({ ...fields, extra: 'x', port: 5432 }).filter(([, text]) => text)),
    };
  });
  const awkward = AWKWARD.flatMap((text, index): FileCredential[] => [
    { environment: 'dev', name: `VALUE_${index}`, type: 'ENV_VAR', value: text },
    { environment: 'dev', name: `FIELD_${index}`, type: 'PASSWORD', fields: { username: 'me', password: text, custom: text } },
  ]);
  const credentials = [...everyType, ...awkward];

  it.each(['json', 'csv', 'encrypted'] as const)('brings back exactly what was exported as %s', async format => {
    const document = format === 'csv' ? writeCsv(credentials) : writeJson(credentials, EXPORT_ID);
    const content = format === 'encrypted' ? await sealDocument(document, PASSPHRASE, EXPORT_ID) : document;
    const file = await readCredentialFile(content, PASSPHRASE);
    expect(file.format).toBe(format);
    expect(file.exportId).toBe(format === 'csv' ? undefined : EXPORT_ID);
    expect(await credentialsOf(content, PASSPHRASE)).toEqual(credentials);
  });

  it('brings back every value from a .env file', async () => {
    const variables = Object.fromEntries(AWKWARD.map((text, index) => [`KEY_${index}`, text]));
    const read = await credentialsOf(writeEnv(variables, 'Shop\nINJECTED=1'));
    expect(Object.fromEntries(read.map(({ name, value }) => [name, value]))).toEqual(variables);
  });

  it('reads the usual ways to write a .env file', async () => {
    const text = 'export A=1\r\nB = two words # note\n\n# comment\nC="x\\ny" # note\nD=\'raw\\n\'\nE="first\nsecond"\nF=a#b\nG="C:\\temp"\n';
    const file = await readCredentialFile(text);
    expect(file.rows.map(row => [row.position, row.credential])).toEqual([
      [1, { name: 'A', value: '1' }],
      [2, { name: 'B', value: 'two words' }],
      [5, { name: 'C', value: 'x\ny' }],
      [6, { name: 'D', value: 'raw\\n' }],
      [7, { name: 'E', value: 'first\nsecond' }],
      [9, { name: 'F', value: 'a#b' }],
      [10, { name: 'G', value: 'C:\\temp' }],
    ]);
  });

  it('reads files the way spreadsheet programs save them', async () => {
    const semicolons = '\uFEFFName;Credential Type;ENV;Folder-Path;User Name;password\r\n"DB;1";password;dev;a/b;me;"p;w"\r\n;;;;;\r\n';
    const [row] = (await readCredentialFile(semicolons)).rows;
    expect(row).toMatchObject({
      position: 2,
      credential: { name: 'DB;1', type: 'password', environment: 'dev', folder: 'a/b', fields: { username: 'me', password: 'p;w' } },
    });
    expect((await readCredentialFile('name,value\nPIN,1.23E+11\nKEY," x"\n')).rows.map(line => line.hints.length)).toEqual([1, 1]);
    expect((await readCredentialFile('name,value\nA,p\uFFFDss\n')).rows[0].problems).toHaveLength(1);
  });

  it('tells when a number cannot be kept exactly', async () => {
    const read = async (json: string) => (await readCredentialFile(`[{"name":"A","fields":{"id":${json}}}]`)).rows[0];
    expect(await read('123456789012')).toMatchObject({ problems: [], hints: [] });
    expect(await read('"12345678901234567890"')).toMatchObject({ problems: [], hints: [] });
    expect(await read('[12345678901234567890]')).toMatchObject({ problems: [], hints: [expect.stringContaining('quotation marks')] });
    expect(await read('1e999')).toMatchObject({ problems: [expect.stringContaining('quotation marks')], hints: [] });
    const [row] = (await readCredentialFile('name,value,otherFields\nA,x,"{""id"":12345678901234567890}"\n')).rows;
    expect(row.hints).toEqual([expect.stringContaining('"otherFields" has a number')]);
  });

  it('never lets a spreadsheet run a value as a formula', () => {
    const cells = parseCsv(writeCsv(awkward)).flat();
    expect(cells).toContain("'=cmd|calc");
    expect(cells.filter(cell => /^\s*[=+\-@\t\r]/.test(cell))).toEqual([]);
  });
});

describe('import templates', () => {
  it.each(['csv', 'json'] as const)('has nothing to import until somebody fills in the %s template', async format => {
    expect((await failure(writeTemplate(format, [...CREDENTIAL_TYPES]))).message).toContain('no credentials');
  });

  it('has examples that can be imported once they are no longer marked as examples', async () => {
    const csv = writeTemplate('csv', [...CREDENTIAL_TYPES]).replace(/^# My Project/gm, 'My Project');
    const json = writeTemplate('json', [...CREDENTIAL_TYPES]).replace(/"example": true/g, '"example": false');
    for (const read of [await credentialsOf(csv), await credentialsOf(json)]) {
      expect(read.map(credential => credential.type)).toEqual([...CREDENTIAL_TYPES]);
      for (const { type, name, value, fields, folder, metadata } of read) {
        const parsed = SecretSchema.safeParse({ name, value, payload: fields, credentialType: type, folderPath: folder, metadata });
        expect(parsed.success, type).toBe(true);
        for (const field of requiredFields(type as never)) expect(field === 'value' ? value : fields?.[field], `${type}.${field}`).toBeTruthy();
      }
    }
  });
});

describe('encrypted exports', () => {
  const document = writeJson([{ name: 'A', type: 'ENV_VAR', value: 'top-secret-value' }], EXPORT_ID);

  it('hides names and values', async () => {
    const sealed = await sealDocument(document, PASSPHRASE, EXPORT_ID);
    expect(sealed).not.toContain('top-secret-value');
    expect(Buffer.from(JSON.parse(sealed).data, 'base64').toString('latin1')).not.toContain('top-secret-value');
    expect(await sealDocument(document, PASSPHRASE, EXPORT_ID)).not.toBe(sealed);
  });

  it('opens only with the passphrase, also when it is typed on another system', async () => {
    const sealed = await sealDocument(document, 'Pa\u0308ssphrase 123', EXPORT_ID);
    expect(await credentialsOf(sealed, 'P\u00E4ssphrase 123')).toHaveLength(1);
    expect((await failure(sealed)).code).toBe('PASSPHRASE_REQUIRED');
    expect((await failure(sealed, 'Passphrase 123')).code).toBe('WRONG_PASSPHRASE');
  });

  it('notices every change to the file', async () => {
    const sealed = JSON.parse(await sealDocument(document, PASSPHRASE, EXPORT_ID));
    const flip = (text: string) => (text[4] === 'A' ? `${text.slice(0, 4)}B${text.slice(5)}` : `${text.slice(0, 4)}A${text.slice(5)}`);
    const changes = [
      { exportId: '3f0d1c52-9f0e-4c58-9a55-0a1f7a1f8a12' },
      { createdAt: '2020-01-01T00:00:00.000Z' },
      { data: flip(sealed.data) },
      { data: '' },
      { kdf: { ...sealed.kdf, salt: flip(sealed.kdf.salt) } },
      { cipher: { ...sealed.cipher, iv: flip(sealed.cipher.iv) } },
      { cipher: { ...sealed.cipher, iv: '' } },
      { cipher: { ...sealed.cipher, tag: flip(sealed.cipher.tag) } },
      { cipher: { ...sealed.cipher, tag: sealed.cipher.tag.slice(0, 8) } },
    ];
    const codes = await Promise.all(changes.map(async change => (await failure(JSON.stringify({ ...sealed, ...change }), PASSPHRASE)).code));
    expect(codes).toEqual(changes.map(() => 'WRONG_PASSPHRASE'));
  });

  it('does not let a file decide how much work the server does', async () => {
    const sealed = JSON.parse(await sealDocument(document, PASSPHRASE, EXPORT_ID));
    for (const cost of [{ N: 2 ** 30 }, { r: 1024 }, { p: 1_000_000 }, { N: 2 }, { name: 'pbkdf2' }]) {
      const startedAt = performance.now();
      const error = await failure(JSON.stringify({ ...sealed, kdf: { ...sealed.kdf, ...cost } }), PASSPHRASE);
      expect(error.message).toContain('not supported');
      expect(performance.now() - startedAt).toBeLessThan(50);
    }
  });
});

describe('files that cannot be trusted', () => {
  it('names the place of a mistake but never repeats a secret', async () => {
    const secret = 'hunter2-Zq9';
    const files = [
      `{"credentials":[{"name":"A","value":${secret}}]}`,
      `{"credentials":[{"name":"A","value":"${secret}"`,
      `name,value\nA,"${secret}`,
      `name,value\nA,"x"${secret}\n`,
      `name,value\nA,x,${secret}\n`,
      `name,otherFields\nA,{"password":${secret}}\n`,
      `name,rotationDays\nA,${secret}\n`,
      `name,value\nA,${secret}\uFFFD\n`,
      `A=1\n${secret}\n`,
      `A="${secret}\n`,
      `A="x" ${secret}\n`,
      `{"credentials":[{"name":"A","fields":"${secret}","metadata":["${secret}"],"value":["${secret}"]}]}`,
    ];
    for (const content of files) {
      const messages = await readCredentialFile(content).then(
        file => file.rows.flatMap(row => [...row.problems, ...row.hints]).concat(file.notes),
        (err: Error) => [err.message],
      );
      expect(messages.length, content).toBeGreaterThan(0);
      expect(messages.join(), content).not.toContain('hunter2');
    }
  });

  it('refuses names that change how objects work, and details it cannot store', async () => {
    const entry = (json: string) => `{"credentials":[{"name":"A","value":"x",${json}}]}`;
    const manyFields = JSON.stringify(Object.fromEntries(Array.from({ length: 10_001 }, (_, index) => [`k${index}`, 0])));
    const files = [
      entry('"fields":{"__proto__":{"admin":true}}'),
      entry('"fields":{"a":{"constructor":"x"}}'),
      entry('"metadata":{"list":[{"prototype":1}]}'),
      entry('"metadata":{"note":"a\\u0000b"}'),
      entry('"description":"a\\u0000b"'),
      entry('"fields":{"a":"\\ud800"}'),
      entry(`"fields":{"a":${'['.repeat(110)}${']'.repeat(110)}}`),
      `name,value,otherFields\nA,x,"${manyFields.replace(/"/g, '""')}"\n`,
      'name,value,otherFields\nA,x,"{""__proto__"":{""admin"":true}}"\n',
      'name,value,otherMetadata\nA,x,"{""constructor"":1}"\n',
    ];
    for (const content of files) {
      const [row] = (await readCredentialFile(content)).rows;
      expect(row.problems, content).toHaveLength(1);
      expect(row.credential.fields ?? row.credential.metadata, content).toBeUndefined();
    }
    expect(({} as Record<string, unknown>).admin).toBeUndefined();
  });

  it('explains what is wrong with files that are something else', async () => {
    const cases: Array<[string, string]> = [
      ['', 'empty'],
      ['\uFEFF \n', 'empty'],
      ['# only a comment\n', 'empty'],
      ['PK\u0003\u0004rest', 'Excel workbook'],
      ['n\0a\0m\0e\0', 'UTF-8'],
      ['name,value\nA,\ud800\n', 'UTF-8'],
      ['{"a":1}', 'not a list of credentials'],
      ['[]', 'no credentials'],
      ['{"format":"infra-vault-credentials","version":2,"credentials":[]}', 'newer version'],
      ['{"format":"infra-vault-export","version":2}', 'newer version'],
      ['{"format":"infra-vault-export","version":1}', 'incomplete'],
      ['project,value\nx,y\n', '"name" column'],
      ['name,valeu\nA,x\n', '"valeu"'],
      ['name,value,Value\nA,x,y\n', 'more than once'],
      ['name,,value\nA,x,y\n', 'Column 2'],
      [`name,${'value,'.repeat(300)}\nA,x\n`, 'more than 300 columns'],
    ];
    for (const [content, expected] of cases) expect((await failure(content)).message, content).toContain(expected);
  });

  it('stays fast with files that are made to be slow', async () => {
    const size = 5 * 1024 * 1024;
    const files = [
      `A=x${' '.repeat(size)}y`,
      ' '.repeat(size) + 'x',
      `A${'\\'.repeat(size)}`,
      `A="${'\\"'.repeat(size / 2)}`,
      `A="${'\\"'.repeat(size / 2)}"`,
      `A="${'\n'.repeat(size)}"`,
      `export ${' '.repeat(size)}`,
      `name,value\n${"'".repeat(size)}`,
      `name,value\nA,${' '.repeat(size)}x`,
      `"${'""'.repeat(size / 2)}`,
      '\n'.repeat(size),
      ','.repeat(size),
      // Small files with a heading of very many columns
      `name${','.repeat(300_000)}\n${'A\n'.repeat(4_000)}`,
      `${','.repeat(340_000)}${'name,'.repeat(68_000)}\nA\n`,
      '#\n'.repeat(size / 2),
      '['.repeat(size),
      `[${'[],'.repeat(size / 3)}[]]`,
      `[{"name":"A","fields":{${Array.from({ length: 400_000 }, (_, key) => `"k${key}":0`).join()}}}]`,
    ];
    for (const [index, content] of files.entries()) {
      const startedAt = performance.now();
      await readCredentialFile(content).catch((err: unknown) => expect(err).toBeInstanceOf(TransferError));
      expect(performance.now() - startedAt, `file ${index}`).toBeLessThan(3_000);
    }
  });

  it('limits the number of credentials and details in every format', async () => {
    const many = MAX_CREDENTIALS_PER_FILE + 1;
    const files = [`name,value\n${'A,x\n'.repeat(many)}`, 'A=x\n'.repeat(many), JSON.stringify(Array(many).fill({ name: 'A', value: 'x' }))];
    for (const content of files) expect((await failure(content)).code).toBe('FILE_TOO_LARGE');
    expect((await readCredentialFile(`name,value\n${'A,x\n'.repeat(many - 1)}`)).rows).toHaveLength(many - 1);
    // Each of these cells has few enough
    const details = `${'[],'.repeat(4_900)}[]`;
    for (const content of [JSON.stringify([{ name: 'A', fields: { a: Array(600_000).fill([]) } }]), `name,otherFields\n${`A,"{""a"":[${details}]}"\n`.repeat(110)}`]) {
      expect((await failure(content)).code).toBe('FILE_TOO_LARGE');
    }
  });
});
