import { z } from 'zod';
import { environmentSchema, folderPathSchema, uuidSchema } from './common-schema';
import { CREDENTIAL_TYPES } from './secret-schema';
import {
  MAX_CREDENTIALS_PER_FILE,
  MAX_FILE_LENGTH,
  MAX_PASSPHRASE_LENGTH,
  MIN_PASSPHRASE_LENGTH,
  TRANSFER_FORMATS,
} from '../utils/credential-file';

const environment = environmentSchema.transform(value => value.toLowerCase());

export const templateQuerySchema = z.object({
  format: z.enum(['csv', 'json']).default('csv'),
  types: z
    .string()
    .max(1000)
    .default('ENV_VAR,PASSWORD,API_KEY,SSH_KEY,POSTGRES')
    .transform(value => (value === 'ALL' ? [...CREDENTIAL_TYPES] : [...new Set(value.split(','))]))
    .pipe(z.array(z.enum(CREDENTIAL_TYPES)).min(1)),
});

/** What to export. The rights are checked for exactly this place. */
const exportScopeSchema = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('CREDENTIALS'),
    projectId: uuidSchema,
    secretIds: z
      .array(uuidSchema)
      .min(1)
      .max(MAX_CREDENTIALS_PER_FILE)
      .transform(ids => [...new Set(ids)]),
  }),
  z.object({
    kind: z.literal('FOLDER'),
    projectId: uuidSchema,
    environment,
    folderPath: folderPathSchema,
    includeSubfolders: z.boolean().default(true),
  }),
  z.object({ kind: z.literal('ENVIRONMENT'), projectId: uuidSchema, environment }),
  z.object({ kind: z.literal('PROJECT'), projectId: uuidSchema }),
  z.object({ kind: z.literal('ORGANIZATION') }),
]);

export const exportPreviewSchema = z.object({ scope: exportScopeSchema });

export const exportSchema = z
  .object({
    scope: exportScopeSchema,
    format: z.enum(TRANSFER_FORMATS),
    passphrase: z
      .string()
      .min(MIN_PASSPHRASE_LENGTH, `The passphrase needs at least ${MIN_PASSPHRASE_LENGTH} characters`)
      .max(MAX_PASSPHRASE_LENGTH)
      .refine(value => new Set(value).size >= 6, 'The passphrase repeats too few characters')
      .optional(),
    reason: z.string().trim().max(240).optional(),
  })
  .refine(data => data.format !== 'encrypted' || data.passphrase, {
    path: ['passphrase'],
    message: 'An encrypted export needs a passphrase',
  })
  .refine(data => data.format === 'encrypted' || (data.reason || '').length >= 5, {
    path: ['reason'],
    message: 'Say in a few words what the readable file is needed for. It is kept in the audit log',
  });

export const importPreviewSchema = z
  .object({
    fileName: z.string().trim().max(200).optional(),
    content: z.string().min(1).max(MAX_FILE_LENGTH, 'This file is too large'),
    passphrase: z.string().max(MAX_PASSPHRASE_LENGTH).optional(),
    /** FILE: where the file says. TARGET: everything into the project and environment named here. */
    placement: z.enum(['FILE', 'TARGET']).default('FILE'),
    projectId: uuidSchema.optional(),
    environment: environment.optional(),
    folderPath: folderPathSchema.default(''),
    /** What happens to credentials that exist already. */
    onConflict: z.enum(['SKIP', 'UPDATE']).default('SKIP'),
  })
  .refine(data => data.placement === 'FILE' || (data.projectId && data.environment), {
    path: ['projectId'],
    message: 'Choose the project and environment to import into',
  });

/** The plan the user saw, and what they agreed to. */
export const importSchema = importPreviewSchema.and(
  z.object({
    planDigest: z.string().regex(/^[0-9a-f]{64}$/, 'Check the file before importing it'),
    createProjects: z.boolean().default(false),
    createEnvironments: z.boolean().default(false),
    changeProtected: z.boolean().default(false),
  }),
);

export type ExportScope = z.infer<typeof exportScopeSchema>;
export type ExportRequest = z.infer<typeof exportSchema>;
export type ImportPreviewRequest = z.infer<typeof importPreviewSchema>;
export type ImportRequest = z.infer<typeof importSchema>;
