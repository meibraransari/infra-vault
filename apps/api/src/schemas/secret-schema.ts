import { z } from 'zod';
import { environmentSchema, folderPathSchema } from './common-schema';

export const CREDENTIAL_TYPES = [
  'ENV_VAR',
  'PASSWORD',
  'SSH_KEY',
  'API_KEY',
  'AWS',
  'GCP',
  'AZURE',
  'CLOUDFLARE',
  'DIGITALOCEAN',
  'HASHICORP_VAULT',
  'POSTGRES',
  'MYSQL',
  'MONGODB',
  'REDIS',
  'MSSQL',
  'ORACLE',
  'ELASTICSEARCH',
  'KAFKA',
  'RABBITMQ',
  'MINIO_S3',
  'GRAFANA',
  'KUBERNETES',
  'DOCKER_REGISTRY',
  'TLS_CERT',
  'GITHUB',
  'GITLAB',
  'TERRAFORM',
  'JENKINS',
  'SMTP',
  'SLACK_WEBHOOK',
  'VPN_WIREGUARD',
  'SNMP_NETWORK',
  'OAUTH',
  'LICENSE_KEY',
  'GENERIC',
] as const;

export type CredentialType = (typeof CREDENTIAL_TYPES)[number];

const credentialTypeEnum = z.enum(CREDENTIAL_TYPES);

export const credentialTypeSchema = credentialTypeEnum.default('ENV_VAR');

export const SecretSchema = z
  .object({
    name: z
      .string()
      .trim()
      .min(1)
      .max(128)
      .regex(/^[A-Z0-9._:-]+$/i, 'Secret name contains invalid characters'),
    value: z.string().max(16384, 'Secret value is too large').optional(),
    payload: z.record(z.string(), z.any()).optional(),
    credentialType: credentialTypeSchema,
    folderPath: folderPathSchema.optional().default(''),
    description: z.string().trim().max(500).optional(),
    metadata: z
      .record(z.string(), z.any())
      .default({})
      .refine(v => JSON.stringify(v).length <= 8192, {
        message: 'Metadata is too large',
      }),
  })
  .refine(
    data => {
      const hasValue = typeof data.value === 'string' && data.value.length > 0;
      const hasPayload = data.payload && Object.keys(data.payload).length > 0;
      return hasValue || hasPayload;
    },
    { message: 'Either value or structured payload is required' },
  );

export const UpdateSecretSchema = z
  .object({
    value: z.string().max(16384, 'Secret value is too large').optional(),
    payload: z.record(z.string(), z.any()).optional(),
    // No default here: zod 4 applies defaults inside optional fields, which would
    // silently reset an existing credential to ENV_VAR on every partial update.
    credentialType: credentialTypeEnum.optional(),
    environment: environmentSchema.transform(value => value.toLowerCase()).optional(),
    folderPath: folderPathSchema.optional(),
    description: z.string().trim().max(500).optional(),
    changeNote: z.string().trim().max(240).optional(),
    metadata: z
      .record(z.string(), z.any())
      .optional()
      .refine(v => !v || JSON.stringify(v).length <= 8192, {
        message: 'Metadata is too large',
      }),
  });

export const ZodSchema = {
  secret: {
    create: (data: any) => SecretSchema.parse(data),
    update: (data: any) => UpdateSecretSchema.parse(data),
  },
};
export const secretSchema = SecretSchema;
