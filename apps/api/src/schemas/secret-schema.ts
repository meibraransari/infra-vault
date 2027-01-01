import { z } from 'zod';
import { countValues } from '../utils/json';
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

export const MAX_VALUE_LENGTH = 16_384;
/** Of the fields of one credential, the inner ones included. Its form has up to 20. */
export const MAX_DETAILS = 10_000;
export const MAX_METADATA_LENGTH = 8_192;
/** Lists have the metadata of thousands of credentials in memory, where even an empty detail takes 60 bytes. */
export const MAX_METADATA_DETAILS = 200;

const valueSchema = z.string().max(MAX_VALUE_LENGTH, 'Secret value is too large');
const payloadSchema = z
  .record(z.string(), z.any())
  .refine(fields => countValues(JSON.stringify(fields)) <= MAX_DETAILS, { message: 'Payload has too many details' });
const metadataSchema = z.record(z.string(), z.any()).refine(
  metadata => {
    const text = JSON.stringify(metadata);
    return text.length <= MAX_METADATA_LENGTH && countValues(text) <= MAX_METADATA_DETAILS;
  },
  { message: 'Metadata is too large' },
);

export const SecretSchema = z
  .object({
    name: z
      .string()
      .trim()
      .min(1)
      .max(128)
      .regex(/^[A-Z0-9._:-]+$/i, 'Secret name contains invalid characters'),
    value: valueSchema.optional(),
    payload: payloadSchema.optional(),
    credentialType: credentialTypeSchema,
    folderPath: folderPathSchema.optional().default(''),
    description: z.string().trim().max(500).optional(),
    metadata: metadataSchema.default({}),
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
    value: valueSchema.optional(),
    payload: payloadSchema.optional(),
    // No default here: zod 4 applies defaults inside optional fields, which would
    // silently reset an existing credential to ENV_VAR on every partial update.
    credentialType: credentialTypeEnum.optional(),
    environment: environmentSchema.transform(value => value.toLowerCase()).optional(),
    folderPath: folderPathSchema.optional(),
    description: z.string().trim().max(500).optional(),
    changeNote: z.string().trim().max(240).optional(),
    metadata: metadataSchema.optional(),
  })
  .refine(({ value, payload }) => value || !payload || Object.keys(payload).length > 0, {
    message: 'Either value or structured payload is required',
  });

export const ZodSchema = {
  secret: {
    create: (data: any) => SecretSchema.parse(data),
    update: (data: any) => UpdateSecretSchema.parse(data),
  },
};
export const secretSchema = SecretSchema;
