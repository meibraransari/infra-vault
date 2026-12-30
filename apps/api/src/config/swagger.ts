import path from 'path';
import swaggerJsdoc from 'swagger-jsdoc';

const options: swaggerJsdoc.Options = {
  definition: {
    openapi: '3.0.3',
    info: {
      title: 'Infra Vault API',
      version: '2.0.0',
      description: `
# Infra Vault — Enterprise Infrastructure & DevOps Secrets Management Platform

Zero-trust, multi-organization, project-scoped secrets management with AES-256-GCM envelope encryption,
RBAC, micro-level credential sharing with expiry, HMAC-chained audit logging, and Machine Identity Passports.

## Authentication

Infra Vault supports two authentication methods:

### 1. Bearer JWT (Human Users)
Obtain a JWT via \`/api/v1/auth/login\` (email + password or OTP/recovery code).
Include it in the \`Authorization: Bearer <token>\` header.

### 2. Machine Identity Passport (CLI / Services)  
Create a Machine Identity via \`POST /api/v1/identities/{tenantId}/passports\` (admin only).
It works in one project, within its scopes and from its allowed addresses.
The raw token is shown **once**. Use it in the \`X-Passport-Token\` header.

## Organization & Project Isolation
Data is isolated by Organization and Project, with optional micro-level time-bound Credential Shares.
`,
      contact: {
        name: 'Infra Vault',
        url: 'https://github.com/meibraransari/infra-vault',
      },
    },
    servers: [
      {
        url: '/',
        description: 'Current host',
      },
      ...(process.env.API_URL
        ? [{ url: process.env.API_URL, description: 'Configured API URL' }]
        : [{ url: 'http://localhost:8081', description: 'Local development' }]),
    ],
    components: {
      securitySchemes: {
        bearerAuth: {
          type: 'http',
          scheme: 'bearer',
          bearerFormat: 'JWT',
          description: 'JWT access token obtained from POST /api/v1/auth/login',
        },
        passportAuth: {
          type: 'apiKey',
          in: 'header',
          name: 'X-Passport-Token',
          description: 'Machine Identity Passport token. Created via POST /api/v1/identities/{tenantId}/passports (admin only). Token is shown ONCE at creation time.',
        },
      },
      schemas: {
        // ─── Enums ──────────────────────────────────────────────────────────
        Environment: {
          type: 'string',
          enum: ['dev', 'staging', 'prod'],
          description: 'Environment scope for secrets',
          example: 'dev',
        },
        Role: {
          type: 'string',
          enum: ['OWNER', 'ADMIN', 'USER', 'SERVICE'],
          description: 'User role for RBAC',
        },

        // ─── Auth ───────────────────────────────────────────────────────────
        RegisterRequest: {
          type: 'object',
          required: ['email', 'password', 'setupToken'],
          properties: {
            email: { type: 'string', format: 'email', example: 'user@example.com' },
            password: { type: 'string', minLength: 12, example: 'a-Long-Passphrase-42' },
            setupToken: {
              type: 'string',
              description: 'One-time token created on the server with "npm run setup:token". Valid for 30 minutes.',
            },
            tenantName: {
              type: 'string',
              description: 'Optional workspace name. Auto-generated from email if omitted.',
              example: 'Acme Corp',
            },
          },
        },
        LoginRequest: {
          type: 'object',
          description: 'Either password or otp is required. Accounts with an authenticator also need totpCode.',
          required: ['email'],
          properties: {
            email: { type: 'string', format: 'email' },
            password: { type: 'string' },
            otp: { type: 'string', description: 'Code sent by email, or a recovery code', example: '123456' },
            totpCode: { type: 'string', pattern: '^[0-9]{6}$', example: '123456' },
          },
        },
        LoginResponse: {
          type: 'object',
          properties: {
            success: { type: 'boolean' },
            accessToken: {
              type: 'string',
              description: 'Short-lived JWT access token. The refresh token is sent only as an HttpOnly cookie.',
            },
            expiresIn: { type: 'integer', description: 'Lifetime of the access token in seconds', example: 900 },
            message: { type: 'string' },
            user: {
              type: 'object',
              properties: {
                id: { type: 'string', format: 'uuid' },
                email: { type: 'string', format: 'email' },
                role: { type: 'string' },
                tenantId: { type: 'string', format: 'uuid' },
              },
            },
          },
        },
        OTPRequest: {
          type: 'object',
          required: ['email'],
          properties: {
            email: { type: 'string', format: 'email' },
          },
        },

        // ─── Secrets ────────────────────────────────────────────────────────
        Secret: {
          type: 'object',
          properties: {
            id: { type: 'string', format: 'uuid' },
            name: { type: 'string', example: 'DATABASE_URL' },
            version: { type: 'integer', example: 1 },
            environment: { $ref: '#/components/schemas/Environment' },
            createdAt: { type: 'string', format: 'date-time' },
            updatedAt: { type: 'string', format: 'date-time' },
          },
          description: 'Secret metadata. NEVER includes the encrypted or plaintext value.',
        },
        CreateSecretRequest: {
          type: 'object',
          required: ['name', 'value'],
          properties: {
            name: { type: 'string', minLength: 1, example: 'API_KEY' },
            value: { type: 'string', minLength: 1, example: 'sk-abc123...' },
            metadata: {
              type: 'object',
              additionalProperties: true,
              example: { team: 'backend', service: 'payment-api' },
            },
          },
        },
        SecretValueResponse: {
          type: 'object',
          properties: {
            value: {
              type: 'string',
              description: 'Decrypted secret value. Exists only in RAM — never cached or logged.',
            },
          },
        },
        RotateSecretRequest: {
          type: 'object',
          properties: {
            newValue: {
              type: 'string',
              description: 'Optional new plaintext value. If omitted, the existing value is re-encrypted with a new DEK.',
            },
          },
        },

        // ─── Import and export ──────────────────────────────────────────────
        ExportScope: {
          type: 'object',
          required: ['kind'],
          description:
            'CREDENTIALS needs projectId and secretIds, FOLDER projectId, environment and folderPath, ENVIRONMENT projectId and environment, PROJECT projectId. ORGANIZATION covers every project whose credentials you may export.',
          properties: {
            kind: { type: 'string', enum: ['CREDENTIALS', 'FOLDER', 'ENVIRONMENT', 'PROJECT', 'ORGANIZATION'] },
            projectId: { type: 'string', format: 'uuid' },
            environment: { type: 'string', example: 'production' },
            folderPath: { type: 'string', example: 'databases/main' },
            includeSubfolders: { type: 'boolean', default: true },
            secretIds: { type: 'array', maxItems: 5000, items: { type: 'string', format: 'uuid' } },
          },
        },
        ImportRequest: {
          type: 'object',
          required: ['content'],
          properties: {
            fileName: { type: 'string', description: 'Only for the audit log', example: 'credentials.csv' },
            content: { type: 'string', description: 'The text of a .csv, .json, .env or .ivexport file, up to 7 MB' },
            passphrase: { type: 'string', description: 'For encrypted files' },
            placement: {
              type: 'string',
              enum: ['FILE', 'TARGET'],
              default: 'FILE',
              description:
                'FILE uses the project, environment and folder in the file, and the ones below where it has none. TARGET puts everything below the place named here.',
            },
            projectId: { type: 'string', format: 'uuid' },
            environment: { type: 'string', example: 'production' },
            folderPath: { type: 'string', example: 'databases' },
            onConflict: {
              type: 'string',
              enum: ['SKIP', 'UPDATE'],
              default: 'SKIP',
              description: 'What happens to credentials that exist already. UPDATE saves a new version of them.',
            },
          },
        },

        // ─── Machine Identities ─────────────────────────────────────────────
        CreatePassportRequest: {
          type: 'object',
          required: ['name', 'projectId', 'scopes'],
          properties: {
            name: {
              type: 'string',
              example: 'Acme Prod Payment Service',
              description: 'Human-readable name for this Machine Identity',
            },
            scopes: {
              type: 'array',
              items: { type: 'string' },
              example: ['prod:read', 'dev:read'],
              description: 'Access scopes in "env:action" format. Wildcard: "*:read"',
            },
            projectId: { type: 'string', format: 'uuid', description: 'The only project this passport works in' },
            allowedIps: {
              type: 'array',
              items: { type: 'string' },
              example: ['10.0.0.0/24'],
              description: 'Addresses the passport may be used from. Required while REQUIRE_PASSPORT_IP_ALLOWLIST is on.',
            },
            expiresAt: {
              type: 'string',
              format: 'date-time',
              description: 'Optional expiry. Defaults to 30 days.',
            },
          },
        },
        PassportResponse: {
          type: 'object',
          properties: {
            token: {
              type: 'string',
              description: 'Raw passport token — shown ONCE. Save immediately.',
              example: 'bv_a1b2c3d4e5f6...',
            },
            tenantId: { type: 'string', format: 'uuid' },
            identityId: { type: 'string', format: 'uuid' },
            name: { type: 'string' },
            scopes: {
              type: 'array',
              items: { type: 'string' },
            },
            apiUrl: { type: 'string', format: 'uri' },
            expiresAt: { type: 'string', format: 'date-time', nullable: true },
          },
        },
        MachineIdentity: {
          type: 'object',
          properties: {
            id: { type: 'string', format: 'uuid' },
            name: { type: 'string' },
            scopes: { type: 'array', items: { type: 'string' } },
            isActive: { type: 'boolean' },
            expiresAt: { type: 'string', format: 'date-time', nullable: true },
            createdAt: { type: 'string', format: 'date-time' },
            lastUsedAt: { type: 'string', format: 'date-time', nullable: true },
            revokedAt: { type: 'string', format: 'date-time', nullable: true },
          },
          description: 'Machine Identity metadata. NEVER includes the tokenHash.',
        },

        // ─── Service Tokens ─────────────────────────────────────────────────
        ServiceTokenRequest: {
          type: 'object',
          required: ['serviceId'],
          properties: {
            serviceId: { type: 'string', example: 'my-backend-service' },
            allowedIps: {
              type: 'array',
              items: { type: 'string' },
              example: ['10.0.0.0/8'],
            },
          },
        },

        // ─── Common ─────────────────────────────────────────────────────────
        ErrorResponse: {
          type: 'object',
          properties: {
            error: { type: 'string' },
          },
        },
        SuccessResponse: {
          type: 'object',
          properties: {
            success: { type: 'boolean' },
            message: { type: 'string' },
          },
        },
      },
    },
    security: [{ bearerAuth: [] }],
  },
  apis: [
    path.join(__dirname, '../routes/*.js'),
    path.join(__dirname, '../routes/*.ts'),
    path.join(__dirname, '../app.js'),
    path.join(__dirname, '../app.ts'),
  ],
};

export const swaggerSpec = swaggerJsdoc(options);
