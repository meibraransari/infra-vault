import bcrypt from 'bcryptjs';
import { createHash, generateKeyPairSync, randomBytes } from 'crypto';
import prisma from '../lib/prisma';
import { cacheService } from './cache.service';
import { encryptionService } from './encryption';
import { encodeSecretPayload } from './secret-service';
import { safeLogAuditEvent } from './audit.service';
import { BUILTIN_ROLE_PERMISSIONS } from '../config/permissions';
import { authService } from './user-auth';

export interface DemoLoadSummary {
  organizationsCreated: number;
  projectsCreated: number;
  credentialsCreated: number;
  foldersCreated: number;
  demoUsersCreated: number;
  sharesCreated: number;
  passportsCreated: number;
  jitRequestsCreated: number;
  webhooksCreated: number;
}

export interface CleanAllDataSummary {
  deletedOrganizations: number;
  deletedProjects: number;
  deletedCredentials: number;
  deletedShares: number;
  deletedAuditLogs: number;
  deletedUsers: number;
  resetToFactory: boolean;
}

async function clearAllCaches(tenantIds: string[]): Promise<void> {
  await Promise.allSettled(
    tenantIds.flatMap(tid => [
      cacheService.deleteByPrefix(`secrets:${tid}:`),
      cacheService.deleteByPrefix(`tenant-secrets:${tid}:`),
      cacheService.deleteByPrefix(`passports:${tid}:`),
    ]),
  );
}

interface DemoOrgBlueprint {
  key: string;
  name: string;
  slugPrefix: string;
  icon: string;
  description: string;
  region: string;
  projects: Array<{
    name: string;
    slug: string;
    description: string;
    ownerTeam: string;
    stack: string;
    criticality: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
    extraEnv?: { name: string; slug: string; icon: string; color: string };
  }>;
}

const DEMO_ORG_BLUEPRINTS: DemoOrgBlueprint[] = [
  {
    key: 'acme',
    name: 'Acme FinTech Cloud',
    slugPrefix: 'acme-fintech',
    icon: '🏦',
    description: 'Multi-region production payments, PostgreSQL HA clusters, and Kubernetes control plane.',
    region: 'us-east-1',
    projects: [
      {
        name: 'Payment Gateway Core',
        slug: 'payment-gateway-core',
        description: 'PCI-DSS isolated payment processing services, RDS primary clusters, and KMS credentials.',
        ownerTeam: 'FinTech Core SRE',
        stack: 'TypeScript / PostgreSQL 18 / Kubernetes',
        criticality: 'CRITICAL',
        extraEnv: { name: 'DR Failover', slug: 'dr-failover', icon: '🌐', color: '#f472b6' },
      },
      {
        name: 'Ledger & Settlement Engine',
        slug: 'ledger-settlement-engine',
        description: 'Double-entry settlement ledger, Kafka event buses, and HSM signing keys.',
        ownerTeam: 'Core Banking Platform',
        stack: 'Go / Kafka / PostgreSQL 18',
        criticality: 'CRITICAL',
      },
      {
        name: 'Card Issuing & KYC',
        slug: 'card-issuing-kyc',
        description: 'Identity verification webhooks, vendor S3 buckets, and partner TLS mTLS certs.',
        ownerTeam: 'Risk & Compliance Eng',
        stack: 'Python / FastAPI / Redis 8',
        criticality: 'HIGH',
      },
    ],
  },
  {
    key: 'nimbus',
    name: 'Nimbus SaaS Platform',
    slugPrefix: 'nimbus-saas',
    icon: '☁️',
    description: 'Customer web portal, Edge Auth API, telemetry dashboards, and CI/CD runners.',
    region: 'eu-central-1',
    projects: [
      {
        name: 'Edge Auth & Portal',
        slug: 'edge-auth-portal',
        description: 'Zero-trust customer edge gateway, Cloudflare Workers, OAuth apps, and SMTP relays.',
        ownerTeam: 'Identity Engineering',
        stack: 'Next.js 16 / Cloudflare / OAuth2',
        criticality: 'HIGH',
        extraEnv: { name: 'Sandbox', slug: 'sandbox', icon: '💻', color: '#38bdf8' },
      },
      {
        name: 'Billing & Usage Meter',
        slug: 'billing-usage-meter',
        description: 'Metered subscription rating pipeline, Stripe webhooks, and MongoDB archives.',
        ownerTeam: 'Monetization Team',
        stack: 'Node.js / MongoDB / Redis',
        criticality: 'HIGH',
      },
      {
        name: 'Notification & Relay Hub',
        slug: 'notification-relay-hub',
        description: 'Transactional SMTP relays, Slack Alert dispatchers, and RabbitMQ worker queues.',
        ownerTeam: 'Messaging SRE',
        stack: 'RabbitMQ / Postmark / Node.js',
        criticality: 'MEDIUM',
      },
    ],
  },
  {
    key: 'vertex',
    name: 'Vertex AI & MLOps',
    slugPrefix: 'vertex-ai-mlops',
    icon: '🧠',
    description: 'GPU training clusters, LLM inference gateways, vector stores, and model registries.',
    region: 'us-west-2',
    projects: [
      {
        name: 'LLM Inference Gateway',
        slug: 'llm-inference-gateway',
        description: 'API key routing proxy, rate-limit Redis cluster, and observability Grafana tokens.',
        ownerTeam: 'AI Platform Team',
        stack: 'Rust / Envoy / Redis 8',
        criticality: 'CRITICAL',
      },
      {
        name: 'Feature Store & Vector DB',
        slug: 'feature-store-vector-db',
        description: 'Embeddings Elasticsearch/OpenSearch clusters and S3 MinIO artifact buckets.',
        ownerTeam: 'ML Data Infrastructure',
        stack: 'Elasticsearch / MinIO / Python',
        criticality: 'HIGH',
      },
      {
        name: 'GPU Training Cluster',
        slug: 'gpu-training-cluster',
        description: 'Bastion SSH keypairs, container registries, and Terraform GPU node orchestrators.',
        ownerTeam: 'Compute Infrastructure',
        stack: 'Kubernetes / NVIDIA / Terraform',
        criticality: 'HIGH',
      },
    ],
  },
  {
    key: 'aether',
    name: 'Aether Logistics & IoT',
    slugPrefix: 'aether-logistics-iot',
    icon: '🛰️',
    description: 'Global fleet telemetry ingestion, WireGuard edge tunnels, and warehouse automation.',
    region: 'ap-south-1',
    projects: [
      {
        name: 'Telemetry Stream Broker',
        slug: 'telemetry-stream-broker',
        description: 'High-throughput Kafka telemetry brokers and Timescale/PostgreSQL metrics sinks.',
        ownerTeam: 'IoT Ingestion SRE',
        stack: 'Kafka / PostgreSQL / Go',
        criticality: 'HIGH',
      },
      {
        name: 'Fleet Dispatch API',
        slug: 'fleet-dispatch-api',
        description: 'Routing optimization engines, Google Cloud Maps keys, and MySQL operational DB.',
        ownerTeam: 'Dispatch Backend',
        stack: 'TypeScript / MySQL / GCP',
        criticality: 'HIGH',
      },
      {
        name: 'Warehouse Edge Gateways',
        slug: 'warehouse-edge-gateways',
        description: 'WireGuard VPN peers, SNMP network switches, and local bastion SSH access.',
        ownerTeam: 'Edge NetOps',
        stack: 'WireGuard / SNMPv3 / Linux',
        criticality: 'MEDIUM',
      },
    ],
  },
  {
    key: 'helios',
    name: 'Helios Healthcare Vault',
    slugPrefix: 'helios-healthcare',
    icon: '🩺',
    description: 'HIPAA-aligned clinical analytics, FHIR integration bridges, and encrypted audit lakes.',
    region: 'eu-west-1',
    projects: [
      {
        name: 'Patient Portal API',
        slug: 'patient-portal-api',
        description: 'Patient-facing OAuth2/OIDC portal, Azure Key Vault sync, and encrypted RDS.',
        ownerTeam: 'Clinical Access Team',
        stack: 'Azure / Next.js / PostgreSQL',
        criticality: 'CRITICAL',
      },
      {
        name: 'HL7 & FHIR Bridge',
        slug: 'hl7-fhir-bridge',
        description: 'Hospital mTLS certificates, VPN tunnels, and RabbitMQ clinical message queues.',
        ownerTeam: 'Interoperability Eng',
        stack: 'Java / RabbitMQ / mTLS',
        criticality: 'CRITICAL',
      },
      {
        name: 'Compliance & Archive Lake',
        slug: 'compliance-archive-lake',
        description: 'Immutable S3 compliance buckets, Grafana audit dashboards, and SIEM exporters.',
        ownerTeam: 'Governance & InfoSec',
        stack: 'AWS S3 / Grafana / Elastic',
        criticality: 'HIGH',
      },
    ],
  },
];

const STANDARD_ENV_SPECS = [
  { slug: 'development', name: 'Development', icon: '🛠️', color: '#38bdf8', isProtected: false, sortOrder: 10 },
  { slug: 'quality', name: 'Quality', icon: '🧪', color: '#a78bfa', isProtected: false, sortOrder: 20 },
  { slug: 'staging', name: 'Staging', icon: '🚀', color: '#f59e0b', isProtected: false, sortOrder: 30 },
  { slug: 'production', name: 'Production', icon: '🛡️', color: '#10b981', isProtected: true, sortOrder: 40 },
];

const PROJECT_FOLDER_TEMPLATES = [
  { env: 'production', path: 'aws/iam', desc: 'Root & CI IAM credentials', host: 'iam.amazonaws.com', svc: 'AWS IAM' },
  { env: 'production', path: 'aws/rds/primary', desc: 'Primary PostgreSQL 18 cluster', host: 'pg-prod-01.internal', svc: 'PostgreSQL 18' },
  { env: 'production', path: 'k8s/ingress', desc: 'Ingress TLS & cluster kubeconfigs', host: 'k8s-prod-api.internal', svc: 'Kubernetes' },
  { env: 'production', path: 'server-9/db', desc: 'Bastion SSH & database admin nodes', host: '10.24.9.18', svc: 'Ubuntu 24.04 LTS' },
  { env: 'production', path: 'monitoring/grafana', desc: 'Observability dashboards & Redis', host: 'grafana.internal', svc: 'Grafana Enterprise' },
  { env: 'staging', path: 'server-9/db', desc: 'Staging database & runtime config', host: '10.24.19.12', svc: 'PostgreSQL 18' },
  { env: 'development', path: 'local/app', desc: 'Local developer sandbox config', host: 'localhost', svc: 'Node.js API' },
];

interface KeyTemplateInput {
  projSlug: string;
  projIdx: number;
  orgIdx: number;
  publicKey: string;
  privateKey: string;
}

function buildProjectCredentialTemplates(ctx: KeyTemplateInput): Array<{
  env: string;
  folderPath: string;
  name: string;
  credentialType: string;
  description: string;
  payload: Record<string, string>;
  mutateV2?: boolean;
}> {
  const tag = `o${ctx.orgIdx + 1}_p${ctx.projIdx + 1}`;
  const dbName = ctx.projSlug.replace(/-/g, '_');

  return [
    {
      env: 'production',
      folderPath: 'aws/rds/primary',
      name: `${tag.toUpperCase()}_PRIMARY_POSTGRES`,
      credentialType: 'POSTGRES',
      description: `Primary PostgreSQL 18 writer role for ${ctx.projSlug}`,
      payload: {
        host: `pg-${tag}.internal`,
        port: '5432',
        database: `${dbName}_prod`,
        username: `${tag}_rw`,
        password: `pg_${randomBytes(10).toString('hex')}`,
        sslMode: 'verify-full',
      },
      mutateV2: true,
    },
    {
      env: 'production',
      folderPath: 'aws/iam',
      name: `${tag.toUpperCase()}_AWS_DEPLOY_IAM`,
      credentialType: 'AWS',
      description: `Production AWS IAM deployer credentials for ${ctx.projSlug}`,
      payload: {
        accountId: `492019384${100 + ctx.orgIdx * 10 + ctx.projIdx}`,
        region: 'us-east-1',
        accessKeyId: `AKIA${randomBytes(8).toString('hex').toUpperCase()}`,
        secretAccessKey: randomBytes(18).toString('base64'),
        roleArn: `arn:aws:iam::492019384712:role/${ctx.projSlug}-deploy`,
      },
      mutateV2: true,
    },
    {
      env: 'production',
      folderPath: 'k8s/ingress',
      name: `${tag.toUpperCase()}_K8S_CLUSTER`,
      credentialType: 'KUBERNETES',
      description: `Kubernetes service account & API token for ${ctx.projSlug}`,
      payload: {
        clusterName: `eks-${tag}-prod`,
        apiServer: `https://k8s-${tag}.internal:6443`,
        namespace: ctx.projSlug,
        token: `k8s_${randomBytes(16).toString('hex')}`,
      },
    },
    {
      env: 'production',
      folderPath: 'k8s/ingress',
      name: `${tag.toUpperCase()}_INGRESS_TLS`,
      credentialType: 'TLS_CERT',
      description: `Edge mTLS/TLS certificate for *.${ctx.projSlug}.demo.local`,
      payload: {
        commonName: `*.${ctx.projSlug}.demo.local`,
        issuer: 'Infra Vault Internal CA',
        expiresAt: '2027-12-31',
        certificatePem: '-----BEGIN CERTIFICATE-----\nDEMO-CERT\n-----END CERTIFICATE-----',
        privateKeyPem: '-----BEGIN PRIVATE KEY-----\nDEMO-KEY\n-----END PRIVATE KEY-----',
      },
    },
    {
      env: 'production',
      folderPath: 'server-9/db',
      name: `${tag.toUpperCase()}_BASTION_SSH`,
      credentialType: 'SSH_KEY',
      description: `Ed25519 SSH keypair for ${ctx.projSlug} bastion node`,
      payload: {
        host: `10.24.${ctx.orgIdx + 1}.${10 + ctx.projIdx}`,
        port: '22',
        username: `ops-${tag}`,
        publicKey: ctx.publicKey,
        privateKey: ctx.privateKey,
        passphrase: '',
      },
    },
    {
      env: 'production',
      folderPath: 'server-9/db',
      name: `${tag.toUpperCase()}_READONLY_DB`,
      credentialType: 'POSTGRES',
      description: `Read-only replica user scoped for micro-sharing in ${ctx.projSlug}`,
      payload: {
        host: `10.24.${ctx.orgIdx + 1}.${10 + ctx.projIdx}`,
        port: '5432',
        database: `${dbName}_replica`,
        username: `${tag}_ro`,
        password: `ro_${randomBytes(10).toString('hex')}`,
        sslMode: 'require',
      },
    },
    {
      env: 'production',
      folderPath: 'monitoring/grafana',
      name: `${tag.toUpperCase()}_GRAFANA_SA`,
      credentialType: 'GRAFANA',
      description: `Grafana service account & dashboard provisioning key`,
      payload: {
        url: `https://grafana-${tag}.internal`,
        orgId: String(ctx.orgIdx + 1),
        apiToken: `glsa_${randomBytes(14).toString('hex')}`,
        username: `svc_grafana_${tag}`,
        password: `gf_${randomBytes(10).toString('hex')}`,
      },
    },
    {
      env: 'production',
      folderPath: 'monitoring/grafana',
      name: `${tag.toUpperCase()}_REDIS_CACHE`,
      credentialType: 'REDIS',
      description: `Redis 8 cluster ACL password for ${ctx.projSlug}`,
      payload: {
        host: `redis-${tag}.internal`,
        port: '6379',
        username: 'default',
        password: `rds_${randomBytes(12).toString('hex')}`,
      },
    },
    {
      env: 'production',
      folderPath: '',
      name: `${tag.toUpperCase()}_PROD_ENV_BUNDLE`,
      credentialType: 'ENV_VAR',
      description: `Production runtime environment variables`,
      payload: {
        NODE_ENV: 'production',
        SERVICE_SLUG: ctx.projSlug,
        JWT_SIGNING_SECRET: `jwt_${randomBytes(14).toString('hex')}`,
        API_SHARED_SECRET: `sec_${randomBytes(12).toString('hex')}`,
      },
      mutateV2: true,
    },
    {
      env: 'production',
      folderPath: '',
      name: `${tag.toUpperCase()}_CLOUDFLARE_EDGE`,
      credentialType: 'CLOUDFLARE',
      description: `Cloudflare zone & DNS API token`,
      payload: {
        accountId: `cf-acc-${ctx.orgIdx + 1}00`,
        zoneId: `cf-zone-${tag}`,
        apiToken: `cf_${randomBytes(16).toString('hex')}`,
      },
    },
    {
      env: 'staging',
      folderPath: 'server-9/db',
      name: `${tag.toUpperCase()}_STAGING_ENV`,
      credentialType: 'ENV_VAR',
      description: `Staging runtime environment bundle`,
      payload: {
        NODE_ENV: 'staging',
        DATABASE_URL: `postgresql://stg_user:demo_pass@10.24.19.12:5432/${dbName}_stg`,
        REDIS_URL: `redis://:stg_redis@redis-stg-${tag}.internal:6379`,
      },
    },
    {
      env: 'staging',
      folderPath: '',
      name: `${tag.toUpperCase()}_GITHUB_CI_BOT`,
      credentialType: 'GITHUB',
      description: `GitHub Actions package & deployment token`,
      payload: {
        username: `${tag}-ci-bot`,
        token: `ghp_demo_${randomBytes(14).toString('hex')}`,
        scopes: 'repo,write:packages',
      },
    },
    {
      env: 'quality',
      folderPath: '',
      name: `${tag.toUpperCase()}_QA_MYSQL_DB`,
      credentialType: 'MYSQL',
      description: `QA automated test database credentials`,
      payload: {
        host: `mysql-qa-${tag}.internal`,
        port: '3306',
        database: `${dbName}_qa`,
        username: `qa_${tag}`,
        password: `qa_${randomBytes(10).toString('hex')}`,
      },
    },
    {
      env: 'development',
      folderPath: 'local/app',
      name: `${tag.toUpperCase()}_DEV_SANDBOX_ENV`,
      credentialType: 'ENV_VAR',
      description: `Local development sandbox .env variables`,
      payload: {
        NODE_ENV: 'development',
        DATABASE_URL: `postgresql://postgres:devpass@localhost:5432/${dbName}_dev`,
        API_KEY: `ivk_dev_${tag}_${randomBytes(8).toString('hex')}`,
        LOG_LEVEL: 'DEBUG',
      },
    },
  ];
}

export class DemoSeedService {
  async loadDemoData(superAdminUserId: string): Promise<DemoLoadSummary> {
    const suffix = randomBytes(2).toString('hex');
    const demoPassHash = await bcrypt.hash('DemoVault#2026!', 10);

    // 1. Create or reuse functional demo accounts
    const demoUserSpecs = [
      {
        email: 'sre-lead@demo.infravault.local',
        displayName: 'SRE Lead Bot',
        jobTitle: 'Site Reliability Lead',
        department: 'Platform SRE',
        avatarIcon: '🛡️',
      },
      {
        email: 'devops-eng@demo.infravault.local',
        displayName: 'DevOps Engineer',
        jobTitle: 'Cloud Infrastructure Engineer',
        department: 'DevOps',
        avatarIcon: '⚙️',
      },
      {
        email: 'sec-auditor@demo.infravault.local',
        displayName: 'Compliance Auditor',
        jobTitle: 'Security Governance Lead',
        department: 'InfoSec',
        avatarIcon: '📜',
      },
      {
        email: 'db-readonly@demo.infravault.local',
        displayName: 'DB ReadOnly Service',
        jobTitle: 'Reporting Analyst',
        department: 'Data Ops',
        avatarIcon: '🗄️',
      },
      {
        email: 'mlops-runner@demo.infravault.local',
        displayName: 'MLOps Pipeline Agent',
        jobTitle: 'AI Infrastructure Operator',
        department: 'Vertex AI',
        avatarIcon: '🧠',
      },
    ];

    let demoUsersCreated = 0;
    const demoUsers: Record<string, { id: string; email: string }> = {};

    for (const spec of demoUserSpecs) {
      let existing = await prisma.user.findUnique({
        where: { email: spec.email },
        select: { id: true, email: true },
      });
      if (!existing) {
        existing = await prisma.user.create({
          data: {
            email: spec.email,
            password: demoPassHash,
            displayName: spec.displayName,
            jobTitle: spec.jobTitle,
            department: spec.department,
            timezone: 'UTC',
            avatarIcon: spec.avatarIcon,
            recoveryCodes: [],
          },
          select: { id: true, email: true },
        });
        demoUsersCreated++;
      }
      demoUsers[spec.email] = existing;
    }

    const sreUser = demoUsers['sre-lead@demo.infravault.local'];
    const devopsUser = demoUsers['devops-eng@demo.infravault.local'];
    const auditorUser = demoUsers['sec-auditor@demo.infravault.local'];
    const dbReadUser = demoUsers['db-readonly@demo.infravault.local'];

    // Generate shared Ed25519 SSH keypair in RAM for demo SSH keys
    const { publicKey, privateKey } = generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    const createdOrgIds: string[] = [];
    const createdProjects: Array<{ orgId: string; projectId: string; projSlug: string; orgIdx: number; projIdx: number }> = [];
    let foldersCreated = 0;
    let credentialsCreated = 0;
    const sampleShareSecrets: Array<{ id: string; tenantId: string; projectId: string; name: string }> = [];

    // 2. Create 5 Organizations × 3 Projects = 15 Projects + 210 Credentials (14 per project)
    for (let orgIdx = 0; orgIdx < DEMO_ORG_BLUEPRINTS.length; orgIdx++) {
      const bp = DEMO_ORG_BLUEPRINTS[orgIdx];
      const org = await prisma.tenant.create({
        data: {
          name: `${bp.name} (${suffix})`,
          slug: `${bp.slugPrefix}-${suffix}`,
          description: bp.description,
          icon: bp.icon,
          settings: { defaultRegion: bp.region, allowMachineIdentities: true },
        },
      });
      createdOrgIds.push(org.id);

      const customRole = await prisma.customRole.create({
        data: {
          tenantId: org.id,
          name: 'Platform SRE Lead',
          slug: 'platform-sre-lead',
          description: 'Full vault engineering access across all org projects with rotation & sharing.',
          baseRole: 'USER',
          color: '#38bdf8',
          permissions: [
            'access_all_projects',
            'read_secrets',
            'manage_secrets',
            'rotate_secrets',
            'share_secrets',
            'read_audit',
          ],
        },
      });

      await prisma.userTenant.createMany({
        data: [
          { userId: superAdminUserId, tenantId: org.id, role: 'OWNER' },
          { userId: sreUser.id, tenantId: org.id, role: 'USER', customRoleId: customRole.id },
          { userId: devopsUser.id, tenantId: org.id, role: 'ADMIN' },
          { userId: auditorUser.id, tenantId: org.id, role: 'AUDITOR' },
          { userId: dbReadUser.id, tenantId: org.id, role: 'USER' },
        ],
      });

      for (let projIdx = 0; projIdx < bp.projects.length; projIdx++) {
        const pSpec = bp.projects[projIdx];
        const envDefaults = [
          'development',
          'quality',
          'staging',
          'production',
          ...(pSpec.extraEnv ? [pSpec.extraEnv.slug] : []),
        ];

        const project = await prisma.project.create({
          data: {
            tenantId: org.id,
            name: pSpec.name,
            slug: pSpec.slug,
            description: pSpec.description,
            environmentDefaults: envDefaults,
            metadata: {
              ownerTeam: pSpec.ownerTeam,
              stack: pSpec.stack,
              region: bp.region,
              criticality: pSpec.criticality,
              repoUrl: 'https://github.com/meibraransari/infra-vault',
            },
          },
        });
        createdProjects.push({ orgId: org.id, projectId: project.id, projSlug: pSpec.slug, orgIdx, projIdx });

        await prisma.projectMember.createMany({
          data: [
            { userId: superAdminUserId, projectId: project.id, role: 'ADMIN' },
            { userId: devopsUser.id, projectId: project.id, role: 'EDITOR' },
            { userId: dbReadUser.id, projectId: project.id, role: 'VIEWER' },
          ],
        });

        // Bulk insert VaultEnvironments
        const envSpecs = [
          ...STANDARD_ENV_SPECS,
          ...(pSpec.extraEnv
            ? [{ ...pSpec.extraEnv, isProtected: pSpec.extraEnv.slug === 'dr-failover', sortOrder: 50 }]
            : []),
        ];

        await prisma.vaultEnvironment.createMany({
          data: envSpecs.map(es => ({
            tenantId: org.id,
            projectId: project.id,
            name: es.name,
            slug: es.slug,
            icon: es.icon,
            color: es.color,
            isProtected: es.isProtected,
            sortOrder: es.sortOrder,
          })),
        });

        const createdEnvRows = await prisma.vaultEnvironment.findMany({
          where: { projectId: project.id, tenantId: org.id },
          select: { id: true, slug: true },
        });
        const envIdBySlug = new Map(createdEnvRows.map(e => [e.slug, e.id]));

        // Bulk insert VaultFolders including parent ancestors
        const folderRows: Array<{
          tenantId: string;
          projectId: string;
          envSlug: string;
          vaultEnvId: string | null;
          path: string;
          description: string;
          metadata: { serverHost: string; serviceType: string; ownerTeam: string };
        }> = [];
        const seenFolders = new Set<string>();

        for (const ft of PROJECT_FOLDER_TEMPLATES) {
          const segments = ft.path.split('/');
          for (let i = 1; i <= segments.length; i++) {
            const subPath = segments.slice(0, i).join('/');
            const key = `${ft.env}::${subPath}`;
            if (seenFolders.has(key)) continue;
            seenFolders.add(key);
            folderRows.push({
              tenantId: org.id,
              projectId: project.id,
              envSlug: ft.env,
              vaultEnvId: envIdBySlug.get(ft.env) || null,
              path: subPath,
              description: i === segments.length ? ft.desc : `Folder group ${subPath}`,
              metadata: { serverHost: ft.host, serviceType: ft.svc, ownerTeam: pSpec.ownerTeam },
            });
          }
        }

        await prisma.vaultFolder.createMany({
          data: folderRows,
          skipDuplicates: true,
        });
        foldersCreated += folderRows.length;

        // Create 14 AES-256-GCM Encrypted Credentials for this project (210 total across 15 projects)
        const keyTemplates = buildProjectCredentialTemplates({
          projSlug: pSpec.slug,
          projIdx,
          orgIdx,
          publicKey,
          privateKey,
        });

        const createdInProject = await Promise.all(
          keyTemplates.map(async spec => {
            const serializedV1 = encodeSecretPayload(JSON.stringify(spec.payload), spec.payload);
            const encV1 = encryptionService.encrypt(serializedV1);

            let activeEnc = encV1;
            let activeVersion = 1;
            let rotatedEnc: ReturnType<typeof encryptionService.encrypt> | null = null;

            if (spec.mutateV2) {
              const rotatedPayload = {
                ...spec.payload,
                ...(spec.payload.password ? { password: `${spec.payload.password}_v2` } : {}),
                ...(spec.payload.secretAccessKey ? { secretAccessKey: randomBytes(18).toString('base64') } : {}),
                ...(spec.payload.JWT_SIGNING_SECRET ? { JWT_SIGNING_SECRET: `jwt_v2_${randomBytes(12).toString('hex')}` } : {}),
              };
              rotatedEnc = encryptionService.encrypt(
                encodeSecretPayload(JSON.stringify(rotatedPayload), rotatedPayload),
              );
              activeEnc = rotatedEnc;
              activeVersion = 2;
            }

            const secret = await prisma.secret.create({
              data: {
                tenantId: org.id,
                projectId: project.id,
                environment: spec.env,
                folderPath: spec.folderPath,
                name: spec.name,
                credentialType: spec.credentialType,
                description: spec.description,
                encryptedData: activeEnc.encryptedData,
                encryptedDek: activeEnc.encryptedDek,
                algorithm: 'AES-256-GCM',
                iv: activeEnc.iv,
                authTag: activeEnc.authTag,
                dekIv: activeEnc.dekIv,
                dekAuthTag: activeEnc.dekAuthTag,
                version: activeVersion,
                metadata: { owner: pSpec.ownerTeam, classification: 'RESTRICTED' },
                ownerId: superAdminUserId,
              },
              select: { id: true, name: true, tenantId: true, projectId: true },
            });

            await prisma.secretVersion.create({
              data: {
                secretId: secret.id,
                version: 1,
                isActive: activeVersion === 1,
                credentialType: spec.credentialType,
                encryptedData: encV1.encryptedData,
                encryptedDek: encV1.encryptedDek,
                algorithm: 'AES-256-GCM',
                iv: encV1.iv,
                authTag: encV1.authTag,
                dekIv: encV1.dekIv,
                dekAuthTag: encV1.dekAuthTag,
                createdByUserId: superAdminUserId,
                changeNote: 'Initial encrypted credential snapshot',
              },
            });

            if (rotatedEnc) {
              await prisma.secretVersion.create({
                data: {
                  secretId: secret.id,
                  version: 2,
                  isActive: true,
                  credentialType: spec.credentialType,
                  encryptedData: rotatedEnc.encryptedData,
                  encryptedDek: rotatedEnc.encryptedDek,
                  algorithm: 'AES-256-GCM',
                  iv: rotatedEnc.iv,
                  authTag: rotatedEnc.authTag,
                  dekIv: rotatedEnc.dekIv,
                  dekAuthTag: rotatedEnc.dekAuthTag,
                  createdByUserId: superAdminUserId,
                  changeNote: 'Scheduled demo credential rotation (v2 active)',
                },
              });
            }

            return secret;
          }),
        );

        credentialsCreated += createdInProject.length;
        for (const item of createdInProject) {
          if (item.name.endsWith('_READONLY_DB') || item.name.endsWith('_CLOUDFLARE_EDGE')) {
            sampleShareSecrets.push({
              id: item.id,
              tenantId: item.tenantId,
              projectId: item.projectId || project.id,
              name: item.name,
            });
          }
        }
      }
    }

    // 3. Micro-Level Credential Shares, Folder Shares & Burn-After-Reading External Drops
    const in48h = new Date(Date.now() + 48 * 60 * 60 * 1000);
    const in7d = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);
    let sharesCreated = 0;

    const roTarget = sampleShareSecrets.find(s => s.name.endsWith('_READONLY_DB'));
    const cfTargets = sampleShareSecrets.filter(s => s.name.endsWith('_CLOUDFLARE_EDGE'));

    if (roTarget) {
      await prisma.credentialShare.create({
        data: {
          secretId: roTarget.id,
          tenantId: roTarget.tenantId,
          projectId: roTarget.projectId,
          sharedWithUserId: dbReadUser.id,
          sharedByUserId: superAdminUserId,
          permission: 'READ',
          expiresAt: in48h,
          note: 'Server-9 DB read-only reporting access (48h micro-share)',
        },
      });
      sharesCreated++;
    }

    if (cfTargets[1]) {
      await prisma.credentialShare.create({
        data: {
          secretId: cfTargets[1].id,
          tenantId: cfTargets[1].tenantId,
          projectId: cfTargets[1].projectId,
          sharedWithUserId: superAdminUserId,
          sharedByUserId: devopsUser.id,
          permission: 'READ',
          expiresAt: in7d,
          note: 'Cross-team edge DNS token shared with Superadmin',
        },
      });
      sharesCreated++;

      await prisma.externalShareLink.create({
        data: {
          secretId: cfTargets[1].id,
          tenantId: cfTargets[1].tenantId,
          projectId: cfTargets[1].projectId,
          createdByUserId: superAdminUserId,
          tokenHash: createHash('sha256').update(randomBytes(24)).digest('hex'),
          maxViews: 3,
          viewCount: 1,
          expiresAt: in48h,
          note: 'Temporary vendor CDN verification drop',
        },
      });
      sharesCreated++;
    }

    if (createdProjects[0]) {
      await prisma.folderShare.create({
        data: {
          tenantId: createdProjects[0].orgId,
          projectId: createdProjects[0].projectId,
          environment: 'production',
          folderPath: 'monitoring/grafana',
          sharedWithUserId: devopsUser.id,
          sharedByUserId: superAdminUserId,
          permission: 'READ',
          expiresAt: in7d,
          note: 'Observability folder micro-share',
        },
      });
      sharesCreated++;
    }

    // 4. JIT Requests, IP-Bound Machine Passports, and Alert Webhook Channels across demo orgs
    const p0 = createdProjects[0];
    const p1 = createdProjects[3] || createdProjects[1];
    const p2 = createdProjects[6] || createdProjects[2];

    await prisma.accessRequest.createMany({
      data: [
        {
          tenantId: p0.orgId,
          projectId: p0.projectId,
          requesterUserId: dbReadUser.id,
          requestedRole: 'EDITOR',
          durationHours: 4,
          reason: 'INC-408: Hotfix schema index verification on payments_prod',
          status: 'PENDING',
        },
        {
          tenantId: p1.orgId,
          projectId: p1.projectId,
          requesterUserId: sreUser.id,
          requestedRole: 'ADMIN',
          durationHours: 8,
          reason: 'CHG-112: Rotate Redis cluster ACL & Grafana token',
          status: 'APPROVED',
          reviewedById: superAdminUserId,
          reviewedAt: new Date(),
          expiresAt: new Date(Date.now() + 8 * 3600 * 1000),
        },
        {
          tenantId: p2.orgId,
          projectId: p2.projectId,
          requesterUserId: devopsUser.id,
          requestedRole: 'EDITOR',
          durationHours: 2,
          reason: 'INC-519: Inspect GPU cluster kubeconfig token',
          status: 'PENDING',
        },
      ],
    });

    await prisma.machineIdentity.createMany({
      data: [
        {
          tenantId: p0.orgId,
          projectId: p0.projectId,
          name: `k8s-prod-injector-${suffix}`,
          scopes: ['production:read', 'staging:read'],
          allowedIps: ['10.0.0.0/8', '192.168.1.0/24'],
          tokenHash: createHash('sha256').update(randomBytes(32)).digest('hex'),
          isActive: true,
          expiresAt: in7d,
        },
        {
          tenantId: p1.orgId,
          projectId: p1.projectId,
          name: `github-actions-ci-${suffix}`,
          scopes: ['*:read'],
          allowedIps: ['192.168.1.0/24'],
          tokenHash: createHash('sha256').update(randomBytes(32)).digest('hex'),
          isActive: true,
          expiresAt: in7d,
        },
        {
          tenantId: p2.orgId,
          projectId: p2.projectId,
          name: `vertex-mlops-runner-${suffix}`,
          scopes: ['production:read', 'development:read'],
          allowedIps: ['10.24.0.0/16'],
          tokenHash: createHash('sha256').update(randomBytes(32)).digest('hex'),
          isActive: true,
          expiresAt: in7d,
        },
      ],
    });

    await prisma.webhookEndpoint.createMany({
      data: [
        {
          tenantId: p0.orgId,
          name: '#secops-fintech-slack (Demo)',
          channelType: 'SLACK',
          url: 'https://hooks.slack.com/services/T000DEMO/B000DEMO/InfraVaultDemo',
          events: ['CREATE', 'UPDATE', 'ROTATE', 'DELETE', 'LOGIN_FAILED', 'PASSPORT_IP_DENIED'],
          signingSecret: `whsec_${randomBytes(24).toString('hex')}`,
          isActive: false,
        },
        {
          tenantId: p1.orgId,
          name: 'SRE Google Chat Room (Demo)',
          channelType: 'GOOGLE_CHAT',
          url: 'https://chat.googleapis.com/v1/spaces/DEMO_SPACE/messages?key=demo&token=demo',
          events: ['*'],
          signingSecret: `whsec_${randomBytes(24).toString('hex')}`,
          isActive: false,
        },
        {
          tenantId: p0.orgId,
          name: 'Platform SecOps Discord (Demo)',
          channelType: 'DISCORD',
          url: 'https://discord.com/api/webhooks/000000000/DEMO_WEBHOOK_TOKEN',
          events: ['ROTATE', 'DELETE', 'LOGIN_FAILED', 'PASSPORT_IP_DENIED'],
          signingSecret: `whsec_${randomBytes(24).toString('hex')}`,
          isActive: false,
        },
        {
          tenantId: p0.orgId,
          name: 'Enterprise Microsoft Teams (Demo)',
          channelType: 'MICROSOFT_TEAMS',
          url: 'https://demo.webhook.office.com/webhookb2/DEMO_TEAMS_HOOK',
          events: ['JIT_REQUEST_CREATE', 'JIT_APPROVE', 'SHARE_CREATE', 'SECURITY_DIGEST'],
          signingSecret: `whsec_${randomBytes(24).toString('hex')}`,
          isActive: false,
        },
        {
          tenantId: p2.orgId,
          name: 'On-Call PagerDuty Escalation (Demo)',
          channelType: 'PAGERDUTY',
          url: 'https://events.pagerduty.com/v2/enqueue?routing_key=DEMO_PD_KEY',
          events: ['SESSIONS_REVOKED_GLOBAL', 'VAULT_READ_ONLY_BLOCKED', 'PASSPORT_IP_DENIED'],
          signingSecret: `whsec_${randomBytes(24).toString('hex')}`,
          isActive: false,
        },
        {
          tenantId: p2.orgId,
          name: 'SIEM Security Collector (Demo)',
          channelType: 'CUSTOM',
          url: 'https://siem.demo.infravault.local/webhooks/audit',
          events: ['DELETE', 'PASSPORT_IP_DENIED', 'SYSTEM_SETTINGS_UPDATE'],
          signingSecret: `whsec_${randomBytes(24).toString('hex')}`,
          isActive: false,
        },
      ],
    });

    await safeLogAuditEvent({
      tenantId: p0.orgId,
      projectId: p0.projectId,
      actorId: superAdminUserId,
      actorType: 'USER',
      action: 'DEMO_DATA_LOADED',
      resourceType: 'SYSTEM_SETTING',
      resourceId: p0.orgId,
      metadata: {
        organizationsCreated: createdOrgIds.length,
        projectsCreated: createdProjects.length,
        credentialsCreated,
        foldersCreated,
        demoUsersCreated,
      },
    });

    await clearAllCaches(createdOrgIds);

    return {
      organizationsCreated: createdOrgIds.length,
      projectsCreated: createdProjects.length,
      credentialsCreated,
      foldersCreated,
      demoUsersCreated,
      sharesCreated,
      passportsCreated: 3,
      jitRequestsCreated: 3,
      webhooksCreated: 3,
    };
  }

  async cleanAllData(superAdminUserId: string, resetToFactory = false): Promise<{
    summary: CleanAllDataSummary;
    session?: {
      accessToken: string;
      refreshToken: string;
      user: {
        id: string;
        email: string;
        displayName?: string | null;
        jobTitle?: string | null;
        department?: string | null;
        phone?: string | null;
        timezone?: string | null;
        bio?: string | null;
        avatarIcon?: string | null;
        avatarUrl?: string | null;
        role: string;
        customRoleId: null;
        customRoleName: null;
        permissions: string[];
        tenantId: string;
        mustChangePassword: boolean;
      };
      organizations: Awaited<ReturnType<typeof authService.getUserOrganizations>>;
    };
  }> {
    const existingOrgs = await prisma.tenant.findMany({ select: { id: true } });
    const allOrgIds = existingOrgs.map(o => o.id);

    const [
      deletedOrganizations,
      deletedProjects,
      deletedCredentials,
      deletedCredShares,
      deletedFolderShares,
      deletedScopeShares,
      deletedExtLinks,
      deletedAuditLogs,
      totalUsers,
    ] = await Promise.all([
      prisma.tenant.count(),
      prisma.project.count(),
      prisma.secret.count(),
      prisma.credentialShare.count(),
      prisma.folderShare.count(),
      prisma.scopeShare.count(),
      prisma.externalShareLink.count(),
      prisma.auditLog.count(),
      prisma.user.count(),
    ]);

    const txResult = await prisma.$transaction(async tx => {
      await tx.auditLog.deleteMany({});
      await tx.externalShareLink.deleteMany({});
      await tx.scopeShare.deleteMany({});
      await tx.folderShare.deleteMany({});
      await tx.credentialShare.deleteMany({});
      await tx.secretVersion.deleteMany({});
      await tx.secret.deleteMany({});
      await tx.vaultFolder.deleteMany({});
      await tx.vaultEnvironment.deleteMany({});
      await tx.accessRequest.deleteMany({});
      await tx.webhookEndpoint.deleteMany({});
      await tx.machineIdentity.deleteMany({});
      await tx.projectMember.deleteMany({});
      await tx.project.deleteMany({});
      await tx.customRole.deleteMany({});
      await tx.builtinRoleOverride.deleteMany({});
      await tx.userTenant.deleteMany({});
      await tx.tenant.deleteMany({});

      if (resetToFactory) {
        await tx.userSession.deleteMany({});
        await tx.systemSetting.deleteMany({});
        await tx.user.deleteMany({});
        return null;
      }

      await tx.userSession.deleteMany({
        where: { userId: { not: superAdminUserId } },
      });
      await tx.user.deleteMany({
        where: { id: { not: superAdminUserId } },
      });

      const freshOrg = await tx.tenant.create({
        data: {
          name: 'Organization A',
          slug: `organization-a-${Date.now().toString(36)}`,
          settings: { defaultRegion: 'us-east-1' },
        },
      });

      await tx.userTenant.create({
        data: {
          userId: superAdminUserId,
          tenantId: freshOrg.id,
          role: 'OWNER',
        },
      });

      const freshProj = await tx.project.create({
        data: {
          name: 'Project A',
          slug: 'project-a',
          description: 'Default project',
          environmentDefaults: ['development', 'quality', 'staging', 'production'],
          tenantId: freshOrg.id,
        },
      });

      await tx.projectMember.create({
        data: {
          userId: superAdminUserId,
          projectId: freshProj.id,
          role: 'ADMIN',
        },
      });

      return { freshOrgId: freshOrg.id, freshProjId: freshProj.id };
    });

    await clearAllCaches(allOrgIds);

    const summary: CleanAllDataSummary = {
      deletedOrganizations,
      deletedProjects,
      deletedCredentials,
      deletedShares: deletedCredShares + deletedFolderShares + deletedScopeShares + deletedExtLinks,
      deletedAuditLogs,
      deletedUsers: resetToFactory ? totalUsers : Math.max(0, totalUsers - 1),
      resetToFactory,
    };

    if (resetToFactory || !txResult) {
      return { summary };
    }

    await safeLogAuditEvent({
      tenantId: txResult.freshOrgId,
      projectId: txResult.freshProjId,
      actorId: superAdminUserId,
      actorType: 'USER',
      action: 'DANGER_CLEAN_ALL_DATA',
      resourceType: 'SYSTEM_SETTING',
      resourceId: txResult.freshOrgId,
      metadata: { ...summary },
    });

    const dbUser = await prisma.user.findUnique({
      where: { id: superAdminUserId },
      select: {
        id: true,
        email: true,
        displayName: true,
        jobTitle: true,
        department: true,
        phone: true,
        timezone: true,
        bio: true,
        avatarIcon: true,
        avatarUrl: true,
        mustChangePassword: true,
      },
    });

    const switchResult = await authService.switchTenant(superAdminUserId, txResult.freshOrgId);
    const organizations = await authService.getUserOrganizations(superAdminUserId);

    return {
      summary,
      session:
        dbUser && switchResult.success && switchResult.accessToken && switchResult.refreshToken
          ? {
              accessToken: switchResult.accessToken,
              refreshToken: switchResult.refreshToken,
              user: {
                id: dbUser.id,
                email: dbUser.email,
                displayName: dbUser.displayName || null,
                jobTitle: dbUser.jobTitle || null,
                department: dbUser.department || null,
                phone: dbUser.phone || null,
                timezone: dbUser.timezone || 'UTC',
                bio: dbUser.bio || null,
                avatarIcon: dbUser.avatarIcon || null,
                avatarUrl: dbUser.avatarUrl || null,
                role: 'owner',
                customRoleId: null,
                customRoleName: null,
                permissions: [...BUILTIN_ROLE_PERMISSIONS.OWNER],
                tenantId: txResult.freshOrgId,
                mustChangePassword: dbUser.mustChangePassword,
              },
              organizations,
            }
          : undefined,
    };
  }
}

export const demoSeedService = new DemoSeedService();
