import bcrypt from 'bcryptjs';
import { createHash, generateKeyPairSync, randomBytes } from 'crypto';
import prisma from '../lib/prisma';
import { cacheService } from './cache.service';
import { secretService } from './secret-service';
import { vaultStructureService } from './vault-structure.service';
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

export class DemoSeedService {
  async loadDemoData(superAdminUserId: string): Promise<DemoLoadSummary> {
    const suffix = randomBytes(2).toString('hex');
    const demoPassHash = await bcrypt.hash('DemoVault#2026!', 10);

    // 1. Create or reuse demo operator accounts (non-human functional roles)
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

    // 2. Create two rich demo organizations owned by the Superadmin
    const org1 = await prisma.tenant.create({
      data: {
        name: `Acme FinTech Cloud (${suffix})`,
        slug: `acme-fintech-${suffix}`,
        description: 'Multi-region production payments, PostgreSQL HA clusters, and Kubernetes control plane.',
        icon: '🏦',
        settings: { defaultRegion: 'us-east-1', allowMachineIdentities: true },
      },
    });

    const org2 = await prisma.tenant.create({
      data: {
        name: `Nimbus SaaS Platform (${suffix})`,
        slug: `nimbus-saas-${suffix}`,
        description: 'Customer web portal, Edge Auth API, telemetry dashboards, and CI/CD runners.',
        icon: '☁️',
        settings: { defaultRegion: 'eu-central-1', allowMachineIdentities: true },
      },
    });

    // Attach Superadmin as OWNER + demo members with varied roles
    const org1CustomRole = await prisma.customRole.create({
      data: {
        tenantId: org1.id,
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
        { userId: superAdminUserId, tenantId: org1.id, role: 'OWNER' },
        { userId: sreUser.id, tenantId: org1.id, role: 'USER', customRoleId: org1CustomRole.id },
        { userId: devopsUser.id, tenantId: org1.id, role: 'ADMIN' },
        { userId: auditorUser.id, tenantId: org1.id, role: 'AUDITOR' },
        { userId: dbReadUser.id, tenantId: org1.id, role: 'USER' },

        { userId: superAdminUserId, tenantId: org2.id, role: 'OWNER' },
        { userId: devopsUser.id, tenantId: org2.id, role: 'ADMIN' },
        { userId: sreUser.id, tenantId: org2.id, role: 'USER' },
      ],
    });

    // 3. Create Projects across both demo orgs
    const projPayments = await prisma.project.create({
      data: {
        tenantId: org1.id,
        name: 'Payment Gateway Core',
        slug: 'payment-gateway-core',
        description: 'PCI-DSS isolated payment processing services, RDS primary clusters, and KMS credentials.',
        environmentDefaults: ['development', 'quality', 'staging', 'production'],
        metadata: {
          ownerTeam: 'FinTech Core SRE',
          stack: 'TypeScript / PostgreSQL 18 / Kubernetes',
          region: 'us-east-1',
          criticality: 'CRITICAL',
          repoUrl: 'https://github.com/meibraransari/infra-vault',
        },
      },
    });

    const projAnalytics = await prisma.project.create({
      data: {
        tenantId: org1.id,
        name: 'Analytics & BI Lake',
        slug: 'analytics-bi-lake',
        description: 'Data warehouse connectors, Grafana telemetry, Redis pipelines, and ETL credentials.',
        environmentDefaults: ['development', 'quality', 'staging', 'production'],
        metadata: {
          ownerTeam: 'Data Platform',
          stack: 'Kafka / Redis 8 / Grafana / S3',
          region: 'us-west-2',
          criticality: 'HIGH',
        },
      },
    });

    const projPortal = await prisma.project.create({
      data: {
        tenantId: org2.id,
        name: 'Edge Auth & Portal',
        slug: 'edge-auth-portal',
        description: 'Zero-trust customer edge gateway, Cloudflare Workers, OAuth apps, and SMTP relays.',
        environmentDefaults: ['development', 'quality', 'staging', 'production'],
        metadata: {
          ownerTeam: 'Identity Engineering',
          stack: 'Next.js 16 / Cloudflare / OAuth2',
          region: 'eu-central-1',
          criticality: 'HIGH',
        },
      },
    });

    // Assign project-level memberships
    await prisma.projectMember.createMany({
      data: [
        { userId: superAdminUserId, projectId: projPayments.id, role: 'ADMIN' },
        { userId: superAdminUserId, projectId: projAnalytics.id, role: 'ADMIN' },
        { userId: superAdminUserId, projectId: projPortal.id, role: 'ADMIN' },
        { userId: devopsUser.id, projectId: projPayments.id, role: 'EDITOR' },
        { userId: dbReadUser.id, projectId: projPayments.id, role: 'VIEWER' },
        { userId: sreUser.id, projectId: projPortal.id, role: 'EDITOR' },
      ],
    });

    // 4. Initialize Environments & Custom Environments + Folders
    await vaultStructureService.syncProjectStructure(org1.id, projPayments.id);
    await vaultStructureService.syncProjectStructure(org1.id, projAnalytics.id);
    await vaultStructureService.syncProjectStructure(org2.id, projPortal.id);

    await vaultStructureService.createEnvironment(org1.id, projPayments.id, superAdminUserId, {
      name: 'DR Failover',
      description: 'Active-passive disaster recovery environment in eu-west-1',
      icon: '🌐',
      color: '#f472b6',
      isProtected: true,
      metadata: { region: 'eu-west-1', cluster: 'eks-dr-01', ownerTeam: 'FinTech Core SRE' },
    });

    const folderSpecs = [
      { tenantId: org1.id, projectId: projPayments.id, env: 'production', path: 'aws/iam', desc: 'Root & CI IAM credentials', host: 'iam.amazonaws.com', svc: 'AWS IAM' },
      { tenantId: org1.id, projectId: projPayments.id, env: 'production', path: 'aws/rds/primary', desc: 'Primary PostgreSQL 18 cluster', host: 'pg-prod-01.internal', svc: 'PostgreSQL 18' },
      { tenantId: org1.id, projectId: projPayments.id, env: 'production', path: 'k8s/ingress', desc: 'Ingress TLS & cluster kubeconfigs', host: 'k8s-prod-api.internal', svc: 'Kubernetes' },
      { tenantId: org1.id, projectId: projPayments.id, env: 'production', path: 'server-9/db', desc: 'Bastion SSH & database admin nodes', host: '10.24.9.18', svc: 'Ubuntu 24.04 LTS' },
      { tenantId: org1.id, projectId: projPayments.id, env: 'staging', path: 'server-9/db', desc: 'Staging database server node', host: '10.24.19.12', svc: 'PostgreSQL 18' },
      { tenantId: org1.id, projectId: projPayments.id, env: 'development', path: 'local/app', desc: 'Local developer sandbox config', host: 'localhost', svc: 'Node.js API' },
      { tenantId: org1.id, projectId: projAnalytics.id, env: 'production', path: 'monitoring/grafana', desc: 'Observability dashboards & Redis', host: 'grafana.internal', svc: 'Grafana Enterprise' },
      { tenantId: org1.id, projectId: projAnalytics.id, env: 'production', path: 'data/pipelines', desc: 'Cache & document store', host: '10.28.4.50', svc: 'Redis 8 / MongoDB' },
      { tenantId: org2.id, projectId: projPortal.id, env: 'production', path: 'edge/cloudflare', desc: 'Edge DNS & Workers tokens', host: 'api.cloudflare.com', svc: 'Cloudflare' },
      { tenantId: org2.id, projectId: projPortal.id, env: 'production', path: 'ci/runners', desc: 'GitHub & Terraform automation', host: 'runner-01.internal', svc: 'CI/CD' },
    ];

    for (const f of folderSpecs) {
      await vaultStructureService.createFolder(f.tenantId, f.projectId, f.env, superAdminUserId, {
        path: f.path,
        description: f.desc,
        metadata: { serverHost: f.host, serviceType: f.svc, ownerTeam: 'Demo Platform Team' },
      });
    }

    // 5. Generate Ephemeral Ed25519 SSH Keypair for realistic SSH demo credential
    const { publicKey, privateKey } = generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    // 6. Store 22+ AES-256-GCM Encrypted Credentials across all types & environments
    const credentialSpecs: Array<{
      tenantId: string;
      projectId: string;
      env: string;
      folderPath: string;
      name: string;
      credentialType: string;
      description: string;
      payload: Record<string, string>;
      metadata?: Record<string, unknown>;
      mutateV2?: boolean;
    }> = [
      {
        tenantId: org1.id,
        projectId: projPayments.id,
        env: 'production',
        folderPath: 'aws/rds/primary',
        name: 'PAYMENTS_PRIMARY_PG',
        credentialType: 'POSTGRES',
        description: 'Primary PostgreSQL 18 HA cluster writer role for payment ledger',
        payload: {
          host: 'pg-prod-01.internal',
          port: '5432',
          database: 'payments_prod',
          username: 'payments_rw',
          password: `pg_${randomBytes(12).toString('hex')}`,
          sslMode: 'verify-full',
        },
        metadata: { owner: 'FinTech Core SRE', rotationDays: '90', classification: 'RESTRICTED' },
        mutateV2: true,
      },
      {
        tenantId: org1.id,
        projectId: projPayments.id,
        env: 'production',
        folderPath: 'aws/iam',
        name: 'AWS_PROD_KMS_DEPLOYER',
        credentialType: 'AWS',
        description: 'Production AWS IAM credentials scoped to KMS & EKS deployment',
        payload: {
          accountId: '492019384712',
          region: 'us-east-1',
          accessKeyId: `AKIA${randomBytes(8).toString('hex').toUpperCase()}`,
          secretAccessKey: randomBytes(20).toString('base64'),
          roleArn: 'arn:aws:iam::492019384712:role/PaymentsDeployRole',
        },
        metadata: { owner: 'Cloud Security', rotationDays: '60', classification: 'CRITICAL' },
        mutateV2: true,
      },
      {
        tenantId: org1.id,
        projectId: projPayments.id,
        env: 'production',
        folderPath: 'k8s/ingress',
        name: 'EKS_PROD_KUBECONFIG',
        credentialType: 'KUBERNETES',
        description: 'Kubernetes production cluster API endpoint & service token',
        payload: {
          clusterName: 'eks-payments-prod-01',
          apiServer: 'https://eks-prod.internal:6443',
          namespace: 'payments',
          token: `k8s-tok-${randomBytes(18).toString('hex')}`,
        },
      },
      {
        tenantId: org1.id,
        projectId: projPayments.id,
        env: 'production',
        folderPath: 'k8s/ingress',
        name: 'INGRESS_WILDCARD_TLS',
        credentialType: 'TLS_CERT',
        description: 'Wildcard TLS certificate for *.payments.demo.local',
        payload: {
          commonName: '*.payments.demo.local',
          issuer: 'Infra Vault Internal CA',
          expiresAt: '2027-12-31',
          certificatePem: '-----BEGIN CERTIFICATE-----\nDEMO-CERT-DATA\n-----END CERTIFICATE-----',
          privateKeyPem: '-----BEGIN PRIVATE KEY-----\nDEMO-KEY-DATA\n-----END PRIVATE KEY-----',
        },
      },
      {
        tenantId: org1.id,
        projectId: projPayments.id,
        env: 'production',
        folderPath: 'server-9/db',
        name: 'SERVER9_BASTION_SSH',
        credentialType: 'SSH_KEY',
        description: 'Ed25519 SSH keypair for bastion host 10.24.9.18',
        payload: {
          host: '10.24.9.18',
          port: '22',
          username: 'ops-bastion',
          publicKey,
          privateKey,
          passphrase: '',
        },
      },
      {
        tenantId: org1.id,
        projectId: projPayments.id,
        env: 'production',
        folderPath: 'server-9/db',
        name: 'READONLY_REPORT_DB_USER',
        credentialType: 'POSTGRES',
        description: 'Read-only PostgreSQL reporting credential on server-9/db (micro-shared demo)',
        payload: {
          host: '10.24.9.18',
          port: '5432',
          database: 'payments_replica',
          username: 'report_ro',
          password: `ro_${randomBytes(10).toString('hex')}`,
          sslMode: 'require',
        },
      },
      {
        tenantId: org1.id,
        projectId: projPayments.id,
        env: 'production',
        folderPath: '',
        name: 'CORE_RUNTIME_ENV',
        credentialType: 'ENV_VAR',
        description: 'Core microservice runtime environment bundle',
        payload: {
          NODE_ENV: 'production',
          STRIPE_API_KEY: `sk_live_demo_${randomBytes(12).toString('hex')}`,
          JWT_AUDIENCE: 'payments.infravault.local',
          WEBHOOK_SIGNING_SECRET: `whsec_${randomBytes(12).toString('hex')}`,
        },
        mutateV2: true,
      },
      {
        tenantId: org1.id,
        projectId: projPayments.id,
        env: 'staging',
        folderPath: 'server-9/db',
        name: 'STAGING_CORE_ENV',
        credentialType: 'ENV_VAR',
        description: 'Staging runtime environment variables',
        payload: {
          NODE_ENV: 'staging',
          DATABASE_URL: 'postgresql://stg_app:demo_stg_pass@10.24.19.12:5432/payments_stg',
          REDIS_URL: 'redis://:demo_redis@redis-stg.internal:6379',
        },
      },
      {
        tenantId: org1.id,
        projectId: projPayments.id,
        env: 'quality',
        folderPath: '',
        name: 'QA_MYSQL_TESTBED',
        credentialType: 'MYSQL',
        description: 'QA automated regression test database',
        payload: {
          host: 'mysql-qa.internal',
          port: '3306',
          database: 'payments_qa',
          username: 'qa_runner',
          password: `qa_${randomBytes(8).toString('hex')}`,
        },
      },
      {
        tenantId: org1.id,
        projectId: projPayments.id,
        env: 'development',
        folderPath: 'local/app',
        name: 'DEV_SANDBOX_ENV',
        credentialType: 'ENV_VAR',
        description: 'Local developer environment defaults',
        payload: {
          DATABASE_URL: 'postgresql://postgres:devpass@localhost:5432/payments_dev',
          API_KEY: 'sk_dev_demo_local_12345',
          LOG_LEVEL: 'DEBUG',
        },
      },
      {
        tenantId: org1.id,
        projectId: projPayments.id,
        env: 'dr-failover',
        folderPath: '',
        name: 'DR_AZURE_VAULT_SPN',
        credentialType: 'AZURE',
        description: 'Azure DR replication service principal',
        payload: {
          tenantId: '22222222-3333-4444-5555-666666666666',
          clientId: '99999999-8888-7777-6666-555555555555',
          clientSecret: `az_${randomBytes(14).toString('hex')}`,
          subscriptionId: 'sub-demo-dr-001',
        },
      },
      // Analytics & BI Lake
      {
        tenantId: org1.id,
        projectId: projAnalytics.id,
        env: 'production',
        folderPath: 'monitoring/grafana',
        name: 'GRAFANA_ADMIN_API',
        credentialType: 'GRAFANA',
        description: 'Grafana service account token for automated dashboard provisioning',
        payload: {
          url: 'https://grafana.internal',
          orgId: '1',
          apiToken: `glsa_${randomBytes(16).toString('hex')}`,
          username: 'svc_grafana',
          password: `gf_${randomBytes(10).toString('hex')}`,
        },
      },
      {
        tenantId: org1.id,
        projectId: projAnalytics.id,
        env: 'production',
        folderPath: 'data/pipelines',
        name: 'ANALYTICS_REDIS_CLUSTER',
        credentialType: 'REDIS',
        description: 'Redis 8 stream cluster password & ACL token',
        payload: {
          host: '10.28.4.50',
          port: '6379',
          username: 'default',
          password: `rds_${randomBytes(12).toString('hex')}`,
        },
      },
      {
        tenantId: org1.id,
        projectId: projAnalytics.id,
        env: 'production',
        folderPath: 'data/pipelines',
        name: 'EVENTS_MONGO_ATLAS',
        credentialType: 'MONGODB',
        description: 'Telemetry event ingestion cluster URI & credentials',
        payload: {
          connectionUri: 'mongodb+srv://ingest_svc:demo@analytics.internal/events',
          username: 'ingest_svc',
          password: `mng_${randomBytes(12).toString('hex')}`,
          database: 'events',
        },
      },
      {
        tenantId: org1.id,
        projectId: projAnalytics.id,
        env: 'development',
        folderPath: '',
        name: 'GCP_BIGQUERY_SA',
        credentialType: 'GCP',
        description: 'GCP BigQuery export service account credentials',
        payload: {
          projectId: 'acme-analytics-demo',
          clientEmail: 'bq-exporter@acme-analytics-demo.iam.gserviceaccount.com',
          privateKeyId: randomBytes(8).toString('hex'),
          serviceAccountJson: '{"type":"service_account","project_id":"acme-analytics-demo"}',
        },
      },
      // Nimbus SaaS Platform
      {
        tenantId: org2.id,
        projectId: projPortal.id,
        env: 'production',
        folderPath: 'edge/cloudflare',
        name: 'CLOUDFLARE_EDGE_DNS',
        credentialType: 'CLOUDFLARE',
        description: 'Cloudflare Zone & Workers deployment API token',
        payload: {
          accountId: 'cf-acc-982341',
          zoneId: 'cf-zone-edge-01',
          apiToken: `cf_${randomBytes(18).toString('hex')}`,
        },
      },
      {
        tenantId: org2.id,
        projectId: projPortal.id,
        env: 'production',
        folderPath: 'edge/cloudflare',
        name: 'SSO_OIDC_CLIENT',
        credentialType: 'OAUTH',
        description: 'Enterprise SSO OIDC client secret',
        payload: {
          clientId: 'nimbus-edge-sso-client',
          clientSecret: `oidc_${randomBytes(16).toString('hex')}`,
          issuerUrl: 'https://auth.nimbus-demo.local',
        },
      },
      {
        tenantId: org2.id,
        projectId: projPortal.id,
        env: 'production',
        folderPath: 'ci/runners',
        name: 'GITHUB_RELEASE_BOT',
        credentialType: 'GITHUB',
        description: 'GitHub fine-grained release runner token',
        payload: {
          username: 'nimbus-release-bot',
          token: `ghp_demo_${randomBytes(16).toString('hex')}`,
          scopes: 'repo,write:packages',
        },
      },
      {
        tenantId: org2.id,
        projectId: projPortal.id,
        env: 'production',
        folderPath: 'ci/runners',
        name: 'TERRAFORM_CLOUD_RUN',
        credentialType: 'TERRAFORM',
        description: 'Terraform Cloud team workspace automation token',
        payload: {
          organization: 'nimbus-infra',
          workspace: 'edge-prod',
          token: `tfc_${randomBytes(16).toString('hex')}`,
        },
      },
      {
        tenantId: org2.id,
        projectId: projPortal.id,
        env: 'staging',
        folderPath: '',
        name: 'SMTP_POSTMARK_RELAY',
        credentialType: 'SMTP',
        description: 'Transactional email relay credentials',
        payload: {
          host: 'smtp.postmarkapp.com',
          port: '587',
          username: 'pm_demo_key',
          password: `pm_${randomBytes(12).toString('hex')}`,
        },
      },
      {
        tenantId: org2.id,
        projectId: projPortal.id,
        env: 'development',
        folderPath: '',
        name: 'DEV_GATEWAY_API_KEY',
        credentialType: 'API_KEY',
        description: 'Local gateway bearer API key',
        payload: {
          provider: 'Internal Edge Gateway',
          apiKey: `ivk_demo_${randomBytes(14).toString('hex')}`,
          headerName: 'Authorization',
        },
      },
    ];

    const createdSecretMap: Record<string, { id: string; tenantId: string; projectId: string }> = {};

    for (const spec of credentialSpecs) {
      const created = await secretService.createSecret(spec.tenantId, spec.env, {
        name: spec.name,
        value: JSON.stringify(spec.payload),
        payload: spec.payload,
        credentialType: spec.credentialType,
        folderPath: spec.folderPath,
        description: spec.description,
        metadata: spec.metadata,
        ownerId: superAdminUserId,
        projectId: spec.projectId,
      });

      if (spec.mutateV2) {
        const rotatedPayload = {
          ...spec.payload,
          ...(spec.payload.password ? { password: `${spec.payload.password}_v2` } : {}),
          ...(spec.payload.STRIPE_API_KEY ? { STRIPE_API_KEY: `sk_live_rotated_${randomBytes(10).toString('hex')}` } : {}),
          ...(spec.payload.secretAccessKey ? { secretAccessKey: randomBytes(20).toString('base64') } : {}),
        };
        await secretService.updateSecretById(
          spec.tenantId,
          created.id,
          {
            value: JSON.stringify(rotatedPayload),
            payload: rotatedPayload,
            changeNote: 'Scheduled demo credential rotation (v2 active)',
          },
          spec.projectId,
          superAdminUserId,
        );
      }

      createdSecretMap[spec.name] = {
        id: created.id,
        tenantId: spec.tenantId,
        projectId: spec.projectId,
      };
    }

    // 7. Create Micro-Level Shares, Folder Share & External Burn-After-Reading Share Link
    const in48h = new Date(Date.now() + 48 * 60 * 60 * 1000);
    const in7d = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);

    const roSecret = createdSecretMap['READONLY_REPORT_DB_USER'];
    const pgSecret = createdSecretMap['PAYMENTS_PRIMARY_PG'];
    const cfSecret = createdSecretMap['CLOUDFLARE_EDGE_DNS'];

    let sharesCreated = 0;

    if (roSecret) {
      await prisma.credentialShare.create({
        data: {
          secretId: roSecret.id,
          tenantId: org1.id,
          projectId: projPayments.id,
          sharedWithUserId: dbReadUser.id,
          sharedByUserId: superAdminUserId,
          permission: 'READ',
          expiresAt: in48h,
          note: 'Server-9 DB read-only reporting access (48h window)',
        },
      });
      sharesCreated++;
    }

    if (pgSecret) {
      await prisma.credentialShare.create({
        data: {
          secretId: pgSecret.id,
          tenantId: org1.id,
          projectId: projPayments.id,
          sharedWithUserId: sreUser.id,
          sharedByUserId: superAdminUserId,
          permission: 'WRITE',
          expiresAt: in7d,
          note: 'Incident response failover write access',
        },
      });
      sharesCreated++;
    }

    if (cfSecret) {
      // Also demonstrate a shared credential received in Shared With Me
      await prisma.credentialShare.create({
        data: {
          secretId: cfSecret.id,
          tenantId: org2.id,
          projectId: projPortal.id,
          sharedWithUserId: superAdminUserId,
          sharedByUserId: devopsUser.id,
          permission: 'READ',
          expiresAt: in7d,
          note: 'Shared DNS edge token for cross-team review',
        },
      });
      sharesCreated++;

      await prisma.externalShareLink.create({
        data: {
          secretId: cfSecret.id,
          tenantId: org2.id,
          projectId: projPortal.id,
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

    await prisma.folderShare.create({
      data: {
        tenantId: org1.id,
        projectId: projAnalytics.id,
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

    // 8. Create JIT Access Requests (PENDING + APPROVED)
    await prisma.accessRequest.createMany({
      data: [
        {
          tenantId: org1.id,
          projectId: projPayments.id,
          requesterUserId: dbReadUser.id,
          requestedRole: 'EDITOR',
          durationHours: 4,
          reason: 'INC-408: Hotfix schema index verification on payments_prod',
          status: 'PENDING',
        },
        {
          tenantId: org1.id,
          projectId: projAnalytics.id,
          requesterUserId: sreUser.id,
          requestedRole: 'ADMIN',
          durationHours: 8,
          reason: 'CHG-112: Rotate Redis cluster ACL & Grafana token',
          status: 'APPROVED',
          reviewedById: superAdminUserId,
          reviewedAt: new Date(),
          expiresAt: new Date(Date.now() + 8 * 3600 * 1000),
        },
      ],
    });

    // 9. Create Machine Identity Passports with IP/Subnet bindings
    await prisma.machineIdentity.createMany({
      data: [
        {
          tenantId: org1.id,
          projectId: projPayments.id,
          name: `k8s-prod-injector-${suffix}`,
          scopes: ['production:read', 'staging:read'],
          allowedIps: ['10.0.0.0/8', '192.168.1.0/24'],
          tokenHash: createHash('sha256').update(randomBytes(32)).digest('hex'),
          isActive: true,
          expiresAt: in7d,
        },
        {
          tenantId: org2.id,
          projectId: projPortal.id,
          name: `github-actions-ci-${suffix}`,
          scopes: ['*:read'],
          allowedIps: ['192.168.1.0/24'],
          tokenHash: createHash('sha256').update(randomBytes(32)).digest('hex'),
          isActive: true,
          expiresAt: in7d,
        },
      ],
    });

    // 10. Create Demo Alert Webhook Channels (paused by default so no real HTTP traffic fires unconfigured)
    await prisma.webhookEndpoint.createMany({
      data: [
        {
          tenantId: org1.id,
          name: '#secops-fintech-slack (Demo)',
          channelType: 'SLACK',
          url: 'https://hooks.slack.com/services/T000DEMO/B000DEMO/InfraVaultDemo',
          events: ['CREATE', 'UPDATE', 'ROTATE', 'DELETE', 'LOGIN_FAILED', 'PASSPORT_IP_DENIED'],
          signingSecret: `whsec_${randomBytes(24).toString('hex')}`,
          isActive: false,
        },
        {
          tenantId: org1.id,
          name: 'SRE Google Chat Room (Demo)',
          channelType: 'GOOGLE_CHAT',
          url: 'https://chat.googleapis.com/v1/spaces/DEMO_SPACE/messages?key=demo&token=demo',
          events: ['*'],
          signingSecret: `whsec_${randomBytes(24).toString('hex')}`,
          isActive: false,
        },
      ],
    });

    // 11. Write rich HMAC-chained audit entries for demo timeline
    await safeLogAuditEvent({
      tenantId: org1.id,
      projectId: projPayments.id,
      actorId: superAdminUserId,
      actorType: 'USER',
      action: 'DEMO_DATA_LOADED',
      resourceType: 'SYSTEM_SETTING',
      resourceId: org1.id,
      metadata: {
        organizationsCreated: 2,
        projectsCreated: 3,
        credentialsCreated: credentialSpecs.length,
        demoUsersCreated,
      },
    });

    await clearAllCaches([org1.id, org2.id]);

    return {
      organizationsCreated: 2,
      projectsCreated: 3,
      credentialsCreated: credentialSpecs.length,
      foldersCreated: folderSpecs.length,
      demoUsersCreated,
      sharesCreated,
      passportsCreated: 2,
      jitRequestsCreated: 2,
      webhooksCreated: 2,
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
      deletedExtLinks,
      deletedAuditLogs,
      totalUsers,
    ] = await Promise.all([
      prisma.tenant.count(),
      prisma.project.count(),
      prisma.secret.count(),
      prisma.credentialShare.count(),
      prisma.folderShare.count(),
      prisma.externalShareLink.count(),
      prisma.auditLog.count(),
      prisma.user.count(),
    ]);

    const txResult = await prisma.$transaction(async tx => {
      await tx.auditLog.deleteMany({});
      await tx.externalShareLink.deleteMany({});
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
        await tx.systemSetting.deleteMany({});
        await tx.user.deleteMany({});
        return null;
      }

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
      deletedShares: deletedCredShares + deletedFolderShares + deletedExtLinks,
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
