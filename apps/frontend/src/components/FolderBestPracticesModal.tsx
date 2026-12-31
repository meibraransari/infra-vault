'use client';

import CloseButton from '@/components/CloseButton';
import { IconFolderOpen, IconPlus, VaultFolderIcon } from '@/components/kv-icons';

interface FolderBlueprint {
  path: string;
  parentPath: string;
  folderName: string;
  serviceType: string;
  purpose: string;
  examples: string[];
  badge: string;
}

const SERVICE_BLUEPRINTS: FolderBlueprint[] = [
  {
    path: 'api',
    parentPath: '',
    folderName: 'api',
    serviceType: 'Application / Microservice',
    purpose: 'Core backend runtime environment variables, JWT signing keys, webhook & billing secrets',
    examples: ['JWT_SECRET', 'STRIPE_API_KEY', 'INTERNAL_HMAC_KEY'],
    badge: 'App Core',
  },
  {
    path: 'database/postgres',
    parentPath: 'database',
    folderName: 'postgres',
    serviceType: 'PostgreSQL',
    purpose: 'Primary relational database connection strings isolated from cache or analytics stores',
    examples: ['PG_PRIMARY_RW', 'PG_ANALYTICS_RO', 'PG_MIGRATION_USER'],
    badge: 'Database',
  },
  {
    path: 'database/redis',
    parentPath: 'database',
    folderName: 'redis',
    serviceType: 'Redis Cache / Queue',
    purpose: 'Session store, rate-limit Redis URI, and background queue credentials',
    examples: ['REDIS_MAIN', 'REDIS_QUEUE_PASSWORD'],
    badge: 'Cache',
  },
  {
    path: 'cloud/aws',
    parentPath: 'cloud',
    folderName: 'aws',
    serviceType: 'AWS IAM / S3 / KMS',
    purpose: 'Cloud provider access keys, S3 bucket credentials, and SES SMTP credentials',
    examples: ['AWS_S3_MEDIA_KEY', 'AWS_SES_SMTP', 'AWS_KMS_SIGNER'],
    badge: 'Cloud',
  },
  {
    path: 'cloud/cloudflare',
    parentPath: 'cloud',
    folderName: 'cloudflare',
    serviceType: 'Cloudflare DNS / WAF',
    purpose: 'Zone tokens, R2 storage keys, and Zero-Trust tunnel credentials',
    examples: ['CF_DNS_API_TOKEN', 'CF_R2_ACCESS_KEY'],
    badge: 'Edge / DNS',
  },
  {
    path: 'kubernetes/ingress',
    parentPath: 'kubernetes',
    folderName: 'ingress',
    serviceType: 'K8s Cluster & TLS',
    purpose: 'Cluster kubeconfigs, TLS wildcard certificates, and private OCI image pull secrets',
    examples: ['K8S_PROD_KUBECONFIG', 'TLS_WILDCARD_CERT', 'GHCR_PULL_SECRET'],
    badge: 'Kubernetes',
  },
  {
    path: 'monitoring/observability',
    parentPath: 'monitoring',
    folderName: 'observability',
    serviceType: 'Grafana / Datadog / PagerDuty',
    purpose: 'Dashboards, APM API keys, Slack/Teams alert webhooks, and PagerDuty routing keys',
    examples: ['GRAFANA_ADMIN', 'DATADOG_API_KEY', 'PAGERDUTY_ROUTING_KEY'],
    badge: 'Observability',
  },
  {
    path: 'servers/bastion',
    parentPath: 'servers',
    folderName: 'bastion',
    serviceType: 'SSH / VPN Bastion Host',
    purpose: 'Ed25519 SSH keypairs, WireGuard peer configs, and hardware/firewall SNMPv3 credentials',
    examples: ['SSH_BASTION_ROOT', 'WIREGUARD_ADMIN_PEER'],
    badge: 'Infra Access',
  },
  {
    path: 'ci-cd/pipelines',
    parentPath: 'ci-cd',
    folderName: 'pipelines',
    serviceType: 'GitHub Actions / Terraform',
    purpose: 'Deployment tokens, Terraform state backend creds, and scoped iv-run.sh passports',
    examples: ['GH_DEPLOY_PAT', 'TERRAFORM_CLOUD_TOKEN'],
    badge: 'CI / CD',
  },
];

const ENV_RECOMMENDATIONS: Array<{
  slug: string;
  icon: string;
  title: string;
  protection: string;
  protectedTone?: boolean;
  rule: React.ReactNode;
}> = [
  {
    slug: 'development',
    icon: '🌿',
    title: 'Development',
    protection: 'Unlocked',
    rule: 'Local sandbox & test credentials only. Never copy live production customer keys here.',
  },
  {
    slug: 'quality',
    icon: '🧪',
    title: 'Quality (QA)',
    protection: 'Unlocked',
    rule: 'Automated E2E test suites & synthetic service accounts rotated on CI schedules.',
  },
  {
    slug: 'staging',
    icon: '🚀',
    title: 'Staging',
    protection: 'Review Mode',
    rule: (
      <>
        Mirror exact Production folder structure (<code>api</code>, <code>database/postgres</code>,{' '}
        <code>kubernetes/ingress</code>) for zero-drift Compare Envs parity.
      </>
    ),
  },
  {
    slug: 'production',
    icon: '🛡️',
    title: 'Production',
    protection: '🔒 Protected Lock ON',
    protectedTone: true,
    rule: (
      <>
        Strict least-privilege RBAC + Dual-Control JIT + IP-bound Machine Passports +{' '}
        <code>rotationDays &lt;= 90</code>.
      </>
    ),
  },
];

export default function FolderBestPracticesModal({
  open,
  activeEnv,
  onClose,
  onUseTemplate,
}: {
  open: boolean;
  activeEnv: string;
  onClose: () => void;
  onUseTemplate: (parentPath: string, folderName: string, serviceType: string) => void;
}) {
  if (!open) return null;

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div
        className="modal"
        style={{ maxWidth: 940, width: '96vw', maxHeight: '90vh', overflowY: 'auto' }}
        onClick={e => e.stopPropagation()}
      >
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'flex-start',
            gap: 'var(--space-md)',
            paddingBottom: 'var(--space-md)',
            borderBottom: '1px solid var(--border-subtle)',
            marginBottom: 'var(--space-md)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.7rem' }}>
            <span className="vault-folder-icon-wrap" style={{ width: 34, height: 34 }} aria-hidden="true">
              <IconFolderOpen size={18} />
            </span>
            <div>
              <h3 style={{ margin: 0, fontSize: '1.08rem' }}>
                📘 Environments &amp; Folder Hierarchy Best Practices
              </h3>
              <p style={{ margin: '0.2rem 0 0', fontSize: '0.78rem', color: 'var(--outline)' }}>
                Recommended enterprise structure across environments, servers, databases, cloud, Kubernetes &amp; CI/CD — currently targeting <code style={{ color: 'var(--primary)' }}>{activeEnv}</code>.
              </p>
            </div>
          </div>
          <CloseButton onClick={onClose} label="Close best practices guide" />
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
          {/* 1. Standard Environments */}
          <div>
            <div style={{ fontSize: '0.78rem', fontWeight: 700, color: 'var(--primary)', marginBottom: '0.5rem', letterSpacing: '0.03em' }}>
              ① MIRROR IDENTICAL FOLDER TREES ACROSS ENVIRONMENTS
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(215px, 1fr))', gap: '0.6rem' }}>
              {ENV_RECOMMENDATIONS.map(env => (
                <div
                  key={env.slug}
                  className="surface-item"
                  style={{
                    padding: '0.78rem',
                    minWidth: 0,
                    overflow: 'hidden',
                    borderColor: activeEnv === env.slug ? 'rgba(45, 212, 191, 0.45)' : undefined,
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
                    <span style={{ fontWeight: 700, fontSize: '0.84rem', color: '#fff' }}>
                      {env.icon} {env.title}
                    </span>
                    <span
                      className={`badge ${env.protectedTone ? 'badge-warning' : ''}`}
                      style={{ fontSize: '0.64rem', whiteSpace: 'nowrap', maxWidth: '100%' }}
                    >
                      {env.protection}
                    </span>
                  </div>
                  <p style={{ margin: '0.42rem 0 0', fontSize: '0.73rem', color: 'var(--on-surface-variant)', lineHeight: 1.48 }}>
                    {env.rule}
                  </p>
                </div>
              ))}
            </div>
          </div>

          {/* 2. Blueprint Hierarchy Tree */}
          <div
            style={{
              padding: '0.85rem 1rem',
              borderRadius: 'var(--radius-md)',
              background: 'var(--surface-container-lowest)',
              border: '1px solid var(--border-subtle)',
            }}
          >
            <div style={{ fontSize: '0.78rem', fontWeight: 700, color: '#7dd3fc', marginBottom: '0.45rem' }}>
              ② RECOMMENDED MULTI-SERVICE TREE BLUEPRINT (COPYABLE PATTERN)
            </div>
            <pre
              style={{
                margin: 0,
                fontFamily: 'var(--font-mono)',
                fontSize: '0.74rem',
                lineHeight: 1.55,
                color: '#cbd5e1',
                overflowX: 'auto',
              }}
            >{`🏢 Organization (e.g. Acme FinTech)
 └── 📁 Project (e.g. Payment Gateway Core)
      ├── 🌿 development / 🧪 quality / 🚀 staging / 🛡️ production
      │    ├── 📂 api                     → JWT_SECRET, STRIPE_API_KEY, OAUTH_CLIENT
      │    ├── 📂 database
      │    │    ├── 📂 postgres           → PG_PRIMARY_RW, PG_REPLICA_RO
      │    │    └── 📂 redis              → REDIS_SESSION, REDIS_QUEUE
      │    ├── 📂 cloud
      │    │    ├── 📂 aws                → AWS_S3_MEDIA, AWS_SES_SMTP
      │    │    └── 📂 cloudflare         → CF_DNS_TOKEN, CF_R2_KEY
      │    ├── 📂 kubernetes
      │    │    └── 📂 ingress            → K8S_KUBECONFIG, TLS_CERT, REGISTRY_PAT
      │    ├── 📂 monitoring
      │    │    └── 📂 observability      → GRAFANA_ADMIN, DATADOG_KEY, PAGERDUTY_KEY
      │    ├── 📂 servers
      │    │    └── 📂 bastion            → SSH_ED25519_ROOT, WIREGUARD_VPN
      │    └── 📂 ci-cd
      │         └── 📂 pipelines          → GITHUB_DEPLOY_PAT, TERRAFORM_TOKEN`}</pre>
          </div>

          {/* 3. Clickable Service Folder Templates */}
          <div>
            <div style={{ fontSize: '0.78rem', fontWeight: 700, color: 'var(--primary)', marginBottom: '0.5rem' }}>
              ③ ONE-CLICK FOLDER TEMPLATES (CREATE DIRECTLY IN <code>{activeEnv.toUpperCase()}</code>)
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(255px, 1fr))', gap: '0.6rem' }}>
              {SERVICE_BLUEPRINTS.map(bp => (
                <div
                  key={bp.path}
                  className="surface-item"
                  style={{
                    padding: '0.78rem',
                    minWidth: 0,
                    overflow: 'hidden',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.4rem',
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                    <code style={{ fontWeight: 700, fontSize: '0.8rem', color: '#fff', wordBreak: 'break-word', display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                      <VaultFolderIcon size="xs" open />
                      <span>{bp.path}</span>
                    </code>
                    <span className="badge badge-primary" style={{ fontSize: '0.64rem', flexShrink: 0 }}>{bp.badge}</span>
                  </div>
                  <div style={{ fontSize: '0.73rem', color: 'var(--on-surface-variant)', lineHeight: 1.45 }}>
                    {bp.purpose}
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.25rem' }}>
                    {bp.examples.map(ex => (
                      <span
                        key={ex}
                        className="badge"
                        style={{ fontFamily: 'var(--font-mono)', fontSize: '0.63rem', color: 'var(--outline)' }}
                      >
                        {ex}
                      </span>
                    ))}
                  </div>
                  <div style={{ marginTop: 'auto', paddingTop: 4, display: 'flex', justifyContent: 'flex-end' }}>
                    <button
                      type="button"
                      className="vault-scope-btn accent"
                      style={{ fontSize: '0.72rem', padding: '0.22rem 0.55rem' }}
                      onClick={() => onUseTemplate(bp.parentPath, bp.folderName, bp.serviceType)}
                    >
                      <IconPlus size={12} /> Create <code>{bp.path}</code>
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* 4. Golden Rules for Micro-Sharing & Compare Envs */}
          <div
            style={{
              padding: '0.75rem 0.95rem',
              borderRadius: 'var(--radius-md)',
              background: 'rgba(13, 148, 136, 0.08)',
              border: '1px solid rgba(45, 212, 191, 0.28)',
              fontSize: '0.77rem',
              color: 'var(--on-surface-variant)',
              lineHeight: 1.55,
            }}
          >
            <strong style={{ color: 'var(--primary)' }}>🛡️ Zero-Trust Golden Rules:</strong>
            <ul style={{ margin: '0.35rem 0 0', paddingLeft: '1.15rem' }}>
              <li>
                <strong>Share at the lowest sub-folder needed:</strong> Granting a contractor access to <code>database/postgres</code> exposes only Postgres secrets — never parent folders, <code>database/redis</code>, or cloud keys.
              </li>
              <li>
                <strong>Keep credential names identical across environments:</strong> Using the same secret names (e.g. <code>PG_PRIMARY_RW</code>) in <code>development</code>, <code>staging</code>, and <code>production</code> enables instant parity checks inside <strong>⚖️ Compare Envs</strong>.
              </li>
              <li>
                <strong>Pair with Machine Passports:</strong> Applications running via <code>scripts/iv-run.sh</code> can scope runtime secret bundles directly to <code>--env production --folder api</code> without storing <code>.env</code> files on disk.
              </li>
            </ul>
          </div>
        </div>

        <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 'var(--space-lg)', paddingTop: 'var(--space-sm)', borderTop: '1px solid var(--border-subtle)' }}>
          <button type="button" className="btn btn-primary" onClick={onClose}>
            Got It — Back to Vault Explorer
          </button>
        </div>
      </div>
    </div>
  );
}
