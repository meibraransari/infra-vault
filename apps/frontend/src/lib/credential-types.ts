export interface CredentialFieldDef {
  key: string;
  label: string;
  placeholder?: string;
  type?: 'text' | 'password' | 'textarea' | 'number';
  required?: boolean;
}

export interface CredentialTypeDef {
  id: string;
  label: string;
  shortLabel: string;
  emoji: string;
  category: 'Cloud' | 'Database' | 'DevOps' | 'Access' | 'App';
  color: string;
  fields: CredentialFieldDef[];
}

export const CREDENTIAL_TYPE_CATALOG: CredentialTypeDef[] = [
  {
    id: 'ENV_VAR',
    label: 'Environment Variable',
    shortLabel: 'Env Var',
    emoji: '🧩',
    category: 'App',
    color: '#38dcc9',
    fields: [
      { key: 'value', label: 'Value', placeholder: 'postgres://localhost/mydb or sk-live-...', type: 'password', required: true },
    ],
  },
  {
    id: 'SSH_KEY',
    label: 'SSH / Server Key',
    shortLabel: 'SSH',
    emoji: '🔑',
    category: 'Access',
    color: '#f59e0b',
    fields: [
      { key: 'host', label: 'Server Host / IP', placeholder: '10.0.12.9 or prod-node-9.internal', required: true },
      { key: 'port', label: 'SSH Port', placeholder: '22', type: 'number' },
      { key: 'username', label: 'Username', placeholder: 'ubuntu / root', required: true },
      { key: 'privateKey', label: 'Private Key (PEM / OpenSSH)', placeholder: '-----BEGIN OPENSSH PRIVATE KEY-----', type: 'textarea' },
      { key: 'passphrase', label: 'Key Passphrase', placeholder: 'Optional', type: 'password' },
      { key: 'password', label: 'Password (if password auth)', placeholder: 'Optional', type: 'password' },
    ],
  },
  {
    id: 'PASSWORD',
    label: 'Login / Password',
    shortLabel: 'Password',
    emoji: '🔐',
    category: 'Access',
    color: '#60a5fa',
    fields: [
      { key: 'username', label: 'Username / Email', placeholder: 'admin', required: true },
      { key: 'password', label: 'Password', placeholder: '••••••••••••', type: 'password', required: true },
      { key: 'url', label: 'Login URL', placeholder: 'https://panel.internal' },
      { key: 'notes', label: 'Notes', placeholder: 'MFA / jump host instructions', type: 'textarea' },
    ],
  },
  {
    id: 'API_KEY',
    label: 'API Key / Token',
    shortLabel: 'API Key',
    emoji: '⚡',
    category: 'App',
    color: '#a78bfa',
    fields: [
      { key: 'apiKey', label: 'API Key / Bearer Token', placeholder: 'sk_live_...', type: 'password', required: true },
      { key: 'endpoint', label: 'Base Endpoint', placeholder: 'https://api.service.com/v1' },
      { key: 'headerName', label: 'Auth Header', placeholder: 'Authorization or X-API-Key' },
      { key: 'notes', label: 'Scope / Notes', placeholder: 'Rate limit / scopes' },
    ],
  },
  {
    id: 'AWS',
    label: 'AWS IAM Credentials',
    shortLabel: 'AWS',
    emoji: '☁️',
    category: 'Cloud',
    color: '#fb923c',
    fields: [
      { key: 'accessKeyId', label: 'AWS Access Key ID', placeholder: 'AKIA...', required: true },
      { key: 'secretAccessKey', label: 'AWS Secret Access Key', placeholder: '••••••••', type: 'password', required: true },
      { key: 'region', label: 'Default Region', placeholder: 'us-east-1' },
      { key: 'accountId', label: 'AWS Account ID', placeholder: '123456789012' },
      { key: 'roleArn', label: 'IAM Role ARN', placeholder: 'arn:aws:iam::123456789012:role/deploy' },
      { key: 'sessionToken', label: 'Session Token (STS)', placeholder: 'Optional', type: 'password' },
    ],
  },
  {
    id: 'GCP',
    label: 'Google Cloud (GCP)',
    shortLabel: 'GCP',
    emoji: '🌐',
    category: 'Cloud',
    color: '#34d399',
    fields: [
      { key: 'projectId', label: 'GCP Project ID', placeholder: 'infra-prod-412', required: true },
      { key: 'clientEmail', label: 'Service Account Email', placeholder: 'sa@project.iam.gserviceaccount.com' },
      { key: 'serviceAccountJson', label: 'Service Account Key JSON', placeholder: '{"type": "service_account", ...}', type: 'textarea', required: true },
    ],
  },
  {
    id: 'AZURE',
    label: 'Microsoft Azure',
    shortLabel: 'Azure',
    emoji: '🟦',
    category: 'Cloud',
    color: '#38bdf8',
    fields: [
      { key: 'tenantId', label: 'Directory (Tenant) ID', placeholder: 'xxxxxxxx-xxxx-...', required: true },
      { key: 'clientId', label: 'Application (Client) ID', placeholder: 'xxxxxxxx-xxxx-...', required: true },
      { key: 'clientSecret', label: 'Client Secret', placeholder: '••••••••', type: 'password', required: true },
      { key: 'subscriptionId', label: 'Subscription ID', placeholder: 'xxxxxxxx-xxxx-...' },
    ],
  },
  {
    id: 'POSTGRES',
    label: 'PostgreSQL Database',
    shortLabel: 'PostgreSQL',
    emoji: '🐘',
    category: 'Database',
    color: '#60a5fa',
    fields: [
      { key: 'host', label: 'Host', placeholder: 'db-server-9.internal', required: true },
      { key: 'port', label: 'Port', placeholder: '5432', type: 'number' },
      { key: 'database', label: 'Database Name', placeholder: 'production_db', required: true },
      { key: 'username', label: 'Username', placeholder: 'readonly_user', required: true },
      { key: 'password', label: 'Password', placeholder: '••••••••', type: 'password', required: true },
      { key: 'sslMode', label: 'SSL Mode', placeholder: 'require / verify-full' },
      { key: 'uri', label: 'Connection URI', placeholder: 'postgresql://user:pass@host:5432/db', type: 'password' },
    ],
  },
  {
    id: 'MYSQL',
    label: 'MySQL / MariaDB',
    shortLabel: 'MySQL',
    emoji: '🐬',
    category: 'Database',
    color: '#fbbf24',
    fields: [
      { key: 'host', label: 'Host', placeholder: 'mysql.internal', required: true },
      { key: 'port', label: 'Port', placeholder: '3306', type: 'number' },
      { key: 'database', label: 'Database', placeholder: 'app_db', required: true },
      { key: 'username', label: 'Username', placeholder: 'app_user', required: true },
      { key: 'password', label: 'Password', placeholder: '••••••••', type: 'password', required: true },
      { key: 'uri', label: 'Connection URI', placeholder: 'mysql://user:pass@host:3306/db', type: 'password' },
    ],
  },
  {
    id: 'MONGODB',
    label: 'MongoDB',
    shortLabel: 'MongoDB',
    emoji: '🍃',
    category: 'Database',
    color: '#4ade80',
    fields: [
      { key: 'host', label: 'Cluster / Host', placeholder: 'cluster0.mongodb.net' },
      { key: 'database', label: 'Database', placeholder: 'analytics' },
      { key: 'username', label: 'Username', placeholder: 'mongo_admin' },
      { key: 'password', label: 'Password', placeholder: '••••••••', type: 'password' },
      { key: 'uri', label: 'SRV / Connection URI', placeholder: 'mongodb+srv://user:pass@cluster...', type: 'password', required: true },
    ],
  },
  {
    id: 'REDIS',
    label: 'Redis Cache / Queue',
    shortLabel: 'Redis',
    emoji: '🧠',
    category: 'Database',
    color: '#f87171',
    fields: [
      { key: 'host', label: 'Host', placeholder: 'redis-cluster.internal', required: true },
      { key: 'port', label: 'Port', placeholder: '6379', type: 'number' },
      { key: 'username', label: 'ACL Username', placeholder: 'default' },
      { key: 'password', label: 'Password / Auth Token', placeholder: '••••••••', type: 'password', required: true },
      { key: 'uri', label: 'Redis URL', placeholder: 'redis://:pass@host:6379/0', type: 'password' },
    ],
  },
  {
    id: 'GRAFANA',
    label: 'Grafana Observability',
    shortLabel: 'Grafana',
    emoji: '📊',
    category: 'DevOps',
    color: '#f97316',
    fields: [
      { key: 'url', label: 'Grafana URL', placeholder: 'https://grafana.internal', required: true },
      { key: 'serviceAccountToken', label: 'Service Account / API Token', placeholder: 'glsa_...', type: 'password' },
      { key: 'username', label: 'Admin / Viewer Username', placeholder: 'admin' },
      { key: 'password', label: 'Password', placeholder: '••••••••', type: 'password' },
      { key: 'orgId', label: 'Grafana Org ID', placeholder: '1' },
    ],
  },
  {
    id: 'KUBERNETES',
    label: 'Kubernetes Cluster',
    shortLabel: 'Kubernetes',
    emoji: '☸️',
    category: 'DevOps',
    color: '#60a5fa',
    fields: [
      { key: 'clusterName', label: 'Cluster Name', placeholder: 'eks-prod-us-east', required: true },
      { key: 'apiServer', label: 'API Server URL', placeholder: 'https://k8s.internal:6443' },
      { key: 'namespace', label: 'Namespace', placeholder: 'default' },
      { key: 'token', label: 'ServiceAccount Token', placeholder: 'eyJhbG...', type: 'password' },
      { key: 'kubeconfig', label: 'Kubeconfig YAML', placeholder: 'apiVersion: v1\nclusters: ...', type: 'textarea' },
    ],
  },
  {
    id: 'DOCKER_REGISTRY',
    label: 'Docker / Container Registry',
    shortLabel: 'Registry',
    emoji: '🐳',
    category: 'DevOps',
    color: '#38bdf8',
    fields: [
      { key: 'registryUrl', label: 'Registry URL', placeholder: 'ghcr.io or 12345.dkr.ecr.us-east-1.amazonaws.com', required: true },
      { key: 'username', label: 'Username', placeholder: 'robot$deploy', required: true },
      { key: 'password', label: 'Password / PAT', placeholder: '••••••••', type: 'password', required: true },
    ],
  },
  {
    id: 'TLS_CERT',
    label: 'TLS / SSL Certificate',
    shortLabel: 'TLS Cert',
    emoji: '🔒',
    category: 'DevOps',
    color: '#34d399',
    fields: [
      { key: 'domain', label: 'Domain / CN', placeholder: '*.internal.company.com', required: true },
      { key: 'certificatePem', label: 'Certificate (PEM)', placeholder: '-----BEGIN CERTIFICATE-----', type: 'textarea', required: true },
      { key: 'privateKeyPem', label: 'Private Key (PEM)', placeholder: '-----BEGIN PRIVATE KEY-----', type: 'textarea', required: true },
      { key: 'caChainPem', label: 'CA Chain (PEM)', placeholder: 'Optional', type: 'textarea' },
    ],
  },
  {
    id: 'OAUTH',
    label: 'OAuth 2.0 / OIDC Client',
    shortLabel: 'OAuth',
    emoji: '🪪',
    category: 'App',
    color: '#c084fc',
    fields: [
      { key: 'provider', label: 'Provider', placeholder: 'GitHub / Okta / Google' },
      { key: 'clientId', label: 'Client ID', placeholder: 'client_...', required: true },
      { key: 'clientSecret', label: 'Client Secret', placeholder: '••••••••', type: 'password', required: true },
      { key: 'redirectUri', label: 'Redirect URI', placeholder: 'https://app.company.com/callback' },
    ],
  },
  {
    id: 'GENERIC',
    label: 'Generic Infra Secret',
    shortLabel: 'Generic',
    emoji: '📦',
    category: 'DevOps',
    color: '#94a3b8',
    fields: [
      { key: 'value', label: 'Secret Value / Payload', placeholder: 'Enter secret value...', type: 'textarea', required: true },
      { key: 'notes', label: 'Operational Notes', placeholder: 'Usage instructions' },
    ],
  },
];

export function getCredentialTypeDef(typeId?: string): CredentialTypeDef {
  return (
    CREDENTIAL_TYPE_CATALOG.find(t => t.id === typeId) || CREDENTIAL_TYPE_CATALOG[0]
  );
}
