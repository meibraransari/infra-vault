import type { CredentialType } from '../schemas/secret-schema';

const SECRET = 'replace-me';
const KEY_BLOCK = 'paste the whole key here, line breaks included';

/**
 * The fields of each credential type, as the forms of the web app show them. Its list is
 * apps/frontend/src/lib/credential-types.ts, and a test compares the two. The values are the
 * samples in the import template.
 */
const FIELDS: Record<CredentialType, { required: Record<string, string>; optional?: Record<string, string> }> = {
  ENV_VAR: { required: { value: SECRET } },
  SSH_KEY: {
    required: { host: '10.0.12.9', username: 'ubuntu' },
    optional: { port: '22', privateKey: KEY_BLOCK, passphrase: '', password: '' },
  },
  PASSWORD: {
    required: { username: 'admin', password: SECRET },
    optional: { url: 'https://panel.example.com', notes: '' },
  },
  API_KEY: {
    required: { apiKey: SECRET },
    optional: { endpoint: 'https://api.example.com/v1', headerName: 'Authorization', notes: '' },
  },
  AWS: {
    required: { accessKeyId: 'AKIAEXAMPLE', secretAccessKey: SECRET },
    optional: { region: 'us-east-1', accountId: '123456789012', roleArn: '', sessionToken: '' },
  },
  GCP: {
    required: { projectId: 'infra-prod-412', serviceAccountJson: 'paste the JSON key file here' },
    optional: { clientEmail: 'deploy@infra-prod-412.iam.gserviceaccount.com' },
  },
  AZURE: {
    required: { tenantId: 'directory-id', clientId: 'application-id', clientSecret: SECRET },
    optional: { subscriptionId: 'subscription-id' },
  },
  CLOUDFLARE: {
    required: { apiToken: SECRET },
    optional: { accountId: 'account-id', zoneId: 'zone-id', apiKey: '', email: 'ops@example.com' },
  },
  DIGITALOCEAN: {
    required: { apiToken: SECRET },
    optional: { spacesAccessKey: '', spacesSecretKey: '', region: 'nyc3' },
  },
  HASHICORP_VAULT: {
    required: { vaultAddr: 'https://vault.example.com:8200' },
    optional: { namespace: 'admin', roleId: '', secretId: '', token: SECRET },
  },
  POSTGRES: {
    required: { host: 'db.example.com', database: 'app', username: 'app_user', password: SECRET },
    optional: { port: '5432', sslMode: 'require', uri: '' },
  },
  MYSQL: {
    required: { host: 'mysql.example.com', database: 'app', username: 'app_user', password: SECRET },
    optional: { port: '3306', uri: '' },
  },
  MONGODB: {
    required: { uri: 'mongodb+srv://user:replace-me@cluster.example.com' },
    optional: { host: '', database: 'analytics', username: '', password: '' },
  },
  REDIS: {
    required: { host: 'redis.example.com', password: SECRET },
    optional: { port: '6379', username: 'default', uri: '' },
  },
  MSSQL: {
    required: { host: 'mssql.example.com', database: 'erp', username: 'app_svc', password: SECRET },
    optional: { port: '1433', uri: '' },
  },
  ORACLE: {
    required: { host: 'oracle.example.com', serviceName: 'ORCLPDB1', username: 'app_user', password: SECRET },
    optional: { port: '1521' },
  },
  ELASTICSEARCH: {
    required: { url: 'https://es.example.com:9200' },
    optional: { cloudId: '', username: 'elastic', password: SECRET, apiKey: '' },
  },
  KAFKA: {
    required: { bootstrapServers: 'kafka-1:9092,kafka-2:9092', username: 'producer', password: SECRET },
    optional: { securityProtocol: 'SASL_SSL', saslMechanism: 'SCRAM-SHA-512' },
  },
  RABBITMQ: {
    required: { host: 'mq.example.com', username: 'app', password: SECRET },
    optional: { port: '5672', vhost: '/', amqpUri: '' },
  },
  MINIO_S3: {
    required: { endpoint: 'https://s3.example.com:9000', accessKey: 'backup-writer', secretKey: SECRET },
    optional: { bucket: 'backups', region: 'us-east-1' },
  },
  GRAFANA: {
    required: { url: 'https://grafana.example.com' },
    optional: { serviceAccountToken: SECRET, username: '', password: '', orgId: '1' },
  },
  KUBERNETES: {
    required: { clusterName: 'prod-us-east' },
    optional: { apiServer: 'https://k8s.example.com:6443', namespace: 'default', token: SECRET, kubeconfig: '' },
  },
  DOCKER_REGISTRY: { required: { registryUrl: 'ghcr.io', username: 'deploy', password: SECRET } },
  TLS_CERT: {
    required: { domain: '*.example.com', certificatePem: 'paste the certificate here', privateKeyPem: KEY_BLOCK },
    optional: { caChainPem: '' },
  },
  GITHUB: {
    required: { token: SECRET },
    optional: { username: 'infra-bot', appId: '', privateKey: '', webhookSecret: '' },
  },
  GITLAB: {
    required: { url: 'https://gitlab.example.com', token: SECRET },
    optional: { runnerToken: '', deployKey: '' },
  },
  TERRAFORM: {
    required: { organization: 'infra-core', token: SECRET },
    optional: { host: 'app.terraform.io' },
  },
  JENKINS: {
    required: { url: 'https://ci.example.com', username: 'ci-deploy', apiToken: SECRET },
    optional: { secret: '' },
  },
  SMTP: {
    required: { host: 'smtp.example.com', username: 'mailer', password: SECRET },
    optional: { port: '587', fromAddress: 'noreply@example.com' },
  },
  SLACK_WEBHOOK: {
    required: { webhookUrl: 'https://hooks.slack.com/services/replace-me' },
    optional: { botToken: '', signingSecret: '', channel: '#ops-alerts' },
  },
  VPN_WIREGUARD: {
    required: { endpoint: 'vpn.example.com:51820', publicKey: 'public key', privateKey: SECRET },
    optional: { presharedKey: '', allowedIps: '10.10.0.0/16' },
  },
  SNMP_NETWORK: {
    required: { host: '192.168.1.1' },
    optional: { version: 'v3', community: '', username: 'netops', authPassphrase: SECRET, privPassphrase: SECRET },
  },
  OAUTH: {
    required: { clientId: 'client-id', clientSecret: SECRET },
    optional: { provider: 'Google', redirectUri: 'https://app.example.com/callback' },
  },
  LICENSE_KEY: {
    required: { product: 'Enterprise Server', licenseKey: SECRET },
    optional: { vendor: 'Example Inc.', seatCount: '25', expiresAt: '2027-12-31' },
  },
  GENERIC: { required: { value: SECRET }, optional: { notes: 'where this is used' } },
};

export const requiredFields = (type: CredentialType): string[] => Object.keys(FIELDS[type]?.required ?? {});

/** Field names with their samples, the required ones first. A type from an older version can be unknown. */
export const sampleFields = (type: CredentialType): Record<string, string> => ({
  ...FIELDS[type]?.required,
  ...FIELDS[type]?.optional,
});

export const fieldNames = (type: CredentialType): string[] => Object.keys(sampleFields(type));
