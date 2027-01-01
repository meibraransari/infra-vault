/** Infra Vault API client — type-safe HTTP client for the control plane */

import {
  bearerFor,
  configureRenewal,
  heldToken,
  isHeld,
  needsRenewal,
  renewAccessToken,
} from './session-token.ts';
import { saveFile } from './save-file';

export function getApiBase(): string {
  const configured = process.env.NEXT_PUBLIC_API_URL?.trim();
  const mode = configured?.toLowerCase();
  if (configured && mode !== 'auto' && mode !== 'same-origin') {
    return configured.replace(/\/+$/, '');
  }

  if (typeof window !== 'undefined') {
    // Behind the HTTPS gateway, the web app and the API share one address
    if (mode === 'same-origin') return window.location.origin;
    const apiPort = process.env.NEXT_PUBLIC_API_PORT || '8081';
    return `${window.location.protocol}//${window.location.hostname}:${apiPort}`;
  }

  return (
    process.env.INTERNAL_API_URL?.replace(/\/+$/, '') ||
    `http://127.0.0.1:${process.env.NEXT_PUBLIC_API_PORT || '8081'}`
  );
}

export interface TotpSetup {
  secret: string;
  otpauthUrl: string;
  qrDataUrl: string;
  enrollToken: string;
}

export interface ApiError extends Error {
  status?: number;
  code?: string;
  requiresTotp?: boolean;
  requiresTotpSetup?: boolean;
  totpSetup?: TotpSetup;
  /** Single sign-on: replaces the one-time code that was just used */
  ssoCode?: string;
}

interface ErrorBody {
  error?: string;
  /** What the server found wrong with each field of a form */
  details?: { formErrors?: string[]; fieldErrors?: Record<string, string[] | undefined> } | null;
  code?: string;
  /** Seconds after which the next attempt is accepted */
  retryAfter?: number;
  clientIp?: string;
  requiresTotp?: boolean;
  requiresTotpSetup?: boolean;
  totpSetup?: TotpSetup;
  ssoCode?: string;
}

interface FetchOptions {
  method?: string;
  body?: unknown;
  token?: string;
  /** Sent on a timer rather than by the user, so it must not keep the session alive. */
  background?: boolean;
}

// The server demands this header on routes that act on the session cookie alone.
const CSRF_HEADER = { 'X-InfraVault-CSRF': '1' };

const RENEWABLE_CODES = new Set(['TOKEN_INVALID', 'MEMBERSHIP_REMOVED']);

function announce(name: string, detail?: unknown): void {
  if (typeof window !== 'undefined') window.dispatchEvent(new CustomEvent(name, { detail }));
}

let askToConfirmIdentity: (() => Promise<boolean>) | null = null;

/** The signed-in area registers the dialog that opens when the server wants to know again who is there. */
export function setReauthenticationPrompt(prompt: (() => Promise<boolean>) | null): void {
  askToConfirmIdentity = prompt;
}

let askAboutAccount: ((message: string) => Promise<boolean>) | null = null;

/** The same for the question whether an account from outside the organization is the right person. */
export function setExistingAccountPrompt(prompt: ((message: string) => Promise<boolean>) | null): void {
  askAboutAccount = prompt;
}

configureRenewal(tenantId =>
  fetch(`${getApiBase()}/api/v1/auth/refresh`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...CSRF_HEADER },
    credentials: 'include',
    cache: 'no-store',
    body: JSON.stringify({ tenantId }),
  }),
);

async function readError(res: Response): Promise<ErrorBody> {
  try {
    return ((await res.clone().json()) as ErrorBody) || {};
  } catch {
    return {};
  }
}

/** Renew the access token. False means that the request it was for cannot be repeated. */
async function renew(): Promise<boolean> {
  const result = await renewAccessToken();
  if (result === 'signed-out') announce('infravault:unauthorized');
  if (result === 'changed') announce('infravault:session-changed');
  return result === 'renewed';
}

/** For answers of the gateway in front of the API, which come without a text for people. */
const GATEWAY_ANSWERS: Record<number, string> = {
  413: 'This is too large to send.',
  429: 'Too many requests. Please wait a moment and try again.',
  502: 'Infra Vault cannot be reached right now. Please try again in a moment.',
  503: 'Infra Vault cannot be reached right now. Please try again in a moment.',
  504: 'Infra Vault took too long to answer. Please try again in a moment.',
};

function describeLimit(seconds: number): string {
  const wait = seconds < 120 ? `${Math.ceil(seconds)} seconds` : `${Math.ceil(seconds / 60)} minutes`;
  return `Too many attempts. Please try again in ${wait}.`;
}

function describeError(res: Response, body: ErrorBody): string {
  if (res.status === 429 && body.retryAfter) return describeLimit(body.retryAfter);
  const summary = body.error || GATEWAY_ANSWERS[res.status] || `Request failed: ${res.status}`;
  const fields = Object.entries(body.details?.fieldErrors ?? {}).map(([field, problems]) => `${field}: ${problems?.[0]}`);
  const problems = [...(body.details?.formErrors ?? []), ...fields];
  return problems.length > 0 ? `${summary} – ${problems.join('; ')}` : summary;
}

function toApiError(res: Response, body: ErrorBody): ApiError {
  const err = new Error(describeError(res, body)) as ApiError;
  err.status = res.status;
  if (body.code) err.code = body.code;
  if (body.requiresTotp) err.requiresTotp = true;
  if (body.requiresTotpSetup) err.requiresTotpSetup = true;
  if (body.totpSetup) err.totpSetup = body.totpSetup;
  if (body.ssoCode) err.ssoCode = body.ssoCode;
  return err;
}

/** Send a request and return the successful response. Everything else is thrown as an ApiError. */
async function request(path: string, opts: FetchOptions = {}): Promise<Response> {
  const { token } = opts;

  let { body } = opts;

  const send = async (): Promise<Response> => {
    try {
      return await fetch(`${getApiBase()}${path}`, {
        method: opts.method || 'GET',
        headers: {
          'Content-Type': 'application/json',
          ...CSRF_HEADER,
          ...(opts.background ? { 'X-InfraVault-Background': '1' } : {}),
          ...(token ? { Authorization: `Bearer ${bearerFor(token)}` } : {}),
        },
        credentials: 'include',
        cache: 'no-store',
        body: body ? JSON.stringify(body) : undefined,
      });
    } catch (err) {
      if (token) announce('infravault:api-unreachable');
      throw err;
    }
  };

  if (token && needsRenewal(token)) await renew();
  let res = await send();

  if (token && res.status === 401 && isHeld(token) && RENEWABLE_CODES.has((await readError(res)).code || '')) {
    if (await renew()) res = await send();
  }
  if (token && res.status === 403 && askToConfirmIdentity && (await readError(res)).code === 'REAUTH_REQUIRED') {
    if (await askToConfirmIdentity()) res = await send();
  }
  if (token && res.status === 409 && askAboutAccount) {
    const question = await readError(res);
    if (question.code === 'EXISTING_ACCOUNT' && (await askAboutAccount(question.error || ''))) {
      body = { ...(body as object), confirmExistingAccount: true };
      res = await send();
    }
  }
  if (res.ok) return res;

  const problem = await readError(res);
  // A late answer to a token that is no longer in use says nothing about the present session.
  if (token && res.status === 401 && isHeld(token)) announce('infravault:unauthorized');
  if (token && [502, 503, 504].includes(res.status)) announce('infravault:api-unreachable');
  if (res.status === 403 && problem.code === 'IP_RESTRICTED') {
    announce('infravault:ip-restricted', { clientIp: problem.clientIp, message: problem.error });
  }
  if (res.status === 403 && problem.code === 'PASSWORD_CHANGE_REQUIRED') {
    announce('infravault:password-change-required');
  }
  throw toApiError(res, problem);
}

async function apiFetch<T>(path: string, opts: FetchOptions = {}): Promise<T> {
  const res = await request(path, opts);
  return (await res.json().catch(() => ({}))) as T;
}

// ─── Types ─────────────────────────────────────────────────────────────────

export interface ProjectMetadata {
  ownerTeam?: string;
  stack?: string;
  region?: string;
  repoUrl?: string;
  criticality?: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | string;
}

export interface ProjectSummary {
  id: string;
  name: string;
  slug: string;
  description?: string | null;
  environmentDefaults?: string[];
  metadata?: ProjectMetadata | null;
  tenantId?: string;
  role: string;
  /** The environments the user is limited to. Empty means all of them */
  allowedEnvironments?: string[];
  // What the user may do in this project. The server decides it by the rules it checks every request with
  canReveal?: boolean;
  canEdit?: boolean;
  canRotate?: boolean;
  canDelete?: boolean;
  /** Take the credentials out as a file */
  canExport?: boolean;
  /** Give, change and take back shares */
  canShare?: boolean;
  canManageFolders?: boolean;
  canManageEnvironments?: boolean;
  /** Environments, and folders together with the credentials in them */
  canDeleteEnvironments?: boolean;
  secretCount?: number;
  memberCount?: number;
  shareCount?: number;
  members?: Array<{ id: string; userId: string; email: string; role: string }>;
  createdAt?: string;
  updatedAt?: string;
}

export interface OrganizationSummary {
  id: string;
  name: string;
  slug?: string;
  description?: string | null;
  icon?: string;
  imageUrl?: string | null;
  role: string;
  customRoleId?: string | null;
  customRoleName?: string | null;
  permissions?: string[];
  /** Whether the user may share the whole organization and manage the shares of all its projects */
  canShare?: boolean;
  createdAt?: string;
  updatedAt?: string;
  counts?: {
    projects: number;
    memberships: number;
    secrets: number;
    credentialShares: number;
    folderShares: number;
  };
  projects?: ProjectSummary[];
}

export interface SecretMeta {
  id: string;
  name: string;
  credentialType: string;
  folderPath: string;
  description?: string | null;
  projectId?: string | null;
  version: number;
  environment: string;
  metadata?: Record<string, unknown> | null;
  sharedCount?: number;
  isShared?: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface VaultEnvironmentItem {
  id: string;
  name: string;
  slug: string;
  description?: string | null;
  icon?: string;
  color: string;
  isProtected: boolean;
  metadata?: {
    region?: string;
    cluster?: string;
    deploymentUrl?: string;
    ownerTeam?: string;
  } | null;
  sortOrder?: number;
  secretCount: number;
  folderCount: number;
  shareCount?: number;
  createdAt?: string;
  updatedAt?: string;
}

export interface VaultFolderItem {
  id: string;
  envSlug: string;
  path: string;
  description?: string | null;
  metadata?: {
    serverHost?: string;
    serviceType?: string;
    ownerTeam?: string;
    notes?: string;
  } | null;
  secretCount: number;
  totalSecretCount?: number;
  subfolderCount?: number;
  shareCount: number;
  createdAt?: string;
  updatedAt?: string;
}

export interface VaultSummary {
  project: ProjectSummary;
  environments: string[];
  environmentDetails?: VaultEnvironmentItem[];
  folders: string[];
  envCounts: Record<string, number>;
  typeCounts: Record<string, number>;
  totalCredentials: number;
}

export interface CredentialShareItem {
  id: string;
  permission: 'READ' | 'WRITE';
  expiresAt: string;
  revokedAt: string | null;
  note?: string | null;
  lastAccessedAt?: string | null;
  createdAt: string;
  sharedWithUser: { id: string; email: string };
  sharedByUser: { id: string; email: string };
  project?: { id: string; name: string } | null;
  secret?: {
    id: string;
    name: string;
    credentialType: string;
    folderPath: string;
    environment: string;
  };
}

export interface ReceivedShareItem {
  shareId: string;
  permission: 'READ' | 'WRITE';
  expiresAt: string;
  note?: string | null;
  lastAccessedAt?: string | null;
  sharedAt: string;
  sharedBy: { id: string; email: string };
  organization: { id: string; name: string; slug: string };
  project: { id: string; name: string; slug: string } | null;
  credential: {
    id: string;
    name: string;
    credentialType: string;
    folderPath: string;
    environment: string;
    description?: string | null;
    version: number;
    updatedAt: string;
  };
}

export interface UserProfile {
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
  totpEnabled?: boolean;
  mustChangePassword?: boolean;
  recoveryCodesRemaining?: number;
  createdAt?: string | null;
  updatedAt?: string | null;
}

export interface OrgMember {
  membershipId: string;
  userId: string;
  email: string;
  displayName?: string | null;
  jobTitle?: string | null;
  avatarIcon?: string | null;
  avatarUrl?: string | null;
  role: string;
  customRoleId?: string | null;
  customRoleName?: string | null;
  customRoleColor?: string | null;
  basePermissions?: string[] | null;
  grantedPermissions?: string[] | null;
  revokedPermissions?: string[] | null;
  permissions?: string[] | null;
  effectivePermissions?: string[] | null;
  /** MANUAL, or the directory (OIDC, LDAP, SCIM) that gave the role and can take it away again */
  roleSource?: string;
  /** Deactivated by the directory: still a member, but without any access */
  suspendedAt?: string | null;
  joinedAt: string;
}

export interface PermissionCatalogItem {
  key: string;
  group: string;
  label: string;
  description: string;
}

export interface RoleDefinition {
  id: string;
  name: string;
  slug: string;
  description?: string | null;
  baseRole: string;
  color: string;
  permissions: string[];
  isSystem: boolean;
  isCustomized?: boolean;
  memberCount: number;
  createdAt?: string;
  updatedAt?: string;
}

export interface SystemInfoResponse {
  timestamp: string;
  overallStatus: 'HEALTHY' | 'DEGRADED';
  services: {
    api: {
      status: 'HEALTHY' | 'DEGRADED';
      name: string;
      version: string;
      nodeVersion: string;
      platform: string;
      environment: string;
      uptimeSeconds: number;
      memoryMb: { rss: number; heapUsed: number; heapTotal: number };
      baseUrl: string;
    };
    web?: {
      status: 'HEALTHY' | 'DEGRADED';
      latencyMs: number | null;
      url: string;
      port: number;
      consoleLogEnabled: boolean;
      logLevel: string;
    };
    database: {
      status: 'HEALTHY' | 'DEGRADED';
      engine: string;
      latencyMs: number | null;
      counts: {
        organizations: number;
        projects: number;
        users: number;
        secrets: number;
        customRoles: number;
        auditLogs: number;
        systemSettings: number;
        totpEnrolledUsers?: number;
        activeSessions?: number;
      };
    };
    redis: {
      status: 'HEALTHY' | 'DEGRADED';
      latencyMs: number | null;
    };
    security: {
      encryptionAlgorithm: string;
      kekConfigured: boolean;
      hmacAuditChain: boolean;
      dedicatedAuditHmacSecret?: boolean;
      swaggerEnabled: boolean;
      allowPasswordLogin: boolean;
      allowOtpLogin?: boolean;
      oidcEnabled?: boolean;
      ldapEnabled?: boolean;
      requireTotp2fa?: boolean;
      requireStrongPassword?: boolean;
      allowSelfJitApproval?: boolean;
      maxJitDurationHours?: number;
      requirePassportIpAllowlist?: boolean;
      maxPassportTokenTtl?: string;
      vaultReadOnlyMode?: boolean;
      auditAutoPruneEnabled?: boolean;
      trashRetentionDays?: number;
      enableScheduledSecurityDigest?: boolean;
      maxInternalShareDays?: number;
      allowExternalShareLinks?: boolean;
      requireExternalSharePin?: boolean;
      maxExternalShareViews?: number;
      credentialExportMode?: ExportMode;
      maintenanceBannerActive?: boolean;
      defaultRotationDays?: number;
      accessTokenTtlMinutes?: number;
      trustedProxies?: string;
      smtpProvider?: string;
      smtpConfigured: boolean;
      otpConsoleFallback: boolean;
      enableConsoleLog?: boolean;
      logLevel: string;
      globalIpRestrictionEnabled?: boolean;
      globalAllowedIpCount?: number;
      minPasswordLength?: number;
      maxFailedLoginAttempts?: number;
      lockoutMinutes?: number;
      sessionIdleTimeoutMinutes?: number;
    };
  };
}

export interface ProjectMember {
  id: string;
  userId: string;
  email: string;
  role: 'ADMIN' | 'EDITOR' | 'VIEWER';
  allowedEnvironments?: string[];
  jitExpiresAt?: string | null;
  /** A higher role on top of the permanent one, for a limited time */
  elevatedRole?: 'ADMIN' | 'EDITOR' | 'VIEWER' | null;
  elevatedUntil?: string | null;
  /** MANUAL, or the directory (OIDC, LDAP, SCIM) whose groups gave the role */
  source?: string;
  createdAt?: string;
}

export interface SecretVersionItem {
  id: string;
  version: number;
  isActive?: boolean;
  credentialType: string;
  createdByUserId: string | null;
  createdByEmail?: string | null;
  changeNote?: string | null;
  createdAt: string;
}

export interface DiffMatrixResponse {
  environments: string[];
  rows: Array<{
    name: string;
    folderPath: string;
    credentialType: string;
    cells: Record<string, { id: string; version: number; updatedAt: string } | null>;
  }>;
}

export interface FolderShareItem {
  id: string;
  environment: string;
  folderPath: string;
  permission: 'READ' | 'WRITE';
  expiresAt: string;
  revokedAt: string | null;
  note?: string | null;
  createdAt: string;
  project?: { id: string; name: string } | null;
  sharedWithUser: { id: string; email: string };
  sharedByUser: { id: string; email: string };
}

export interface ReceivedFolderShareItem {
  folderShareId: string;
  permission: 'READ' | 'WRITE';
  expiresAt: string;
  note?: string | null;
  sharedAt: string;
  sharedBy: { id: string; email: string };
  organization: { id: string; name: string };
  project: { id: string; name: string };
  environment: string;
  folderPath: string;
  isSubfolder?: boolean;
  credentials: SecretMeta[];
}

export type ShareScopeLevel = 'TENANT' | 'PROJECT' | 'ENVIRONMENT';

export interface ScopeShareItem {
  id: string;
  scopeLevel: ShareScopeLevel;
  environment: string | null;
  permission: 'READ' | 'WRITE';
  expiresAt: string;
  revokedAt: string | null;
  note?: string | null;
  lastAccessedAt?: string | null;
  createdAt: string;
  project?: { id: string; name: string } | null;
  sharedWithUser: { id: string; email: string };
  sharedByUser: { id: string; email: string };
}

export interface ReceivedScopeShareItem {
  scopeShareId: string;
  scopeLevel: ShareScopeLevel;
  permission: 'READ' | 'WRITE';
  expiresAt: string;
  note?: string | null;
  sharedAt: string;
  sharedBy: { id: string; email: string };
  organization: { id: string; name: string; slug: string };
  project: { id: string; name: string; slug: string } | null;
  environment: string | null;
  credentials: Array<SecretMeta & { project?: { id: string; name: string } | null }>;
}

export interface ExternalShareLinkItem {
  id: string;
  maxViews: number;
  viewCount: number;
  expiresAt: string;
  revokedAt: string | null;
  note?: string | null;
  pinProtected: boolean;
  createdAt: string;
}

export interface AccessRequestItem {
  id: string;
  requestedRole: 'VIEWER' | 'EDITOR' | 'ADMIN';
  durationHours: number;
  reason: string;
  status: 'PENDING' | 'APPROVED' | 'DENIED';
  expiresAt: string | null;
  reviewedAt: string | null;
  createdAt: string;
  project: { id: string; name: string };
  requesterUser: { id: string; email: string };
  reviewedBy?: { id: string; email: string } | null;
}

export type WebhookChannelType =
  | 'SLACK'
  | 'GOOGLE_CHAT'
  | 'DISCORD'
  | 'MICROSOFT_TEAMS'
  | 'PAGERDUTY'
  | 'DATADOG'
  | 'MATTERMOST'
  | 'TELEGRAM'
  | 'CUSTOM';

export const WEBHOOK_CHANNEL_META: Record<
  WebhookChannelType,
  {
    label: string;
    shortName: string;
    badge: string;
    description: string;
    placeholderUrl: string;
    urlHint?: string;
  }
> = {
  SLACK: {
    label: '💬 Slack Incoming Webhook',
    shortName: 'Slack',
    badge: '💬 Slack',
    description: 'Sends Slack Block Kit alert cards to a Slack channel',
    placeholderUrl: 'https://hooks.slack.com/services/T000/B000/XXXX',
  },
  GOOGLE_CHAT: {
    label: '🗨️ Google Chat Webhook',
    shortName: 'Google Chat',
    badge: '🗨️ Google Chat',
    description: 'Posts formatted alert messages to a Google Chat Space',
    placeholderUrl: 'https://chat.googleapis.com/v1/spaces/.../messages?key=...&token=...',
  },
  DISCORD: {
    label: '🎮 Discord Webhook',
    shortName: 'Discord',
    badge: '🎮 Discord',
    description: 'Posts severity-colored rich Embed cards to a Discord server channel',
    placeholderUrl: 'https://discord.com/api/webhooks/000000000/XXXXXXXX',
  },
  MICROSOFT_TEAMS: {
    label: '🟦 Microsoft Teams Webhook',
    shortName: 'Microsoft Teams',
    badge: '🟦 Teams',
    description: 'Sends Adaptive Card v1.4 payloads to Teams Workflows or Connectors',
    placeholderUrl: 'https://company.webhook.office.com/webhookb2/...',
  },
  PAGERDUTY: {
    label: '📟 PagerDuty Events v2',
    shortName: 'PagerDuty',
    badge: '📟 PagerDuty',
    description: 'Triggers structured PagerDuty Events v2 incidents with severity classification',
    placeholderUrl: 'https://events.pagerduty.com/v2/enqueue?routing_key=YOUR_INTEGRATION_KEY',
    urlHint: 'Include ?routing_key=<INTEGRATION_KEY> on events.pagerduty.com URLs; Infra Vault injects routing_key automatically into the JSON body.',
  },
  DATADOG: {
    label: '📊 Datadog Logs / Events',
    shortName: 'Datadog',
    badge: '📊 Datadog',
    description: 'Streams structured ddsource/service JSON telemetry to Datadog Intake',
    placeholderUrl: 'https://http-intake.logs.datadoghq.com/api/v2/logs?dd-api-key=YOUR_DD_API_KEY',
    urlHint: 'Optional ?dd-api-key=<KEY> query param is automatically forwarded in the DD-API-KEY header.',
  },
  MATTERMOST: {
    label: '📣 Mattermost Incoming Webhook',
    shortName: 'Mattermost',
    badge: '📣 Mattermost',
    description: 'Posts Markdown attachment cards to self-hosted or cloud Mattermost channels',
    placeholderUrl: 'https://mattermost.company.com/hooks/xxxxxxxxxxxxxxxx',
  },
  TELEGRAM: {
    label: '✈️ Telegram Bot API',
    shortName: 'Telegram',
    badge: '✈️ Telegram',
    description: 'Delivers HTML-formatted real-time alerts to a Telegram group or channel',
    placeholderUrl: 'https://api.telegram.org/bot123456:ABC-DEF/sendMessage?chat_id=-1001234567890',
    urlHint: 'Append ?chat_id=<CHAT_ID> on /sendMessage URLs so Infra Vault populates chat_id cleanly.',
  },
  CUSTOM: {
    label: '🔌 Custom Webhook / SIEM',
    shortName: 'Custom / SIEM',
    badge: '🔌 Custom / SIEM',
    description: 'HMAC-SHA256 signed JSON webhook (Splunk HEC, Elastic, Graylog, n8n, Zapier)',
    placeholderUrl: 'https://siem.company.com/hooks/infra-vault',
  },
};

export function getWebhookChannelMeta(channelType?: string) {
  const key = (channelType || 'CUSTOM').toUpperCase() as WebhookChannelType;
  return WEBHOOK_CHANNEL_META[key] || WEBHOOK_CHANNEL_META.CUSTOM;
}

export interface WebhookItem {
  id: string;
  name: string;
  channelType?: WebhookChannelType | string;
  url: string;
  events: string[];
  isActive: boolean;
  lastTriggeredAt?: string | null;
  lastStatus?: number | null;
  lastError?: string | null;
  createdAt: string;
}

export interface AuditEntry {
  id: string;
  tenantId?: string | null;
  tenant?: { id: string; name: string } | null;
  actorId: string | null;
  /** The address of a person, or what a machine is called. */
  actorName?: string | null;
  actorType: string;
  action: string;
  resourceType: string;
  resourceId: string;
  ipAddress?: string | null;
  projectId?: string | null;
  project?: { id: string; name: string } | null;
  metadata: Record<string, unknown> | null;
  hmacHash: string | null;
  createdAt: string;
}

export interface MachineIdentity {
  id: string;
  name: string;
  scopes: string[];
  allowedIps?: string[];
  /** Null for passports from before passports belonged to a project: they are refused until one is set. */
  projectId?: string | null;
  project?: { id: string; name: string } | null;
  isActive: boolean;
  expiresAt: string | null;
  createdAt: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
  revokedBy: string | null;
}

export interface SecretGuardrailsSettings {
  requireOwnerMetadata?: boolean;
  requireRotationDaysMetadata?: boolean;
  requireClassificationMetadata?: boolean;
  enforceProdCreateConfirmation?: boolean;
  enforceProdRotateConfirmation?: boolean;
  enforceProdDeleteTypedConfirmation?: boolean;
}

export interface ProjectSettings {
  defaultRegion?: string;
  mfaRequired?: boolean;
  sessionTimeoutMinutes?: number;
  allowMachineIdentities?: boolean;
  auditRetentionDays?: number;
  secretGuardrails?: SecretGuardrailsSettings;
}

// ─── Auth ──────────────────────────────────────────────────────────────────

export async function getSetupStatus() {
  return apiFetch<{ initialized: boolean }>('/api/v1/auth/setup-status');
}

export async function register(email: string, password: string, setupToken: string) {
  return apiFetch<{
    success: boolean;
    message: string;
    userId: string;
    tenantId?: string;
    projectId?: string;
    recoveryCodes?: string[];
  }>('/api/v1/auth/register', {
    method: 'POST',
    body: { email, password, setupToken },
  });
}

export async function sendOtp(email: string) {
  return apiFetch<{ message: string }>('/api/v1/auth/otp/send', {
    method: 'POST',
    body: { email },
  });
}

export async function login(email: string, credentials: { password?: string; otp?: string; totpCode?: string }) {
  return apiFetch<{
    success: boolean;
    requiresTotp?: boolean;
    requiresTotpSetup?: boolean;
    totpSetup?: TotpSetup;
    accessToken?: string;
    message: string;
    user?: {
      id: string;
      email: string;
      totpEnabled?: boolean;
      mustSetupTotp?: boolean;
      role: string;
      customRoleId?: string | null;
      customRoleName?: string | null;
      permissions?: string[];
      tenantId: string;
      mustChangePassword?: boolean;
    };
    tenants?: OrganizationSummary[];
  }>('/api/v1/auth/login', {
    method: 'POST',
    body: { email, ...credentials },
  });
}

export async function completeForcedTotpEnrollment(enrollToken: string, code: string) {
  return apiFetch<{
    success: boolean;
    accessToken: string;
    message: string;
    user: {
      id: string;
      email: string;
      totpEnabled?: boolean;
      mustSetupTotp?: boolean;
      role: string;
      customRoleId?: string | null;
      customRoleName?: string | null;
      permissions?: string[];
      tenantId: string;
      mustChangePassword?: boolean;
    };
    tenants?: OrganizationSummary[];
  }>('/api/v1/auth/totp/enroll-complete', {
    method: 'POST',
    body: { enrollToken, code },
  });
}

export async function passportLogin(passportToken: string, expiresIn: '15m' | '1h' | '4h' | '12h' | '24h' = '1h') {
  return apiFetch<{
    success: boolean;
    tokenType: 'Bearer';
    accessToken: string;
    expiresIn: string;
    identity: {
      id: string;
      name: string;
      tenantId: string;
      scopes: string[];
      allowedIps?: string[];
    };
  }>('/api/v1/auth/passport-login', {
    method: 'POST',
    body: { token: passportToken, expiresIn },
  });
}

/** Ends the session through its cookie, so it also works when the access token has run out. */
export async function logoutSession() {
  return apiFetch<{ success: boolean; message: string }>('/api/v1/auth/logout', { method: 'POST' });
}

/** Seconds until the server ends the session: at the latest, and without further activity. */
export interface SessionTimeLeft {
  endsInSeconds: number;
  idleEndsInSeconds: number | null;
  idleLimitSeconds: number | null;
}

export async function reportActivity(token: string) {
  return apiFetch<{ session: SessionTimeLeft | null }>('/api/v1/auth/activity', { method: 'POST', token });
}

/** What an account can use to confirm who is there. `provider` means a new sign-in at the identity provider. */
export type IdentityProof = 'password' | 'directory' | 'provider' | 'email_code' | 'authenticator';

/** Confirm the identity (with the authenticator code, if one is set up) before a sensitive action. */
export async function reauthenticate(
  token: string,
  input: { password?: string; emailCode?: string; totpCode?: string },
) {
  return apiFetch<{ success: boolean; message: string }>('/api/v1/auth/reauthenticate', {
    method: 'POST',
    body: input,
    token,
  });
}

export async function getMe(token: string) {
  return apiFetch<{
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
    totpEnabled?: boolean;
    mustSetupTotp?: boolean;
    recoveryCodesRemaining?: number;
    identityProofs?: IdentityProof[];
    createdAt?: string | null;
    updatedAt?: string | null;
    role: string;
    orgRole?: string;
    customRoleId?: string | null;
    customRoleName?: string | null;
    tenantId: string;
    permissions?: string[];
    mustChangePassword?: boolean;
    isPlatformAdmin?: boolean;
    session?: SessionTimeLeft | null;
    organizations?: OrganizationSummary[];
  }>('/api/v1/auth/me', { token, background: true });
}

export async function getUserProfile(token: string) {
  return apiFetch<{ profile: UserProfile }>('/api/v1/auth/profile', { token });
}

export async function updateUserProfile(
  token: string,
  input: {
    displayName?: string | null;
    jobTitle?: string | null;
    department?: string | null;
    phone?: string | null;
    timezone?: string | null;
    bio?: string | null;
    avatarIcon?: string | null;
    avatarUrl?: string | null;
  },
) {
  return apiFetch<{ profile: UserProfile }>('/api/v1/auth/profile', {
    method: 'PATCH',
    body: input,
    token,
  });
}

export async function changePassword(token: string, currentPassword: string, newPassword: string) {
  return apiFetch<{ success: boolean; message: string; accessToken?: string }>('/api/v1/auth/change-password', {
    method: 'POST',
    body: { currentPassword, newPassword },
    token,
  });
}

export async function setupTotp(token: string) {
  return apiFetch<{ secret: string; otpauthUrl: string; qrDataUrl: string }>('/api/v1/auth/totp/setup', {
    method: 'POST',
    body: {},
    token,
  });
}

export async function cancelTotpSetup(token: string) {
  return apiFetch<{ success: boolean }>('/api/v1/auth/totp/setup', { method: 'DELETE', token });
}

export async function enableTotp(token: string, code: string) {
  return apiFetch<{ success: boolean; message: string }>('/api/v1/auth/totp/enable', {
    method: 'POST',
    body: { code },
    token,
  });
}

export async function disableTotp(token: string, input: { password?: string; code: string }) {
  return apiFetch<{ success: boolean; message: string; accessToken?: string }>('/api/v1/auth/totp/disable', {
    method: 'POST',
    body: input,
    token,
  });
}

export interface MyRecentSession {
  id: string;
  ipAddress: string;
  userAgent: string;
  authMethod: string;
  activeTenantName?: string | null;
  createdAt: string;
  lastActiveAt: string;
  expiresAt: string;
  revokedAt?: string | null;
  revokeReason?: string | null;
  status: 'ACTIVE' | 'EXPIRED' | 'REVOKED';
  isCurrent: boolean;
}

export async function getMySessions(token: string, limit = 5) {
  return apiFetch<{ success: boolean; sessions: MyRecentSession[] }>(`/api/v1/auth/my-sessions?limit=${limit}`, {
    token,
  });
}

export async function revokeAllSessions(token: string) {
  return apiFetch<{
    success: boolean;
    revokedOtherCount?: number;
    message: string;
    accessToken?: string;
  }>('/api/v1/auth/sessions/revoke-all', {
    method: 'POST',
    body: {},
    token,
  });
}

export async function revokeAllSessionsGlobal(
  token: string,
  payload: { confirmPhrase: string; keepCurrentSession?: boolean },
) {
  return apiFetch<{
    success: boolean;
    revokedSessionsCount: number;
    affectedUsersCount: number;
    keepCurrentSession: boolean;
    accessToken?: string;
  }>('/api/v1/system-settings/sessions/revoke-all-global', {
    method: 'POST',
    body: payload,
    token,
  });
}

export async function regenerateRecoveryCodes(token: string) {
  return apiFetch<{ recoveryCodes: string[] }>('/api/v1/auth/recovery-codes/regenerate', {
    method: 'POST',
    token,
  });
}

export async function switchTenant(token: string, tenantId: string) {
  return apiFetch<{
    success: boolean;
    accessToken?: string;
    message: string;
    organization?: OrganizationSummary;
  }>('/api/v1/auth/switch-tenant', {
    method: 'POST',
    body: { tenantId },
    token,
  });
}

// ─── Organizations & Projects ──────────────────────────────────────────────

export async function listOrganizations(token: string) {
  return apiFetch<{ data: OrganizationSummary[] }>('/api/v1/organizations', { token });
}

export async function getOrganizationDetails(token: string, orgId: string) {
  return apiFetch<{ organization: OrganizationSummary }>(`/api/v1/organizations/${orgId}`, { token });
}

export async function createOrganization(
  token: string,
  name: string,
  defaultProjectName?: string,
  opts?: { description?: string; icon?: string; imageUrl?: string },
) {
  return apiFetch<{ organization: OrganizationSummary }>('/api/v1/organizations', {
    method: 'POST',
    body: { name, defaultProjectName, ...(opts || {}) },
    token,
  });
}

export async function updateOrganization(
  token: string,
  orgId: string,
  input: { name?: string; description?: string | null; icon?: string; imageUrl?: string | null },
) {
  return apiFetch<{ organization: OrganizationSummary }>(`/api/v1/organizations/${orgId}`, {
    method: 'PATCH',
    body: input,
    token,
  });
}

export async function deleteOrganization(token: string, orgId: string, confirmName: string) {
  return apiFetch<{ success: boolean }>(`/api/v1/organizations/${orgId}`, {
    method: 'DELETE',
    token,
    body: { confirmName },
  });
}

export async function listOrgProjects(token: string, orgId: string) {
  return apiFetch<{ data: ProjectSummary[] }>(`/api/v1/organizations/${orgId}/projects`, { token });
}

export async function getOrgProjectDetails(token: string, orgId: string, projectId: string) {
  return apiFetch<{ project: ProjectSummary }>(`/api/v1/organizations/${orgId}/projects/${projectId}`, { token });
}

export async function createOrgProject(
  token: string,
  orgId: string,
  name: string,
  description?: string,
  environmentDefaults?: string[],
  metadata?: ProjectMetadata,
) {
  return apiFetch<{ project: ProjectSummary }>(`/api/v1/organizations/${orgId}/projects`, {
    method: 'POST',
    body: { name, description, environmentDefaults, metadata },
    token,
  });
}

export async function updateOrgProject(
  token: string,
  orgId: string,
  projectId: string,
  data: { name?: string; description?: string | null; environmentDefaults?: string[]; metadata?: ProjectMetadata },
) {
  return apiFetch<{ project: ProjectSummary }>(`/api/v1/organizations/${orgId}/projects/${projectId}`, {
    method: 'PATCH',
    body: data,
    token,
  });
}

export async function deleteOrgProject(token: string, orgId: string, projectId: string) {
  return apiFetch<{ success: boolean }>(`/api/v1/organizations/${orgId}/projects/${projectId}`, {
    method: 'DELETE',
    token,
  });
}

// ─── Members & Roles ───────────────────────────────────────────────────────

export async function listOrgMembers(token: string, orgId: string) {
  return apiFetch<{ data: OrgMember[] }>(`/api/v1/organizations/${orgId}/members`, { token });
}

export interface OrgMemberCandidate {
  userId: string;
  email: string;
  displayName?: string | null;
  jobTitle?: string | null;
  avatarIcon?: string | null;
  avatarUrl?: string | null;
}

export async function listOrgMemberCandidates(token: string, orgId: string, q?: string) {
  const qs = q?.trim() ? `?q=${encodeURIComponent(q.trim())}` : '';
  return apiFetch<{ data: OrgMemberCandidate[] }>(`/api/v1/organizations/${orgId}/member-candidates${qs}`, {
    token,
  });
}

export interface OrgActiveSession {
  id: string;
  userId: string;
  email: string;
  displayName?: string | null;
  jobTitle?: string | null;
  avatarIcon?: string | null;
  avatarUrl?: string | null;
  totpEnabled?: boolean;
  orgRole: string;
  customRoleName?: string | null;
  customRoleColor?: string | null;
  activeTenantId?: string | null;
  activeTenantName?: string | null;
  ipAddress: string;
  userAgent: string;
  authMethod: string;
  createdAt: string;
  lastActiveAt: string;
  expiresAt: string;
  isCurrent: boolean;
  canKick: boolean;
  kickBlockedReason?: string | null;
}

export async function listOrgSessions(token: string, orgId: string) {
  return apiFetch<{
    success: boolean;
    scope: 'organization' | 'self';
    canKickAny: boolean;
    sessions: OrgActiveSession[];
  }>(`/api/v1/organizations/${orgId}/sessions`, { token });
}

export async function kickOrgSession(token: string, orgId: string, sessionId: string) {
  return apiFetch<{ success: boolean; session: { id: string; userId: string; email: string; ipAddress: string | null } }>(
    `/api/v1/organizations/${orgId}/sessions/${sessionId}`,
    { method: 'DELETE', token },
  );
}

export async function kickOrgUserAllSessions(token: string, orgId: string, userId: string) {
  return apiFetch<{ success: boolean; revokedCount: number; targetEmail?: string }>(
    `/api/v1/organizations/${orgId}/sessions/user/${userId}/kick-all`,
    { method: 'POST', token },
  );
}

export async function addOrgMember(
  token: string,
  orgId: string,
  email: string,
  role: string,
  password?: string,
  customRoleId?: string | null,
  overrides?: { grantedPermissions?: string[]; revokedPermissions?: string[] },
) {
  return apiFetch<{ success: boolean; message: string; userId?: string }>(
    `/api/v1/organizations/${orgId}/members`,
    {
      method: 'POST',
      body: {
        email,
        role,
        ...(password ? { password } : {}),
        ...(customRoleId ? { customRoleId } : {}),
        ...(overrides?.grantedPermissions?.length ? { grantedPermissions: overrides.grantedPermissions } : {}),
        ...(overrides?.revokedPermissions?.length ? { revokedPermissions: overrides.revokedPermissions } : {}),
      },
      token,
    },
  );
}

export async function updateOrgMemberRole(
  token: string,
  orgId: string,
  userId: string,
  role: string,
  customRoleId?: string | null,
  clearPermissionOverrides?: boolean,
) {
  return apiFetch<{ success: boolean; role: string; customRoleId?: string | null }>(
    `/api/v1/organizations/${orgId}/members/${userId}`,
    {
      method: 'PATCH',
      body: {
        role,
        customRoleId: customRoleId ?? null,
        ...(clearPermissionOverrides !== undefined ? { clearPermissionOverrides } : {}),
      },
      token,
    },
  );
}

export async function updateOrgMemberPermissions(
  token: string,
  orgId: string,
  userId: string,
  input: { grantedPermissions: string[]; revokedPermissions: string[] },
) {
  return apiFetch<{
    success: boolean;
    role: string;
    customRoleId?: string | null;
    basePermissions: string[];
    grantedPermissions: string[];
    revokedPermissions: string[];
    effectivePermissions: string[];
  }>(`/api/v1/organizations/${orgId}/members/${userId}/permissions`, {
    method: 'PUT',
    body: input,
    token,
  });
}

export async function listOrgRoles(token: string, orgId: string) {
  return apiFetch<{
    builtinRoles: RoleDefinition[];
    customRoles: RoleDefinition[];
    permissionCatalog: PermissionCatalogItem[];
  }>(`/api/v1/organizations/${orgId}/roles`, { token });
}

export async function createCustomRole(
  token: string,
  orgId: string,
  input: { name: string; description?: string; baseRole: string; color?: string; permissions: string[] },
) {
  return apiFetch<{ role: RoleDefinition }>(`/api/v1/organizations/${orgId}/roles`, {
    method: 'POST',
    body: input,
    token,
  });
}

export async function updateCustomRole(
  token: string,
  orgId: string,
  roleId: string,
  input: { name?: string; description?: string | null; baseRole?: string; color?: string; permissions?: string[] },
) {
  return apiFetch<{ role: RoleDefinition }>(`/api/v1/organizations/${orgId}/roles/${roleId}`, {
    method: 'PATCH',
    body: input,
    token,
  });
}

export async function deleteCustomRole(token: string, orgId: string, roleId: string) {
  return apiFetch<{ success: boolean }>(`/api/v1/organizations/${orgId}/roles/${roleId}`, {
    method: 'DELETE',
    token,
  });
}

export async function updateBuiltinRole(
  token: string,
  orgId: string,
  roleKey: string,
  input: { name?: string; description?: string | null; color?: string; permissions?: string[] },
) {
  return apiFetch<{ role: RoleDefinition }>(`/api/v1/organizations/${orgId}/builtin-roles/${roleKey}`, {
    method: 'PATCH',
    body: input,
    token,
  });
}

export async function resetBuiltinRole(token: string, orgId: string, roleKey: string) {
  return apiFetch<{ role: RoleDefinition }>(`/api/v1/organizations/${orgId}/builtin-roles/${roleKey}`, {
    method: 'DELETE',
    token,
  });
}

export async function removeOrgMember(token: string, orgId: string, userId: string) {
  return apiFetch<{ success: boolean }>(
    `/api/v1/organizations/${orgId}/members/${userId}`,
    { method: 'DELETE', token },
  );
}

export async function resetOrgMemberPassword(token: string, orgId: string, userId: string, password: string) {
  return apiFetch<{ success: boolean; message: string }>(
    `/api/v1/organizations/${orgId}/members/${userId}/reset-password`,
    { method: 'POST', body: { password }, token },
  );
}

export async function updateProjectMemberRole(
  token: string,
  orgId: string,
  projectId: string,
  userId: string,
  roleOrPatch:
    | 'ADMIN'
    | 'EDITOR'
    | 'VIEWER'
    | { role?: 'ADMIN' | 'EDITOR' | 'VIEWER'; allowedEnvironments?: string[] },
) {
  const body = typeof roleOrPatch === 'string' ? { role: roleOrPatch } : roleOrPatch;
  return apiFetch<{ success: boolean; role: string; allowedEnvironments?: string[] }>(
    `/api/v1/organizations/${orgId}/projects/${projectId}/members/${userId}`,
    { method: 'PATCH', body, token },
  );
}

export async function listProjectMembers(token: string, orgId: string, projectId: string) {
  return apiFetch<{ data: ProjectMember[] }>(
    `/api/v1/organizations/${orgId}/projects/${projectId}/members`,
    { token },
  );
}

export async function upsertProjectMember(
  token: string,
  orgId: string,
  projectId: string,
  email: string,
  role: 'ADMIN' | 'EDITOR' | 'VIEWER',
  allowedEnvironments?: string[],
) {
  return apiFetch<{ member: ProjectMember }>(
    `/api/v1/organizations/${orgId}/projects/${projectId}/members`,
    {
      method: 'POST',
      body: {
        email,
        role,
        ...(allowedEnvironments !== undefined ? { allowedEnvironments } : {}),
      },
      token,
    },
  );
}

export async function removeProjectMember(token: string, orgId: string, projectId: string, userId: string) {
  return apiFetch<{ success: boolean }>(
    `/api/v1/organizations/${orgId}/projects/${projectId}/members/${userId}`,
    { method: 'DELETE', token },
  );
}

// ─── Vault Credentials (Project -> Env -> Folder -> Credential) ─────────────

export async function getVaultSummary(token: string, projectId: string) {
  return apiFetch<VaultSummary>(`/api/v1/vault/${projectId}/summary`, { token });
}

// ─── Environment & Folder Manager ──────────────────────────────────────────

export async function listVaultEnvironments(token: string, projectId: string) {
  return apiFetch<{ data: VaultEnvironmentItem[] }>(`/api/v1/vault/${projectId}/environments`, { token });
}

export async function getVaultEnvironmentDetails(token: string, projectId: string, environment: string) {
  return apiFetch<{ environment: VaultEnvironmentItem }>(
    `/api/v1/vault/${projectId}/environments/${encodeURIComponent(environment)}/details`,
    { token },
  );
}

export async function createVaultEnvironment(
  token: string,
  projectId: string,
  input: {
    name: string;
    description?: string;
    icon?: string;
    color?: string;
    isProtected?: boolean;
    metadata?: VaultEnvironmentItem['metadata'];
  },
) {
  return apiFetch<{ environment: VaultEnvironmentItem }>(`/api/v1/vault/${projectId}/environments`, {
    method: 'POST',
    body: input,
    token,
  });
}

export async function updateVaultEnvironment(
  token: string,
  projectId: string,
  environment: string,
  input: {
    name?: string;
    description?: string | null;
    icon?: string;
    color?: string;
    isProtected?: boolean;
    metadata?: VaultEnvironmentItem['metadata'];
  },
) {
  return apiFetch<{ environment: VaultEnvironmentItem }>(
    `/api/v1/vault/${projectId}/environments/${encodeURIComponent(environment)}`,
    { method: 'PATCH', body: input, token },
  );
}

export async function deleteVaultEnvironment(token: string, projectId: string, environment: string, force = false) {
  const qs = force ? '?force=true' : '';
  return apiFetch<{ success: boolean; deletedSecretsCount: number }>(
    `/api/v1/vault/${projectId}/environments/${encodeURIComponent(environment)}${qs}`,
    { method: 'DELETE', token },
  );
}

export async function listVaultFolders(token: string, projectId: string, environment: string) {
  return apiFetch<{ data: VaultFolderItem[] }>(
    `/api/v1/vault/${projectId}/environments/${encodeURIComponent(environment)}/folders`,
    { token },
  );
}

export async function getVaultFolderDetails(token: string, projectId: string, environment: string, path: string) {
  return apiFetch<{ folder: VaultFolderItem }>(
    `/api/v1/vault/${projectId}/environments/${encodeURIComponent(environment)}/folders/details?path=${encodeURIComponent(path)}`,
    { token },
  );
}

export async function createVaultFolder(
  token: string,
  projectId: string,
  environment: string,
  input: { path: string; description?: string; metadata?: VaultFolderItem['metadata'] },
) {
  return apiFetch<{ folder: VaultFolderItem }>(
    `/api/v1/vault/${projectId}/environments/${encodeURIComponent(environment)}/folders`,
    { method: 'POST', body: input, token },
  );
}

export async function updateVaultFolder(
  token: string,
  projectId: string,
  environment: string,
  input: { path: string; newPath?: string; description?: string | null; metadata?: VaultFolderItem['metadata'] },
) {
  return apiFetch<{ folder: VaultFolderItem }>(
    `/api/v1/vault/${projectId}/environments/${encodeURIComponent(environment)}/folders`,
    { method: 'PATCH', body: input, token },
  );
}

export async function deleteVaultFolder(
  token: string,
  projectId: string,
  environment: string,
  path: string,
  mode: 'unlink' | 'purge' = 'unlink',
) {
  return apiFetch<{ success: boolean }>(
    `/api/v1/vault/${projectId}/environments/${encodeURIComponent(environment)}/folders?path=${encodeURIComponent(path)}&mode=${mode}`,
    { method: 'DELETE', token },
  );
}

export async function listVaultCredentials(
  token: string,
  projectId: string,
  environment: string,
  folderPath?: string,
) {
  const qs = folderPath !== undefined ? `?folderPath=${encodeURIComponent(folderPath)}` : '';
  return apiFetch<{ data: SecretMeta[] }>(
    `/api/v1/vault/${projectId}/environments/${encodeURIComponent(environment)}/secrets${qs}`,
    { token },
  );
}

export async function createVaultCredential(
  token: string,
  projectId: string,
  environment: string,
  input: {
    name: string;
    value?: string;
    payload?: Record<string, unknown>;
    credentialType: string;
    folderPath?: string;
    description?: string;
    metadata?: Record<string, string>;
  },
) {
  return apiFetch<{ secret: SecretMeta }>(
    `/api/v1/vault/${projectId}/environments/${encodeURIComponent(environment)}/secrets`,
    { method: 'POST', body: input, token },
  );
}

export async function getVaultCredentialValue(
  token: string,
  projectId: string,
  secretId: string,
  resolveReferences = false,
) {
  const qs = resolveReferences ? '?resolve=true' : '';
  return apiFetch<{
    id: string;
    name: string;
    credentialType: string;
    folderPath: string;
    description?: string;
    environment: string;
    version: number;
    value: string;
    payload: Record<string, unknown> | null;
    metadata?: Record<string, unknown>;
  }>(`/api/v1/vault/${projectId}/secrets/${secretId}/value${qs}`, { token });
}

export async function listSecretVersions(token: string, projectId: string, secretId: string) {
  return apiFetch<{ data: SecretVersionItem[] }>(`/api/v1/vault/${projectId}/secrets/${secretId}/versions`, { token });
}

export async function getSecretVersionValue(
  token: string,
  projectId: string,
  secretId: string,
  version: number,
) {
  return apiFetch<{
    id: string;
    name: string;
    credentialType: string;
    environment: string;
    folderPath: string;
    version: number;
    isActive: boolean;
    changeNote?: string | null;
    value: string;
    payload: Record<string, unknown> | null;
    createdAt: string;
  }>(`/api/v1/vault/${projectId}/secrets/${secretId}/versions/${version}/value`, { token });
}

export async function activateSecretVersion(token: string, projectId: string, secretId: string, version: number) {
  return apiFetch<{ secret: SecretMeta }>(`/api/v1/vault/${projectId}/secrets/${secretId}/versions/${version}/activate`, {
    method: 'POST',
    token,
  });
}

export async function rollbackSecretVersion(token: string, projectId: string, secretId: string, version: number) {
  return activateSecretVersion(token, projectId, secretId, version);
}

export async function getVaultDiffMatrix(token: string, projectId: string, envs?: string[]) {
  const qs = envs && envs.length > 0 ? `?envs=${encodeURIComponent(envs.join(','))}` : '';
  return apiFetch<DiffMatrixResponse>(`/api/v1/vault/${projectId}/diff${qs}`, { token });
}

export async function generateSshKeypair(token: string) {
  return apiFetch<{ algorithm: string; publicKey: string; privateKey: string }>('/api/v1/vault/tools/generate-ssh', {
    method: 'POST',
    token,
  });
}

export async function updateVaultCredential(
  token: string,
  projectId: string,
  secretId: string,
  input: {
    value?: string;
    payload?: Record<string, unknown>;
    credentialType?: string;
    environment?: string;
    folderPath?: string;
    description?: string;
    changeNote?: string;
    metadata?: Record<string, unknown>;
  },
) {
  return apiFetch<{ secret: SecretMeta }>(`/api/v1/vault/${projectId}/secrets/${secretId}`, {
    method: 'PUT',
    body: input,
    token,
  });
}

/** As many credentials as one request can move, export, delete, restore or purge. */
export const MAX_SELECTED = 5_000;

export async function bulkMoveVaultCredentials(token: string, projectId: string, secretIds: string[], folderPath: string) {
  return apiFetch<{ success: boolean; movedCount: number; skipped: string[]; targetFolder: string }>(
    `/api/v1/vault/${projectId}/secrets/bulk-move`,
    { method: 'POST', body: { secretIds, folderPath }, token },
  );
}

export async function bulkDeleteVaultCredentials(token: string, projectId: string, secretIds: string[]) {
  return apiFetch<{ success: boolean; deletedCount: number }>(
    `/api/v1/vault/${projectId}/secrets/bulk-delete`,
    { method: 'POST', body: { secretIds }, token },
  );
}

export async function revokeAllSharesForUser(token: string, input: { userId?: string; email?: string; reason?: string }) {
  return apiFetch<{ success: boolean; totalRevoked: number; credentialShares: number; folderShares: number; scopeShares: number }>(
    '/api/v1/shares/revoke-user',
    { method: 'POST', body: input, token },
  );
}

export interface TrashSecretItem {
  id: string;
  name: string;
  originalName: string;
  credentialType: string;
  environment: string;
  folderPath: string;
  description?: string | null;
  version: number;
  deletedAt: string | null;
  updatedAt: string;
}

export async function listVaultTrash(token: string, projectId: string) {
  return apiFetch<{ data: TrashSecretItem[] }>(`/api/v1/vault/${projectId}/trash`, { token });
}

export async function restoreVaultCredential(token: string, projectId: string, secretId: string) {
  return apiFetch<{ secret: SecretMeta & { originalName: string; renamedDueToConflict: boolean } }>(
    `/api/v1/vault/${projectId}/secrets/${secretId}/restore`,
    { method: 'POST', token },
  );
}

export async function purgeVaultCredential(token: string, projectId: string, secretId: string) {
  return apiFetch<{ success: boolean }>(`/api/v1/vault/${projectId}/secrets/${secretId}/purge`, {
    method: 'DELETE',
    token,
  });
}

export async function deleteVaultCredential(token: string, projectId: string, secretId: string) {
  return apiFetch<{ success: boolean }>(`/api/v1/vault/${projectId}/secrets/${secretId}`, {
    method: 'DELETE',
    token,
  });
}

export async function bulkImportEnv(
  token: string,
  projectId: string,
  environment: string,
  entries: Array<{ name: string; value: string; credentialType?: string }>,
  folderPath?: string,
) {
  return apiFetch<{ createdCount: number; skippedCount: number; errors: string[] }>(
    `/api/v1/vault/${projectId}/environments/${encodeURIComponent(environment)}/import`,
    { method: 'POST', body: { entries, folderPath }, token },
  );
}

// ─── Micro-Level Credential Sharing ────────────────────────────────────────

export async function createCredentialShare(
  token: string,
  projectId: string,
  secretId: string,
  input: { email: string; permission: 'READ' | 'WRITE'; expiresAt: string; note?: string },
) {
  return apiFetch<{ share: CredentialShareItem }>(
    `/api/v1/vault/${projectId}/secrets/${secretId}/shares`,
    { method: 'POST', body: input, token },
  );
}

export async function listCredentialShares(token: string, projectId: string, secretId: string) {
  return apiFetch<{ data: CredentialShareItem[] }>(
    `/api/v1/vault/${projectId}/secrets/${secretId}/shares`,
    { token },
  );
}

export async function listGrantedShares(token: string, projectId?: string) {
  const qs = projectId ? `?projectId=${encodeURIComponent(projectId)}` : '';
  return apiFetch<{ data: CredentialShareItem[] }>(`/api/v1/shares/granted${qs}`, { token });
}

export async function updateCredentialShare(
  token: string,
  shareId: string,
  input: { permission?: 'READ' | 'WRITE'; expiresAt?: string; note?: string | null },
) {
  return apiFetch<{ share: CredentialShareItem }>(`/api/v1/shares/${shareId}`, {
    method: 'PATCH',
    body: input,
    token,
  });
}

export interface GrantedExternalShareLinkItem {
  id: string;
  maxViews: number;
  viewCount: number;
  expiresAt: string;
  revokedAt: string | null;
  note?: string | null;
  pinProtected: boolean;
  createdAt: string;
  project?: { id: string; name: string } | null;
  secret?: {
    id: string;
    name: string;
    credentialType: string;
    folderPath: string;
    environment: string;
  } | null;
  createdBy?: { id: string; email: string } | null;
}

export async function listGrantedExternalLinks(token: string, projectId?: string) {
  const qs = projectId ? `?projectId=${encodeURIComponent(projectId)}` : '';
  return apiFetch<{ data: GrantedExternalShareLinkItem[] }>(`/api/v1/shares/external/granted${qs}`, { token });
}

export async function revokeCredentialShare(token: string, shareId: string) {
  return apiFetch<{ success: boolean }>(`/api/v1/shares/${shareId}`, {
    method: 'DELETE',
    token,
  });
}

export async function listReceivedShares(token: string) {
  return apiFetch<{ data: ReceivedShareItem[] }>('/api/v1/shares/received', { token });
}

export async function getReceivedShareValue(token: string, shareId: string) {
  return apiFetch<{
    shareId: string;
    permission: 'READ' | 'WRITE';
    expiresAt: string;
    credentialType: string;
    name: string;
    folderPath: string;
    environment: string;
    value: string;
    payload: Record<string, unknown> | null;
  }>(`/api/v1/shares/received/${shareId}/value`, { token });
}

export async function updateReceivedShareValue(
  token: string,
  shareId: string,
  input: { value?: string; payload?: Record<string, unknown> },
) {
  return apiFetch<{ success: boolean }>(`/api/v1/shares/received/${shareId}/value`, {
    method: 'PUT',
    body: input,
    token,
  });
}

// ─── Folder Shares & External Burn-After-Reading Links ─────────────────────

export async function createFolderShare(
  token: string,
  projectId: string,
  input: { environment: string; folderPath: string; email: string; permission: 'READ' | 'WRITE'; expiresAt: string; note?: string },
) {
  return apiFetch<{ share: FolderShareItem }>(`/api/v1/vault/${projectId}/folders/shares`, {
    method: 'POST',
    body: input,
    token,
  });
}

export async function listGrantedFolderShares(token: string, projectId?: string) {
  const qs = projectId ? `?projectId=${encodeURIComponent(projectId)}` : '';
  return apiFetch<{ data: FolderShareItem[] }>(`/api/v1/shares/folders/granted${qs}`, { token });
}

export async function revokeFolderShare(token: string, folderShareId: string) {
  return apiFetch<{ success: boolean }>(`/api/v1/shares/folders/${folderShareId}`, {
    method: 'DELETE',
    token,
  });
}

export async function listReceivedFolderShares(token: string) {
  return apiFetch<{ data: ReceivedFolderShareItem[] }>('/api/v1/shares/folders/received', { token });
}

export async function getFolderShareSecretValue(token: string, folderShareId: string, secretId: string) {
  return apiFetch<{
    folderShareId: string;
    permission: 'READ' | 'WRITE';
    expiresAt: string;
    credentialType: string;
    name: string;
    folderPath: string;
    environment: string;
    value: string;
    payload: Record<string, unknown> | null;
  }>(`/api/v1/shares/folders/received/${folderShareId}/secrets/${secretId}/value`, { token });
}

export async function updateFolderShare(
  token: string,
  folderShareId: string,
  input: { permission?: 'READ' | 'WRITE'; expiresAt?: string; note?: string | null },
) {
  return apiFetch<{ share: FolderShareItem }>(`/api/v1/shares/folders/${folderShareId}`, {
    method: 'PATCH',
    body: input,
    token,
  });
}

export async function updateFolderShareSecretValue(
  token: string,
  folderShareId: string,
  secretId: string,
  input: { value?: string; payload?: Record<string, unknown> },
) {
  return apiFetch<{ success: boolean }>(`/api/v1/shares/folders/received/${folderShareId}/secrets/${secretId}/value`, {
    method: 'PUT',
    body: input,
    token,
  });
}

export async function exportVaultInventory(
  token: string,
  projectId: string,
  format: 'json' | 'csv',
  environment?: string,
): Promise<Blob | { exportedAt: string; count: number; data: unknown[] }> {
  const params = new URLSearchParams({ format });
  if (environment) params.set('environment', environment);
  const res = await request(`/api/v1/vault/${projectId}/inventory?${params.toString()}`, { token });
  return format === 'csv' ? res.blob() : res.json();
}

// ─── Import and export of credentials as files ─────────────────────────────

export type TransferFormat = 'encrypted' | 'json' | 'csv' | 'env';
export type ExportMode = 'ENCRYPTED_ONLY' | 'ALLOW_PLAINTEXT' | 'DISABLED';

export type ExportScope =
  | { kind: 'CREDENTIALS'; projectId: string; secretIds: string[] }
  | { kind: 'FOLDER'; projectId: string; environment: string; folderPath: string; includeSubfolders: boolean }
  | { kind: 'ENVIRONMENT'; projectId: string; environment: string }
  | { kind: 'PROJECT'; projectId: string }
  | { kind: 'ORGANIZATION' };

export interface ExportPreview {
  total: number;
  /** The most credentials one file can hold */
  limit: number;
  projects: Array<{ id: string; name: string; count: number }>;
  environments: Array<{ name: string; count: number }>;
  types: Array<{ type: string; count: number }>;
  /** Projects that the user sees but may not export */
  leftOut: string[];
  formats: Array<{ format: TransferFormat; allowed: boolean; reason: string | null }>;
}

export interface ImportOptions {
  fileName: string;
  content: string;
  passphrase?: string;
  /** FILE: each row goes where the file says. TARGET: everything goes to the place named here */
  placement: 'FILE' | 'TARGET';
  projectId?: string;
  environment?: string;
  folderPath: string;
  /** What happens to credentials that exist already */
  onConflict: 'SKIP' | 'UPDATE';
}

export type ImportAction = 'CREATE' | 'UPDATE' | 'UNCHANGED' | 'SKIP' | 'ERROR';

export interface ImportPreviewRow {
  position: number;
  project: string;
  environment: string;
  folder: string;
  name: string;
  type: string;
  action: ImportAction;
  problems: string[];
  hints: string[];
}

export interface ImportPreview {
  format: TransferFormat;
  totals: Record<ImportAction, number>;
  newProjects: string[];
  newEnvironments: Array<{ project: string; environment: string }>;
  protectedEnvironments: Array<{ project: string; environment: string }>;
  /** Other people who can read the new credentials at once, because the place is shared with them */
  newReaders: number;
  notes: string[];
  rows: ImportPreviewRow[];
  /** Stands for exactly this plan. The import is refused if anything has changed since */
  planDigest: string;
}

export interface ImportConfirmation {
  planDigest: string;
  createProjects: boolean;
  createEnvironments: boolean;
  changeProtected: boolean;
}

export interface ImportResult {
  transferId: string;
  totals: Record<ImportAction, number>;
  newProjects: number;
  newEnvironments: number;
}

export interface DownloadedFile {
  blob: Blob;
  name: string;
}

async function fetchFile(path: string, opts: FetchOptions): Promise<DownloadedFile> {
  const res = await request(path, opts);
  const name = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') ?? '')?.[1];
  return { blob: await res.blob(), name: name ?? 'infra-vault-download' };
}

export async function downloadImportTemplate(token: string, format: 'csv' | 'json', types: string[]) {
  const params = new URLSearchParams({ format, types: types.join(',') });
  return fetchFile(`/api/v1/transfers/template?${params.toString()}`, { token });
}

export async function previewExport(token: string, scope: ExportScope) {
  return apiFetch<ExportPreview>('/api/v1/transfers/export/preview', { method: 'POST', body: { scope }, token });
}

export async function exportCredentials(
  token: string,
  input: { scope: ExportScope; format: TransferFormat; passphrase?: string; reason?: string },
) {
  return fetchFile('/api/v1/transfers/export', { method: 'POST', body: input, token });
}

export async function previewImport(token: string, input: ImportOptions) {
  return apiFetch<ImportPreview>('/api/v1/transfers/import/preview', { method: 'POST', body: input, token });
}

export async function importCredentials(token: string, input: ImportOptions & ImportConfirmation) {
  return apiFetch<ImportResult>('/api/v1/transfers/import', { method: 'POST', body: input, token });
}

// ─── Share Recipient Directory (Searchable Dropdown) ───────────────────────

export interface ShareRecipientOption {
  id: string;
  email: string;
  displayName?: string | null;
  jobTitle?: string | null;
  department?: string | null;
  avatarIcon?: string | null;
  inOrganization: boolean;
  orgRole?: string | null;
}

export async function listShareRecipients(
  token: string,
  options?: { q?: string; limit?: number },
) {
  const params = new URLSearchParams();
  if (options?.q?.trim()) params.set('q', options.q.trim());
  if (options?.limit) params.set('limit', String(options.limit));
  const qs = params.toString();
  return apiFetch<{ data: ShareRecipientOption[] }>(
    `/api/v1/shares/recipients${qs ? `?${qs}` : ''}`,
    { token },
  );
}

// ─── Tenant / Project / Environment Scope Shares ─────────────────────────

export async function createScopeShare(
  token: string,
  input: {
    scopeLevel: ShareScopeLevel;
    projectId?: string;
    environment?: string;
    email: string;
    permission: 'READ' | 'WRITE';
    expiresAt: string;
    note?: string;
  },
) {
  return apiFetch<{ share: ScopeShareItem }>('/api/v1/shares/scopes', {
    method: 'POST',
    body: input,
    token,
  });
}

export async function listGrantedScopeShares(token: string, projectId?: string) {
  const qs = projectId ? `?projectId=${encodeURIComponent(projectId)}` : '';
  return apiFetch<{ data: ScopeShareItem[] }>(`/api/v1/shares/scopes/granted${qs}`, { token });
}

export async function updateScopeShare(
  token: string,
  scopeShareId: string,
  input: { permission?: 'READ' | 'WRITE'; expiresAt?: string; note?: string | null },
) {
  return apiFetch<{ share: ScopeShareItem }>(`/api/v1/shares/scopes/${scopeShareId}`, {
    method: 'PATCH',
    body: input,
    token,
  });
}

export async function revokeScopeShare(token: string, scopeShareId: string) {
  return apiFetch<{ success: boolean }>(`/api/v1/shares/scopes/${scopeShareId}`, {
    method: 'DELETE',
    token,
  });
}

export async function listReceivedScopeShares(token: string) {
  return apiFetch<{ data: ReceivedScopeShareItem[] }>('/api/v1/shares/scopes/received', { token });
}

export async function getScopeShareSecretValue(token: string, scopeShareId: string, secretId: string) {
  return apiFetch<{
    scopeShareId: string;
    scopeLevel: ShareScopeLevel;
    permission: 'READ' | 'WRITE';
    expiresAt: string;
    credentialType: string;
    name: string;
    folderPath: string;
    environment: string;
    value: string;
    payload: Record<string, unknown> | null;
  }>(`/api/v1/shares/scopes/received/${scopeShareId}/secrets/${secretId}/value`, { token });
}

export async function updateScopeShareSecretValue(
  token: string,
  scopeShareId: string,
  secretId: string,
  input: { value?: string; payload?: Record<string, unknown> },
) {
  return apiFetch<{ success: boolean }>(`/api/v1/shares/scopes/received/${scopeShareId}/secrets/${secretId}/value`, {
    method: 'PUT',
    body: input,
    token,
  });
}

export async function createExternalLink(
  token: string,
  projectId: string,
  secretId: string,
  input: { expiresAt: string; maxViews: number; pin?: string; note?: string },
) {
  return apiFetch<{
    link: { id: string; token: string; maxViews: number; expiresAt: string; pinProtected: boolean; note?: string | null };
  }>(`/api/v1/vault/${projectId}/secrets/${secretId}/external-links`, {
    method: 'POST',
    body: input,
    token,
  });
}

export async function listExternalLinks(token: string, projectId: string, secretId: string) {
  return apiFetch<{ data: ExternalShareLinkItem[] }>(`/api/v1/vault/${projectId}/secrets/${secretId}/external-links`, {
    token,
  });
}

export async function revokeExternalLink(token: string, linkId: string) {
  return apiFetch<{ success: boolean }>(`/api/v1/shares/external/${linkId}`, {
    method: 'DELETE',
    token,
  });
}

export async function getPublicShareMeta(token: string) {
  return apiFetch<{
    credentialName: string | null;
    credentialType: string | null;
    environment: string | null;
    requiresPin: boolean;
    usedViews?: number;
    remainingViews: number;
    maxViews: number;
    expiresAt: string;
    note?: string | null;
  }>(`/api/v1/public/share/${encodeURIComponent(token)}`);
}

export async function revealPublicShare(token: string, pin?: string) {
  return apiFetch<{
    credentialName: string;
    credentialType: string;
    environment: string;
    viewNumber?: number;
    maxViews?: number;
    remainingViews: number;
    expiresAt: string;
    note?: string | null;
    value: string;
    payload: Record<string, unknown> | null;
  }>(`/api/v1/public/share/${encodeURIComponent(token)}/reveal`, {
    method: 'POST',
    body: pin ? { pin } : {},
  });
}

export async function acknowledgePublicShareClose(token: string, copiedConfirmed: boolean) {
  return apiFetch<{
    success: boolean;
    viewCount: number;
    maxViews: number;
    remainingViews: number;
    expiresAt: string;
  }>(`/api/v1/public/share/${encodeURIComponent(token)}/acknowledge-close`, {
    method: 'POST',
    body: { copiedConfirmed },
  });
}

// ─── JIT Access Requests & Webhooks ────────────────────────────────────────

export async function listAccessRequests(token: string, orgId: string) {
  return apiFetch<{ data: AccessRequestItem[] }>(`/api/v1/organizations/${orgId}/access-requests`, { token });
}

export async function createAccessRequest(
  token: string,
  orgId: string,
  projectId: string,
  input: { requestedRole: 'VIEWER' | 'EDITOR' | 'ADMIN'; durationHours: number; reason: string },
) {
  return apiFetch<{ request: AccessRequestItem }>(`/api/v1/organizations/${orgId}/projects/${projectId}/access-requests`, {
    method: 'POST',
    body: input,
    token,
  });
}

export async function reviewAccessRequest(
  token: string,
  orgId: string,
  requestId: string,
  decision: 'APPROVED' | 'DENIED',
) {
  return apiFetch<{ request: AccessRequestItem }>(`/api/v1/organizations/${orgId}/access-requests/${requestId}/review`, {
    method: 'POST',
    body: { decision },
    token,
  });
}

export async function listWebhooks(token: string, orgId: string) {
  return apiFetch<{ data: WebhookItem[] }>(`/api/v1/organizations/${orgId}/webhooks`, { token });
}

export async function createWebhook(
  token: string,
  orgId: string,
  input: { name: string; url: string; channelType?: WebhookChannelType; events: string[]; isActive?: boolean },
) {
  return apiFetch<{ webhook: WebhookItem & { signingSecret: string } }>(`/api/v1/organizations/${orgId}/webhooks`, {
    method: 'POST',
    body: input,
    token,
  });
}

export async function updateWebhook(
  token: string,
  orgId: string,
  webhookId: string,
  input: { name?: string; url?: string; channelType?: WebhookChannelType; events?: string[]; isActive?: boolean },
) {
  return apiFetch<{ webhook: WebhookItem }>(`/api/v1/organizations/${orgId}/webhooks/${webhookId}`, {
    method: 'PATCH',
    body: input,
    token,
  });
}

export async function deleteWebhook(token: string, orgId: string, webhookId: string) {
  return apiFetch<{ success: boolean }>(`/api/v1/organizations/${orgId}/webhooks/${webhookId}`, {
    method: 'DELETE',
    token,
  });
}

export async function pingWebhook(token: string, orgId: string, webhookId: string) {
  return apiFetch<{ status: number; ok: boolean; error?: string | null }>(
    `/api/v1/organizations/${orgId}/webhooks/${webhookId}/ping`,
    {
      method: 'POST',
      token,
    },
  );
}

export async function verifyOrgAuditChain(token: string, orgId: string) {
  return apiFetch<{ valid: boolean; totalChecked: number; brokenAtId?: string; verifiedAt: string }>(
    `/api/v1/organizations/${orgId}/audit/verify`,
    { token },
  );
}

export interface AuditFilters {
  projectId?: string;
  action?: string;
  actorType?: string;
  resourceType?: string;
  from?: string;
  to?: string;
  scope?: 'org' | 'all';
}

function auditQuery(filters: AuditFilters & { page?: number; limit?: number; format?: 'csv' | 'json' }): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (value) params.set(key, String(value));
  }
  return params.toString();
}

/** Saves the entries that match the filters. Returns how many older ones did not fit into the file. */
export async function downloadAuditExport(
  token: string,
  orgId: string,
  format: 'csv' | 'json',
  filters: AuditFilters,
): Promise<number> {
  const res = await request(`/api/v1/organizations/${orgId}/audit/export?${auditQuery({ ...filters, format })}`, { token });
  saveFile(await res.blob(), `infra-vault-audit.${format}`);
  return Number(res.headers.get('X-Left-Out')) || 0;
}

// ─── Machine Identities ───────────────────────────────────────────────────

export async function listPassports(token: string, tenantId: string) {
  return apiFetch<{ data: MachineIdentity[] }>(`/api/v1/identities/${tenantId}/passports`, { token });
}

export async function createPassport(
  token: string,
  tenantId: string,
  input: { name: string; projectId: string; scopes: string[]; expiresAt?: string; allowedIps?: string[] },
) {
  return apiFetch<{
    message: string;
    passport: {
      token: string;
      tenantId: string;
      identityId: string;
      name: string;
      scopes: string[];
      allowedIps?: string[];
      apiUrl: string;
      expiresAt: string | null;
    };
  }>(`/api/v1/identities/${tenantId}/passports`, {
    method: 'POST',
    body: input,
    token,
  });
}

export async function updatePassport(
  token: string,
  tenantId: string,
  identityId: string,
  updates: { name?: string; scopes?: string[]; allowedIps?: string[]; projectId?: string },
) {
  return apiFetch<{ data: MachineIdentity }>(`/api/v1/identities/${tenantId}/passports/${identityId}`, {
    method: 'PATCH',
    body: updates,
    token,
  });
}

export async function revokePassport(token: string, tenantId: string, identityId: string) {
  return apiFetch<{ success: boolean }>(`/api/v1/identities/${tenantId}/passports/${identityId}`, {
    method: 'DELETE',
    token,
  });
}

// ─── Audit & Org Settings ─────────────────────────────────────────────────

export async function listOrgAudit(
  token: string,
  orgId: string,
  limit = 100,
  filters?: AuditFilters & { page?: number },
) {
  return apiFetch<{
    data: AuditEntry[];
    pagination?: { page: number; limit: number; total: number; totalPages: number };
    chainStatus: 'present' | 'empty';
    scope?: 'org' | 'all';
  }>(`/api/v1/organizations/${orgId}/audit?${auditQuery({ ...filters, limit })}`, { token });
}

export async function listOrgSecrets(token: string, orgId: string) {
  return apiFetch<{ secrets: SecretMeta[] }>(`/api/v1/${orgId}/secrets`, { token });
}

export async function getOrgSettings(token: string, orgId: string) {
  return apiFetch<{ settings: ProjectSettings }>(`/api/v1/organizations/${orgId}/settings`, { token });
}

export async function updateOrgSettings(token: string, orgId: string, settings: ProjectSettings) {
  return apiFetch<{ success: boolean }>(`/api/v1/organizations/${orgId}/settings`, {
    method: 'PUT',
    body: settings,
    token,
  });
}

export interface BaselineException {
  key: string;
  expected: string;
  current: string;
  owner: string | null;
  approvedAt: string | null;
  reviewBy: string | null;
  needsReview: boolean;
}

export interface SystemSettingItem {
  /** What the security baseline asks for, and the exception if the value differs. */
  baseline?: string | null;
  exception?: BaselineException | null;
  key: string;
  category: 'general' | 'swagger' | 'smtp' | 'security' | 'sessions' | 'network' | 'oidc' | 'ldap' | 'federation' | string;
  label: string;
  description?: string | null;
  valueType: 'string' | 'number' | 'boolean' | 'secret' | 'select' | string;
  isSecret: boolean;
  options: string[];
  sortOrder: number;
  hasValue: boolean;
  value: string;
  updatedBy?: string | null;
  updatedAt?: string;
}

export async function createSwaggerSession(token: string) {
  return apiFetch<{ success: boolean }>('/api/v1/auth/swagger-session', {
    method: 'POST',
    token,
  });
}

export async function getPublicSystemSettings(explicitToken?: string) {
  const token = explicitToken || heldToken() || undefined;
  return apiFetch<{
    appName: string;
    appBaseUrl: string;
    maintenanceBannerText?: string;
    enableSwagger: boolean;
    allowPasswordLogin: boolean;
    allowOtpLogin?: boolean;
    requireTotp2fa?: boolean;
    clipboardClearSeconds?: number;
    maxExternalShareHours?: number;
    allowExternalShareLinks?: boolean;
    oidcEnabled?: boolean;
    oidcProviderName?: string;
    ldapEnabled?: boolean;
    scimEnabled?: boolean;
    federationEnabled?: boolean;
    requireExternalSharePin?: boolean;
    maxExternalShareViews?: number;
    minPasswordLength?: number;
    sessionIdleTimeoutMinutes?: number;
    globalIpRestrictionEnabled?: boolean;
    vaultReadOnlyMode?: boolean;
    requireStrongPassword?: boolean;
    allowSelfJitApproval?: boolean;
    maxJitDurationHours?: number;
    requirePassportIpAllowlist?: boolean;
    maxPassportTokenTtl?: string;
    auditAutoPruneEnabled?: boolean;
    trashRetentionDays?: number;
    enableScheduledSecurityDigest?: boolean;
    maxInternalShareDays?: number;
    defaultRotationDays?: number;
    accessTokenTtlMinutes?: number;
    invalidateSessionsOnRestart?: boolean;
    maxActiveSessionsPerUser?: number;
    clientIp?: string;
    environment?: string;
    isProduction?: boolean;
    smtpConfigured?: boolean;
  }>('/api/v1/system-settings/public', { token });
}

export async function listSystemSettings(token: string) {
  return apiFetch<{ data: SystemSettingItem[] }>('/api/v1/system-settings', { token });
}

/** Accept a setting that differs from the security baseline for another review period. */
export async function approveSettingException(token: string, key: string) {
  return apiFetch<{ success: boolean; data: SystemSettingItem[] }>(
    `/api/v1/system-settings/${encodeURIComponent(key)}/approve-exception`,
    { method: 'POST', token },
  );
}

export async function updateSystemSettings(token: string, settings: Record<string, string>) {
  return apiFetch<{ success: boolean; updatedKeys: string[]; data: SystemSettingItem[] }>(
    '/api/v1/system-settings',
    {
      method: 'PUT',
      body: { settings },
      token,
    },
  );
}

export async function revealSystemSetting(token: string, key: string) {
  return apiFetch<{ key: string; value: string }>(
    `/api/v1/system-settings/${encodeURIComponent(key)}/reveal`,
    {
      method: 'POST',
      body: {},
      token,
    },
  );
}

export async function testSystemSmtp(token: string, to?: string) {
  return apiFetch<{ ok: boolean; provider?: string; messageId?: string; message: string }>(
    '/api/v1/system-settings/test-smtp',
    {
      method: 'POST',
      body: to ? { to } : {},
      token,
    },
  );
}

export async function getSystemInfo(token: string) {
  return apiFetch<SystemInfoResponse>('/api/v1/system-settings/info', { token });
}

export interface EncryptedBackupBundle {
  format: string;
  createdAt: string;
  saltHex: string;
  ivHex: string;
  authTagHex: string;
  integrityHash: string;
  ciphertextHex: string;
  counts: {
    organizations: number;
    projects: number;
    environments: number;
    folders: number;
    secrets: number;
    versions: number;
    customRoles: number;
    systemSettings: number;
  };
}

export async function exportEncryptedBackup(token: string, passphrase: string) {
  return apiFetch<EncryptedBackupBundle>('/api/v1/system-settings/backup/export', {
    method: 'POST',
    body: { passphrase },
    token,
  });
}

export async function restoreEncryptedBackup(
  token: string,
  input: { passphrase: string; confirmPhrase: string; bundle: unknown },
) {
  return apiFetch<{
    success: boolean;
    summary: {
      restoredOrganizations: number;
      restoredProjects: number;
      restoredSecrets: number;
      restoredVersions: number;
      restoredSettings: number;
    };
  }>('/api/v1/system-settings/backup/restore', {
    method: 'POST',
    body: input,
    token,
  });
}

export async function rewrapMasterKey(token: string, previousMasterKeyHex: string) {
  return apiFetch<{
    success: boolean;
    summary: {
      rewrappedSecrets: number;
      rewrappedVersions: number;
      rewrappedSettings: number;
      rewrappedTotpUsers: number;
      skippedAlreadyValid: number;
    };
  }>('/api/v1/system-settings/kek/rewrap', {
    method: 'POST',
    body: { previousMasterKeyHex },
    token,
  });
}

export async function runMaintenanceNow(token: string) {
  return apiFetch<{
    success: boolean;
    purgedTrashCount: number;
    prunedAuditCount: number;
  }>('/api/v1/system-settings/maintenance/run', {
    method: 'POST',
    body: {},
    token,
  });
}

export async function previewWebhookPayload(
  token: string,
  tenantId: string,
  input: { name?: string; url?: string; channelType?: WebhookChannelType; event?: string },
) {
  return apiFetch<{
    channelType: WebhookChannelType;
    headers: Record<string, string>;
    payload: unknown;
  }>(`/api/v1/organizations/${tenantId}/webhooks/preview`, {
    method: 'POST',
    body: input,
    token,
  });
}

export async function triggerSecurityDigest(token: string, tenantId: string) {
  return apiFetch<{
    success: boolean;
    summary: {
      tenantId: string;
      overdueSecretsCount: number;
      dueSoonSecretsCount: number;
      expiringSharesCount: number;
      overdueNames: string[];
      activeWebhooksCount: number;
    };
  }>(`/api/v1/organizations/${tenantId}/webhooks/digest`, {
    method: 'POST',
    body: {},
    token,
  });
}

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

export async function loadDemoData(
  token: string,
  confirmation: { confirmDemoLoad: boolean; confirmPhrase: string },
) {
  return apiFetch<{ success: boolean; message: string; summary: DemoLoadSummary }>(
    '/api/v1/system-settings/demo-data',
    {
      method: 'POST',
      body: confirmation,
      token,
    },
  );
}

export async function cleanAllData(
  token: string,
  input: { confirmStepOne: boolean; confirmPhrase: string; resetToFactory?: boolean },
) {
  return apiFetch<{
    success: boolean;
    message: string;
    summary: {
      deletedOrganizations: number;
      deletedProjects: number;
      deletedCredentials: number;
      deletedShares: number;
      deletedAuditLogs: number;
      deletedUsers: number;
      resetToFactory: boolean;
    };
    session?: {
      accessToken: string;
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
      organizations: OrganizationSummary[];
    };
  }>('/api/v1/system-settings/danger/clean-all-data', {
    method: 'POST',
    body: input,
    token,
  });
}

export interface TransferFigures {
  days: number;
  exports: { files: number; credentials: number; readableFiles: number };
  imports: { files: number; credentials: number };
  refused: number;
}

export interface OrganizationAnalyticsResponse {
  generatedAt: string;
  scope: { tenantId: string; projectId: string | null };
  portfolio: {
    totalOrganizations: number;
    totalProjects: number;
    totalSecrets: number;
    totalMemberships: number;
    organizations: Array<{
      id: string;
      name: string;
      slug: string;
      icon?: string;
      role: string;
      projectsCount: number;
      secretsCount: number;
      membersCount: number;
      sharesCount: number;
    }>;
  };
  vault: {
    projectsCount: number;
    secretsCount: number;
    trashCount?: number;
    recycleBin?: {
      total: number;
      SECRET: number;
      PROJECT: number;
      VAULT_ENVIRONMENT: number;
      VAULT_FOLDER: number;
      CUSTOM_ROLE: number;
      WEBHOOK: number;
      ORG_MEMBER?: number;
    };
    versionsCount: number;
    multiVersionSecretsCount: number;
    rotationOverdueCount?: number;
    rotationDueSoonCount?: number;
    environmentsCount: number;
    foldersCount: number;
    protectedEnvSecretsCount: number;
    byEnvironment: Array<{ slug: string; count: number; folders: number; isProtected: boolean }>;
    byCredentialType: Array<{ type: string; count: number }>;
    byProject: Array<{
      id: string;
      name: string;
      slug: string;
      secretCount: number;
      envCount: number;
      folderCount: number;
      memberCount: number;
      shareCount: number;
      metadata?: Record<string, unknown> | null;
      updatedAt: string;
    }>;
  };
  shares: {
    receivedCredCount: number;
    receivedFolderCount: number;
    receivedScopeCount?: number;
    grantedTotal: number;
    grantedActive: number;
    expiringSoon48h: number;
    revoked: number;
    expired: number;
    folderSharesActive: number;
    scopeSharesActive?: number;
    externalLinksActive: number;
    externalLinksTotal: number;
    externalLinksTotalViews: number;
    readVsWrite: { read: number; write: number };
  };
  access: {
    membersCount: number;
    totpEnrolledCount?: number;
    totpPendingCount?: number;
    requireTotp2fa?: boolean;
    activeSessionsCount?: number;
    uniqueActiveIpsCount?: number;
    sessionsByAuthMethod?: Array<{ method: string; count: number }>;
    customRolesCount: number;
    builtinRolesCount: number;
    projectMembersCount: number;
    rolesBreakdown: Array<{ role: string; count: number }>;
    jitPending: number;
    jitApproved: number;
    jitDenied: number;
    jitTotal: number;
    activeJitLeases?: number;
    allowSelfJitApproval?: boolean;
    passportsTotal: number;
    passportsActive: number;
    passportsRevoked: number;
    passportsIpBound: number;
    passportsExpiring7d?: number;
  };
  alerts: {
    webhooksTotal: number;
    webhooksActive: number;
    webhooksHealthy: number;
    webhooksFailing: number;
    byChannel: Array<{ channel: string; count: number }>;
  };
  audit: {
    totalCount: number;
    recent14dCount: number;
    recent24hCount: number;
    securityAlerts24h: number;
    machineAuth24h: number;
    uniqueSourceIpsCount?: number;
    topSourceIps?: Array<{ ip: string; count: number }>;
    chainStatus: 'present' | 'empty';
    byAction: Array<{ action: string; count: number }>;
    byActorType: Array<{ actorType: string; count: number }>;
    dailyTrends: Array<{
      date: string;
      label: string;
      auditTotal: number;
      writes: number;
      reads: number;
      shares: number;
      securityAlerts: number;
    }>;
  };
  /** Files with credentials that left or entered the vault. Null without the right to read the audit log */
  transfers?: TransferFigures | null;
  governance?: {
    vaultReadOnlyMode: boolean;
    credentialExportMode: ExportMode;
    maintenanceBannerActive: boolean;
    allowExternalShareLinks: boolean;
    requireExternalSharePin: boolean;
    maxExternalShareViews: number;
    maxJitDurationHours: number;
    requirePassportIpAllowlist: boolean;
    maxPassportTokenTtl: string;
    trashRetentionDays: number;
    enableScheduledSecurityDigest: boolean;
    requireTotp2fa: boolean;
    globalIpRestrictionEnabled: boolean;
    allowSelfJitApproval?: boolean;
    auditAutoPruneEnabled?: boolean;
    dedicatedAuditHmacSecret?: boolean;
  };
}

export async function getOrganizationAnalytics(token: string, orgId: string, projectId?: string) {
  const qs = projectId ? `?projectId=${encodeURIComponent(projectId)}` : '';
  return apiFetch<OrganizationAnalyticsResponse>(`/api/v1/organizations/${orgId}/analytics${qs}`, { token });
}

// ─── Unified Recycle Bin ────────────────────────────────────────────────────

export type RecycleBinItemKind =
  | 'SECRET'
  | 'PROJECT'
  | 'VAULT_ENVIRONMENT'
  | 'VAULT_FOLDER'
  | 'CUSTOM_ROLE'
  | 'WEBHOOK'
  | 'ORG_MEMBER';

export interface UnifiedRecycleBinItem {
  id: string;
  itemKind: RecycleBinItemKind;
  entityId: string;
  title: string;
  subtitle: string | null;
  projectId: string | null;
  projectName: string | null;
  environment: string | null;
  folderPath: string | null;
  credentialType: string | null;
  version: number | null;
  deletedById: string | null;
  deletedByEmail: string | null;
  deletedAt: string;
  canRestore: boolean;
  canPurge: boolean;
  details: Record<string, unknown>;
}

export interface RecycleBinCounts {
  total: number;
  SECRET: number;
  PROJECT: number;
  VAULT_ENVIRONMENT: number;
  VAULT_FOLDER: number;
  CUSTOM_ROLE: number;
  WEBHOOK: number;
  ORG_MEMBER: number;
}

export async function listRecycleBin(
  token: string,
  params?: { type?: RecycleBinItemKind | 'ALL'; projectId?: string; search?: string },
) {
  const sp = new URLSearchParams();
  if (params?.type && params.type !== 'ALL') sp.set('type', params.type);
  if (params?.projectId) sp.set('projectId', params.projectId);
  if (params?.search?.trim()) sp.set('search', params.search.trim());
  const qs = sp.toString();
  return apiFetch<{ items: UnifiedRecycleBinItem[]; counts: RecycleBinCounts }>(
    `/api/v1/recycle-bin${qs ? `?${qs}` : ''}`,
    { token },
  );
}

export async function restoreRecycleBinItem(token: string, itemKind: RecycleBinItemKind, id: string) {
  return apiFetch<{ itemKind: RecycleBinItemKind; restored: unknown }>(
    `/api/v1/recycle-bin/${encodeURIComponent(itemKind)}/${encodeURIComponent(id)}/restore`,
    { method: 'POST', token },
  );
}

export async function purgeRecycleBinItem(token: string, itemKind: RecycleBinItemKind, id: string) {
  return apiFetch<{ success: boolean; itemKind: RecycleBinItemKind }>(
    `/api/v1/recycle-bin/${encodeURIComponent(itemKind)}/${encodeURIComponent(id)}/purge`,
    { method: 'DELETE', token },
  );
}

export async function emptyRecycleBin(
  token: string,
  confirmText: string,
  type: RecycleBinItemKind | 'ALL' = 'ALL',
) {
  return apiFetch<{ success: boolean; totalPurged: number }>(
    '/api/v1/recycle-bin/empty',
    { method: 'POST', token, body: { confirmText, type } },
  );
}

export async function bulkRestoreRecycleBinItems(
  token: string,
  items: Array<{ itemKind: RecycleBinItemKind; id: string }>,
) {
  return apiFetch<{
    success: boolean;
    restoredCount: number;
    failed: Array<{ itemKind: RecycleBinItemKind; id: string; error: string }>;
  }>('/api/v1/recycle-bin/bulk-restore', {
    method: 'POST',
    token,
    body: { items },
  });
}

export async function bulkPurgeRecycleBinItems(
  token: string,
  items: Array<{ itemKind: RecycleBinItemKind; id: string }>,
) {
  return apiFetch<{
    success: boolean;
    purgedCount: number;
    failed: Array<{ itemKind: RecycleBinItemKind; id: string; error: string }>;
  }>('/api/v1/recycle-bin/bulk-purge', {
    method: 'POST',
    token,
    body: { items },
  });
}

export async function healthCheck() {
  return apiFetch<{ status: string }>('/health');
}

// ─── Enterprise Identity Federation (OIDC / LDAP / SCIM / Role Mapping / Workloads) ─

export type ExternalLoginResponse = Awaited<ReturnType<typeof login>>;

/** Leave for the identity provider. With `isConfirmation` it has to ask for the credentials again. */
export function openSingleSignOn(returnTo: string, isConfirmation = false): void {
  const query = new URLSearchParams({ redirect: returnTo, ...(isConfirmation ? { reauth: '1' } : {}) });
  // An address of the API, not a page of this app
  window.location.assign(new URL(`${getApiBase()}/api/v1/auth/oidc/login?${query}`, window.location.origin));
}

export async function exchangeOidcCode(ssoCode: string, totpCode?: string) {
  return apiFetch<ExternalLoginResponse>('/api/v1/auth/oidc/exchange', {
    method: 'POST',
    body: { ssoCode, ...(totpCode ? { totpCode } : {}) },
  });
}

export async function ldapLogin(username: string, password: string, totpCode?: string) {
  return apiFetch<ExternalLoginResponse>('/api/v1/auth/ldap/login', {
    method: 'POST',
    body: { username, password, ...(totpCode ? { totpCode } : {}) },
  });
}

export type FederatedPreset = 'GITHUB_ACTIONS' | 'GITLAB_CI' | 'KUBERNETES' | 'CUSTOM_OIDC';

export interface FederationPresetsResponse {
  federatedPresets: Record<
    FederatedPreset,
    { label: string; issuerUrl: string; audience: string; subjectHint: string; sampleClaims: Record<string, string> }
  >;
  oidcPresets: Array<{ id: string; label: string; scopes: string; groupsClaim: string }>;
}

export interface RoleMappingRuleItem {
  id: string;
  tenantId: string;
  sourceType: 'ANY' | 'OIDC' | 'LDAP' | 'SCIM';
  claimName: string;
  matchType: 'EXACT' | 'PREFIX' | 'CONTAINS' | 'REGEX';
  claimValue: string;
  targetRole: 'USER' | 'AUDITOR' | 'ADMIN' | 'OWNER';
  targetCustomRoleId: string | null;
  targetProjectId: string | null;
  targetProjectRole: 'VIEWER' | 'EDITOR' | 'ADMIN' | null;
  priority: number;
  isActive: boolean;
  description: string | null;
  createdAt: string;
  targetCustomRole?: { id: string; name: string; baseRole: string; color: string } | null;
  targetProject?: { id: string; name: string; slug: string } | null;
}

export interface ScimTokenItem {
  id: string;
  tenantId: string;
  name: string;
  tokenPrefix: string;
  allowedIps: string[];
  isActive: boolean;
  expiresAt: string | null;
  lastUsedAt: string | null;
  revokedAt: string | null;
  createdAt: string;
}

export interface FederatedPolicyItem {
  id: string;
  tenantId: string;
  projectId: string;
  name: string;
  description: string | null;
  providerPreset: FederatedPreset;
  issuerUrl: string;
  jwksUri: string | null;
  audience: string;
  subjectPattern: string;
  claimConditions: Record<string, string> | null;
  scopes: string[];
  allowedIps: string[];
  maxTokenTtl: string;
  isActive: boolean;
  lastExchangedAt: string | null;
  exchangeCount: number;
  createdAt: string;
  /** Why no token is accepted with it, for example because it is older than a rule. */
  problem?: string | null;
  project?: { id: string; name: string; slug: string };
}

export async function getFederationPresets(token: string) {
  return apiFetch<FederationPresetsResponse>('/api/v1/federation/presets', { token });
}

export async function testOidcDiscovery(token: string, input?: { issuerUrl?: string; allowInternal?: boolean }) {
  return apiFetch<{
    ok: boolean;
    issuer: string;
    authorizationEndpoint: string;
    tokenEndpoint: string;
    jwksUri: string;
    userinfoEndpoint: string | null;
    jwksKeyCount: number;
    scopesSupported: string[];
  }>('/api/v1/federation/oidc/test', { method: 'POST', body: input || {}, token });
}

export async function testLdapConnection(token: string, username?: string) {
  return apiFetch<{
    ok: boolean;
    bindDn: string;
    baseDn: string;
    sampleUser: { dn: string; email?: string; displayName?: string; groups: string[] } | null;
  }>('/api/v1/federation/ldap/test', { method: 'POST', body: username ? { username } : {}, token });
}

export async function listRoleMappings(token: string, tenantId: string) {
  return apiFetch<{
    rules: RoleMappingRuleItem[];
    /** Whether a rule may add people who are not members yet when they sign in */
    autoJoin: boolean;
  }>(`/api/v1/federation/${tenantId}/role-mappings`, { token });
}

export async function createRoleMapping(
  token: string,
  tenantId: string,
  input: {
    sourceType: 'ANY' | 'OIDC' | 'LDAP' | 'SCIM';
    claimName: string;
    matchType: 'EXACT' | 'PREFIX' | 'CONTAINS' | 'REGEX';
    claimValue: string;
    targetRole: 'USER' | 'AUDITOR' | 'ADMIN' | 'OWNER';
    targetCustomRoleId?: string | null;
    targetProjectId?: string | null;
    targetProjectRole?: 'VIEWER' | 'EDITOR' | 'ADMIN' | null;
    priority?: number;
    isActive?: boolean;
    description?: string;
  },
) {
  return apiFetch<{ rule: RoleMappingRuleItem }>(`/api/v1/federation/${tenantId}/role-mappings`, {
    method: 'POST',
    body: input,
    token,
  });
}

export async function updateRoleMapping(
  token: string,
  tenantId: string,
  ruleId: string,
  patch: Partial<{ isActive: boolean; priority: number; targetRole: 'USER' | 'AUDITOR' | 'ADMIN' | 'OWNER'; claimValue: string }>,
) {
  return apiFetch<{ rule: RoleMappingRuleItem }>(`/api/v1/federation/${tenantId}/role-mappings/${ruleId}`, {
    method: 'PATCH',
    body: patch,
    token,
  });
}

export async function deleteRoleMapping(token: string, tenantId: string, ruleId: string) {
  return apiFetch<{ success: boolean }>(`/api/v1/federation/${tenantId}/role-mappings/${ruleId}`, {
    method: 'DELETE',
    token,
  });
}

export async function simulateRoleMapping(
  token: string,
  tenantId: string,
  input: { sourceType: 'ANY' | 'OIDC' | 'LDAP' | 'SCIM'; claims: Record<string, unknown>; groups: string[] },
) {
  return apiFetch<{
    matchedRules: Array<{
      id: string;
      claimName: string;
      matchType: string;
      claimValue: string;
      targetRole: string;
      targetProjectId: string | null;
      targetProjectRole: string | null;
    }>;
    resolvedOrgRole: string;
    resolvedCustomRoleId: string | null;
    resolvedProjects: Array<{ projectId: string; role: string }>;
  }>(`/api/v1/federation/${tenantId}/role-mappings/simulate`, {
    method: 'POST',
    body: input,
    token,
  });
}

export async function listScimTokens(token: string, tenantId: string) {
  return apiFetch<{ tokens: ScimTokenItem[] }>(`/api/v1/federation/${tenantId}/scim-tokens`, { token });
}

export async function createScimToken(
  token: string,
  tenantId: string,
  input: { name: string; allowedIps?: string; expiresInDays?: number },
) {
  return apiFetch<{ token: string; record: ScimTokenItem }>(`/api/v1/federation/${tenantId}/scim-tokens`, {
    method: 'POST',
    body: input,
    token,
  });
}

export async function revokeScimToken(token: string, tenantId: string, tokenId: string) {
  return apiFetch<{ success: boolean }>(`/api/v1/federation/${tenantId}/scim-tokens/${tokenId}`, {
    method: 'DELETE',
    token,
  });
}

export async function listFederatedPolicies(token: string, tenantId: string, projectId?: string) {
  const qs = projectId ? `?projectId=${encodeURIComponent(projectId)}` : '';
  return apiFetch<{ policies: FederatedPolicyItem[] }>(`/api/v1/federation/${tenantId}/policies${qs}`, { token });
}

export async function createFederatedPolicy(
  token: string,
  tenantId: string,
  input: {
    projectId: string;
    name: string;
    description?: string;
    providerPreset: FederatedPreset;
    issuerUrl: string;
    jwksUri?: string | null;
    audience: string;
    subjectPattern: string;
    claimConditions?: Record<string, string> | null;
    scopes: string[];
    allowedIps?: string;
    maxTokenTtl?: string;
    isActive?: boolean;
  },
) {
  return apiFetch<{ policy: FederatedPolicyItem }>(`/api/v1/federation/${tenantId}/policies`, {
    method: 'POST',
    body: input,
    token,
  });
}

export async function updateFederatedPolicy(
  token: string,
  tenantId: string,
  policyId: string,
  patch: Partial<{ isActive: boolean; scopes: string[]; subjectPattern: string; allowedIps: string; maxTokenTtl: string }>,
) {
  return apiFetch<{ policy: FederatedPolicyItem }>(`/api/v1/federation/${tenantId}/policies/${policyId}`, {
    method: 'PATCH',
    body: patch,
    token,
  });
}

export async function deleteFederatedPolicy(token: string, tenantId: string, policyId: string) {
  return apiFetch<{ success: boolean }>(`/api/v1/federation/${tenantId}/policies/${policyId}`, {
    method: 'DELETE',
    token,
  });
}
