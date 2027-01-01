'use client';

import AppPageHeader from '@/components/AppPageHeader';
import RoutePermissionGuard from '@/components/RoutePermissionGuard';
import { RuntimeCliPageDashboard } from '@/components/dashboards/SecurityOpsDashboards';
import OrgAvatar from '@/components/OrgAvatar';
import { PageModeTabs, usePageModeTab } from '@/components/PageViewChrome';
import SmoothSelect from '@/components/SmoothSelect';
import {
  IconActivity,
  IconBuilding,
  IconCompass,
  IconCopy,
  IconKey,
  IconTerminal,
} from '@/components/kv-icons';
import { evaluateUiAccess } from '@/lib/access-control';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import * as api from '@/lib/api';
import { shellArgument } from '@/lib/connection-command';
import { useResetOnChange } from '@/lib/use-reset-on-change';
import Link from 'next/link';
import { useEffect, useMemo, useState } from 'react';

type CliTabMode = 'cli' | 'api' | 'templates' | 'config';
type CliSubcommand = 'run' | 'export' | 'get';
type ExportFormat = 'dotenv' | 'json' | 'shell';
type ProdTemplate = 'docker' | 'kubernetes' | 'github' | 'sdk';

/** Arguments are visible to every user of a machine, so the passport is never one of them. */
const TOKEN_HINT = '# Reads the passport from INFRA_VAULT_TOKEN (or use --token-file <path>)';

export default function RuntimeCliPage() {
  const { accessToken, user, activeOrganization, activeProject, projects, selectProject } = useAuth();
  const uiAccess = useMemo(
    () => evaluateUiAccess({ user, activeOrganization, projects }),
    [user, activeOrganization, projects],
  );
  const { addToast } = useToast();

  const [mode, setMode] = useState<CliTabMode>('cli');
  const { mode: pageMode, setMode: setPageMode, observer: pageTabObserver } = usePageModeTab('workspace');
  const [selectedProjId, setSelectedProjId] = useState('');
  const [vaultEnvs, setVaultEnvs] = useState<api.VaultEnvironmentItem[]>([]);
  const [selectedEnv, setSelectedEnv] = useState('production');
  const [folderPath, setFolderPath] = useState('');
  const [secretNameInput, setSecretNameInput] = useState('DATABASE_URL');
  const [secretFieldInput, setSecretFieldInput] = useState('');
  const [passportInput, setPassportInput] = useState('bv_xxxxxxxx');
  const [customApiUrl, setCustomApiUrl] = useState(() => api.getApiBase());

  // Production CLI options
  const [cliSubcommand, setCliSubcommand] = useState<CliSubcommand>('run');
  const [exportFormat, setExportFormat] = useState<ExportFormat>('dotenv');
  const [useApiLoginFlag, setUseApiLoginFlag] = useState(true);
  const [watchMode, setWatchMode] = useState(false);
  const [watchInterval, setWatchInterval] = useState('60');
  const [useRepoConfig, setUseRepoConfig] = useState(false);
  const [tokenTtl, setTokenTtl] = useState<'15m' | '1h' | '4h' | '12h' | '24h'>('1h');
  const [runCommand, setRunCommand] = useState('node server.js');
  const [prodTemplate, setProdTemplate] = useState<ProdTemplate>('docker');

  // Live API Login + Atomic Bundle Tester state
  const [testingLogin, setTestingLogin] = useState(false);
  const [loginTestResult, setLoginTestResult] = useState<{
    identityName: string;
    identityId: string;
    tenantId: string;
    scopes: string[];
    expiresIn: string;
    bearerPreview: string;
    bundleCount: number | null;
    bundleVarCount: number | null;
    bundleEtag: string | null;
    bundleMs: number | null;
    bundleError?: string | null;
  } | null>(null);

  // Follow the active project; without one, keep the selection or start with the first project.
  const nextProjId = activeProject?.id || selectedProjId || projects[0]?.id || '';
  if (nextProjId !== selectedProjId) setSelectedProjId(nextProjId);

  const effectiveProjectId = selectedProjId || activeProject?.id || '<PROJECT_ID>';
  const effectiveProject = projects.find(p => p.id === effectiveProjectId) || activeProject;

  useResetOnChange(Boolean(accessToken && selectedProjId), () => setVaultEnvs([]));

  useEffect(() => {
    if (!accessToken || !selectedProjId || !uiAccess.canAccessRuntimeCli) return;
    let cancelled = false;
    api
      .listVaultEnvironments(accessToken, selectedProjId)
      .then(res => {
        if (!cancelled) setVaultEnvs(res.data || []);
      })
      .catch(() => {
        if (!cancelled) setVaultEnvs([]);
      });
    return () => {
      cancelled = true;
    };
  }, [accessToken, selectedProjId, uiAccess.canAccessRuntimeCli]);

  const availableEnvs = useMemo(() => {
    if (vaultEnvs.length > 0) {
      return vaultEnvs.map(v => ({
        value: v.slug,
        label: `${v.icon ? `${v.icon} ` : ''}${v.name} (${v.slug})`,
      }));
    }
    const list = effectiveProject?.environmentDefaults?.length
      ? effectiveProject.environmentDefaults
      : ['development', 'quality', 'staging', 'production'];
    return list.map(env => ({ value: env, label: env }));
  }, [vaultEnvs, effectiveProject]);

  const effectiveApiUrl = (customApiUrl.trim() || api.getApiBase() || 'https://localhost:8443').replace(/\/+$/, '');
  const cleanEnv = availableEnvs.some(env => env.value === selectedEnv) ? selectedEnv : availableEnvs[0].value;
  const cleanFolder = folderPath.trim();
  const cleanSecretName = secretNameInput.trim() || 'DATABASE_URL';
  const cleanField = secretFieldInput.trim();
  const cleanInterval = String(Math.max(5, Number(watchInterval) || 60));

  const repoConfigJson = useMemo(
    () =>
      JSON.stringify(
        {
          apiUrl: effectiveApiUrl,
          projectId: effectiveProjectId,
          defaultEnvironment: cleanEnv,
          ...(cleanFolder ? { folderPath: cleanFolder } : {}),
        },
        null,
        2,
      ),
    [effectiveApiUrl, effectiveProjectId, cleanEnv, cleanFolder],
  );

  const cliSnippet = useMemo(() => {
    const baseFlags = useRepoConfig
      ? []
      : [
          `  --url ${effectiveApiUrl} \\`,
          `  --project ${effectiveProjectId} \\`,
          `  --env ${cleanEnv} \\`,
          ...(cleanFolder ? [`  --folder ${shellArgument(cleanFolder)} \\`] : []),
        ];

    if (useApiLoginFlag) {
      baseFlags.push(`  --api-login \\`);
    }

    if (cliSubcommand === 'export') {
      return [
        TOKEN_HINT,
        `bash scripts/iv-run.sh export \\`,
        ...baseFlags,
        `  --format ${exportFormat}`,
      ].join('\n');
    }

    if (cliSubcommand === 'get') {
      return [
        TOKEN_HINT,
        `bash scripts/iv-run.sh get ${shellArgument(cleanSecretName)} \\`,
        ...baseFlags,
        ...(cleanField ? [`  --field ${shellArgument(cleanField)} \\`] : []),
        `  --format raw`,
      ].join('\n');
    }

    return [
      TOKEN_HINT,
      `bash scripts/iv-run.sh run \\`,
      ...baseFlags,
      ...(watchMode ? [`  --watch --interval ${cleanInterval} \\`] : []),
      `  -- ${runCommand.trim() || 'node server.js'}`,
    ].join('\n');
  }, [
    useRepoConfig,
    effectiveApiUrl,
    effectiveProjectId,
    cleanEnv,
    cleanFolder,
    useApiLoginFlag,
    cliSubcommand,
    exportFormat,
    cleanSecretName,
    cleanField,
    watchMode,
    cleanInterval,
    runCommand,
  ]);

  const folderBodyPart = cleanFolder ? `"folderPath":"${cleanFolder}",` : '';
  const valueQuery = cleanFolder ? `?folderPath=${encodeURIComponent(cleanFolder)}&resolve=true` : '?resolve=true';

  const apiLoginCurl = `# 1. Machine Passport API Login -> short-lived Bearer JWT (${tokenTtl})
# INFRA_VAULT_TOKEN holds the passport. Sending it through standard input keeps it out of the process list.
ACCESS_TOKEN=$(printf '{"token":"%s","expiresIn":"${tokenTtl}"}' "$INFRA_VAULT_TOKEN" | curl -sS -X POST "${effectiveApiUrl}/api/v1/auth/passport-login" \\
  -H "Content-Type: application/json" \\
  --data-binary @- | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.accessToken){console.error(d);process.exit(1);} console.log(d.accessToken);")

# 2. Atomic Runtime Bundle (single request for all secrets, supports If-None-Match 304)
curl -sS -X POST "${effectiveApiUrl}/api/v1/projects/${effectiveProjectId}/environments/${encodeURIComponent(cleanEnv)}/runtime-bundle" \\
  -H @<(printf 'Authorization: Bearer %s' "$ACCESS_TOKEN") \\
  -H "Content-Type: application/json" \\
  -d '{${folderBodyPart}"resolve":true}'

# 3. Single Credential Fetch (returns value + structured JSON payload)
curl -sS "${effectiveApiUrl}/api/v1/projects/${effectiveProjectId}/environments/${encodeURIComponent(cleanEnv)}/secrets/${encodeURIComponent(cleanSecretName)}/value${valueQuery}" \\
  -H @<(printf 'Authorization: Bearer %s' "$ACCESS_TOKEN")`;

  const productionTemplateSnippet = useMemo(() => {
    if (prodTemplate === 'docker') {
      return `# Dockerfile / docker-compose production entrypoint (zero .env files on disk)
ENV INFRA_VAULT_URL="${effectiveApiUrl}"
ENV INFRA_VAULT_PROJECT_ID="${effectiveProjectId}"
ENV INFRA_VAULT_ENV="${cleanEnv}"
ENV INFRA_VAULT_API_LOGIN="true"

# Pass INFRA_VAULT_TOKEN at runtime via Docker secret or orchestrator:
CMD ["bash", "scripts/iv-run.sh", "run", "--watch", "--interval", "60", "--", "node", "dist/server.js"]`;
    }
    if (prodTemplate === 'kubernetes') {
      return `# Kubernetes Deployment with Memory-Only Sidecar/Wrapper
apiVersion: apps/v1
kind: Deployment
metadata:
  name: app-production
spec:
  template:
    spec:
      containers:
        - name: app
          image: your-registry/app:latest
          command: ["bash", "scripts/iv-run.sh", "run", "--watch", "--interval", "60", "--", "node", "server.js"]
          env:
            - name: INFRA_VAULT_URL
              value: "${effectiveApiUrl}"
            - name: INFRA_VAULT_PROJECT_ID
              value: "${effectiveProjectId}"
            - name: INFRA_VAULT_ENV
              value: "${cleanEnv}"
            - name: INFRA_VAULT_API_LOGIN
              value: "true"
            - name: INFRA_VAULT_TOKEN
              valueFrom:
                secretKeyRef:
                  name: infravault-passport
                  key: token`;
    }
    if (prodTemplate === 'github') {
      return `# .github/workflows/deploy.yml — the secrets exist only in the memory of your deploy command.
# Do not write them to $GITHUB_ENV: every later step prints that in its log.
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - name: Deploy with the secrets of Infra Vault
        env:
          INFRA_VAULT_TOKEN: \${{ secrets.INFRA_VAULT_TOKEN }}
        run: |
          bash scripts/iv-run.sh run \\
            --url "${effectiveApiUrl}" \\
            --project "${effectiveProjectId}" \\
            --env "${cleanEnv}" \\
            --api-login \\
            -- ./deploy.sh`;
    }
    return `// Node.js 18+ Production Boot Loader (zero external dependencies)
async function loadInfraVaultSecrets() {
  const login = await fetch('${effectiveApiUrl}/api/v1/auth/passport-login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token: process.env.INFRA_VAULT_TOKEN, expiresIn: '${tokenTtl}' }),
  }).then(r => r.json());

  const bundle = await fetch(
    '${effectiveApiUrl}/api/v1/projects/${effectiveProjectId}/environments/${encodeURIComponent(cleanEnv)}/runtime-bundle',
    {
      method: 'POST',
      headers: { Authorization: \`Bearer \${login.accessToken}\`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ ${cleanFolder ? `folderPath: '${cleanFolder}', ` : ''}resolve: true }),
    },
  ).then(r => r.json());

  Object.assign(process.env, bundle.variables);
  return bundle;
}`;
  }, [prodTemplate, effectiveApiUrl, effectiveProjectId, cleanEnv, cleanFolder, tokenTtl]);

  const activeSnippet =
    mode === 'cli'
      ? cliSnippet
      : mode === 'api'
        ? apiLoginCurl
        : mode === 'templates'
          ? productionTemplateSnippet
          : repoConfigJson;

  function handleDownloadRepoConfig() {
    const blob = new Blob([repoConfigJson + '\n'], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = '.infravault.json';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    addToast('Downloaded .infravault.json (safe to commit to repository)');
  }

  async function handleTestApiLogin() {
    if (!passportInput.trim() || passportInput.trim() === 'bv_xxxxxxxx') {
      addToast('Paste a real bv_... Machine Passport token first', 'error');
      return;
    }
    setTestingLogin(true);
    setLoginTestResult(null);
    try {
      const loginRes = await api.passportLogin(passportInput.trim(), tokenTtl);
      let bundleCount: number | null = null;
      let bundleVarCount: number | null = null;
      let bundleEtag: string | null = null;
      let bundleMs: number | null = null;
      let bundleError: string | null = null;

      if (selectedProjId) {
        const started = performance.now();
        try {
          const bundleRes = await fetch(
            `${effectiveApiUrl}/api/v1/projects/${encodeURIComponent(selectedProjId)}/environments/${encodeURIComponent(cleanEnv)}/runtime-bundle`,
            {
              method: 'POST',
              headers: {
                Authorization: `Bearer ${loginRes.accessToken}`,
                'Content-Type': 'application/json',
              },
              body: JSON.stringify({
                ...(cleanFolder ? { folderPath: cleanFolder } : {}),
                resolve: true,
              }),
            },
          );
          bundleMs = Math.round(performance.now() - started);
          const bundleJson = await bundleRes.json().catch(() => ({}));
          if (bundleRes.ok) {
            bundleCount = typeof bundleJson.count === 'number' ? bundleJson.count : 0;
            bundleVarCount = bundleJson.variables ? Object.keys(bundleJson.variables).length : 0;
            bundleEtag = typeof bundleJson.etag === 'string' ? bundleJson.etag : null;
          } else {
            bundleError = bundleJson.error || `HTTP ${bundleRes.status}`;
          }
        } catch (err: unknown) {
          bundleError = (err as Error).message;
        }
      }

      setLoginTestResult({
        identityName: loginRes.identity.name,
        identityId: loginRes.identity.id,
        tenantId: loginRes.identity.tenantId,
        scopes: loginRes.identity.scopes,
        expiresIn: loginRes.expiresIn,
        bearerPreview: `${loginRes.accessToken.slice(0, 22)}…${loginRes.accessToken.slice(-10)}`,
        bundleCount,
        bundleVarCount,
        bundleEtag,
        bundleMs,
        bundleError,
      });
      addToast('Passport API login & atomic runtime bundle test succeeded');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setTestingLogin(false);
    }
  }

  return (
    <RoutePermissionGuard
      allowed={uiAccess.canAccessRuntimeCli}
      pageTitle="Runtime CLI & Production API"
      requiredHint="manage_identities, manage_secrets, rotate_secrets, export_secrets, manage_projects, or Project Editor/Admin"
    >
      <AppPageHeader
        kicker="Zero-Disk Runtime Secret Injection & Production CLI"
        title="Runtime CLI & Production API"
        icon={<IconTerminal size={20} />}
        description="Infisical-style memory-only secret injection (run, export, get, --watch ETag hot reload), .infravault.json repo config, and single-request atomic /runtime-bundle delivery."
      />

      <PageModeTabs
        mode={pageMode}
        onChange={setPageMode}
        observer={pageTabObserver}
        primaryLabel="Runtime CLI"
        primaryIcon={<IconTerminal size={15} />}
      />

      {pageMode === 'dashboard' ? (
        <RuntimeCliPageDashboard
          accessToken={accessToken}
          activeOrganization={activeOrganization}
          activeProject={effectiveProject || null}
          projects={projects}
          canSeePassports={uiAccess.accessTabs.passports}
        />
      ) : (
        <div className="split-layout">
          {/* Active Workspace Card */}
          <div className="card">
            <div className="section-header">
              <div className="section-header-title">
                <span className="section-icon">
                  <IconBuilding size={16} />
                </span>
                <h3 style={{ margin: 0, fontSize: '1rem' }}>Active Workspace</h3>
              </div>
              <span className="badge badge-primary">
                {user?.customRoleName || user?.role?.toUpperCase() || 'USER'}
              </span>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
              <div>
                <div className="form-label">Organization</div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', marginTop: 2 }}>
                  <OrgAvatar
                    name={activeOrganization?.name}
                    icon={activeOrganization?.icon}
                    imageUrl={activeOrganization?.imageUrl}
                    size={30}
                  />
                  <span style={{ fontWeight: 600 }}>{activeOrganization?.name || '—'}</span>
                </div>
                {activeOrganization?.id && (
                  <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.73rem', color: 'var(--outline)', marginTop: 4 }}>
                    {activeOrganization.id}
                  </div>
                )}
              </div>

              <div>
                <div className="form-label">Selected Project</div>
                <div style={{ fontWeight: 600 }}>{effectiveProject?.name || 'None selected'}</div>
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.73rem', color: 'var(--outline)', marginTop: 3 }}>
                  {effectiveProject?.id || 'Choose a project on the right or from Workspace Switcher'}
                </div>
              </div>

              <div>
                <div className="form-label">Production API Base URL</div>
                <input
                  className="form-input"
                  style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem' }}
                  placeholder="https://vault.company.com"
                  value={customApiUrl}
                  onChange={e => setCustomApiUrl(e.target.value)}
                />
              </div>

              <div>
                <div className="form-label">Operator Email</div>
                <div style={{ fontSize: '0.84rem', fontFamily: 'var(--font-mono)' }}>{user?.email}</div>
              </div>

              <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', paddingTop: '0.55rem', borderTop: '1px solid var(--border-subtle)' }}>
                <Link href="/workspace" className="vault-scope-btn" style={{ textDecoration: 'none' }}>
                  <IconCompass size={14} />
                  <span>Switch Org / Project</span>
                </Link>
                <Link href="/access?tab=passports" className="vault-scope-btn accent" style={{ textDecoration: 'none' }}>
                  <IconKey size={14} />
                  <span>Manage Passports</span>
                </Link>
              </div>
            </div>
          </div>

          {/* Interactive Runtime CLI, Templates & Atomic Bundle Tester */}
          <div className="card">
            <div className="section-header">
              <div className="section-header-title">
                <span className="section-icon">
                  <IconTerminal size={16} />
                </span>
                <h3 style={{ margin: 0, fontSize: '1rem', display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                  <span>
                    {mode === 'cli'
                      ? 'Production CLI Runner'
                      : mode === 'api'
                        ? 'REST API & Atomic Bundle'
                        : mode === 'templates'
                          ? 'Production Deployment Templates'
                          : 'Repository Config (.infravault.json)'}
                  </span>
                  <code style={{ fontSize: '0.73rem', padding: '0.1rem 0.45rem', borderRadius: 6, background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)', color: 'var(--primary)' }}>
                    {mode === 'cli'
                      ? 'scripts/iv-run.sh'
                      : mode === 'api'
                        ? 'POST /runtime-bundle'
                        : mode === 'templates'
                          ? prodTemplate
                          : '.infravault.json'}
                  </code>
                </h3>
              </div>
              <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap' }}>
                {mode === 'config' && (
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ fontSize: '0.76rem', padding: '0.32rem 0.72rem' }}
                    onClick={handleDownloadRepoConfig}
                  >
                    💾 Download .infravault.json
                  </button>
                )}
                <button
                  type="button"
                  className="btn btn-primary"
                  style={{ fontSize: '0.76rem', padding: '0.32rem 0.78rem', display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}
                  onClick={() => {
                    navigator.clipboard.writeText(activeSnippet);
                    addToast('Copied production snippet to clipboard');
                  }}
                >
                  <IconCopy size={14} />
                  <span>Copy Snippet</span>
                </button>
              </div>
            </div>

            <div className="tab-strip" style={{ marginBottom: 'var(--space-md)' }} role="tablist">
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'cli'}
                className={`tab-pill ${mode === 'cli' ? 'active' : ''}`}
                onClick={() => setMode('cli')}
              >
                <IconTerminal size={13} />
                <span>CLI Runner</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'api'}
                className={`tab-pill ${mode === 'api' ? 'active' : ''}`}
                onClick={() => setMode('api')}
              >
                <IconKey size={13} />
                <span>REST &amp; Atomic Bundle</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'templates'}
                className={`tab-pill ${mode === 'templates' ? 'active' : ''}`}
                onClick={() => setMode('templates')}
              >
                <span>🚀 Prod Templates</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'config'}
                className={`tab-pill ${mode === 'config' ? 'active' : ''}`}
                onClick={() => setMode('config')}
              >
                <span>⚙️ .infravault.json</span>
              </button>
            </div>

            {/* Interactive Target Parameters */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '0.55rem', marginBottom: 'var(--space-md)' }}>
              <div>
                <label htmlFor="cli-project" className="form-label">Project</label>
                <SmoothSelect id="cli-project"
                  value={selectedProjId}
                  onChange={val => {
                    setSelectedProjId(val);
                    if (val) selectProject(val);
                  }}
                  options={
                    projects.length === 0
                      ? [{ value: '', label: 'No project available' }]
                      : projects.map(p => ({ value: p.id, label: p.name }))
                  }
                />
              </div>

              <div>
                <label htmlFor="cli-environment" className="form-label">Environment</label>
                <SmoothSelect id="cli-environment"
                  value={cleanEnv}
                  onChange={setSelectedEnv}
                  options={availableEnvs}
                />
              </div>

              <div>
                <label htmlFor="cli-folder" className="form-label">Folder (Optional)</label>
                <input id="cli-folder"
                  className="form-input"
                  style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}
                  placeholder="server-9/db"
                  value={folderPath}
                  onChange={e => setFolderPath(e.target.value)}
                />
              </div>

              <div>
                <label htmlFor="cli-passport-token" className="form-label">Passport Token</label>
                <input id="cli-passport-token"
                  className="form-input"
                  style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}
                  placeholder="bv_xxxxxxxx"
                  value={passportInput}
                  onChange={e => setPassportInput(e.target.value)}
                />
              </div>
            </div>

            {mode === 'cli' && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem', marginBottom: 'var(--space-md)' }}>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: '0.55rem' }}>
                  <div>
                    <label htmlFor="cli-subcommand" className="form-label">Subcommand</label>
                    <SmoothSelect id="cli-subcommand"
                      value={cliSubcommand}
                      onChange={v => setCliSubcommand(v as CliSubcommand)}
                      options={[
                        { value: 'run', label: '⚡ run (Memory Inject)' },
                        { value: 'export', label: '📤 export (Stdout)' },
                        { value: 'get', label: '🔑 get (Single Secret)' },
                      ]}
                    />
                  </div>
                  {cliSubcommand === 'run' && (
                    <div>
                      <label htmlFor="cli-target-process-command" className="form-label">Target Process Command</label>
                      <input id="cli-target-process-command"
                        className="form-input"
                        style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}
                        placeholder="node server.js"
                        value={runCommand}
                        onChange={e => setRunCommand(e.target.value)}
                      />
                    </div>
                  )}
                  {cliSubcommand === 'export' && (
                    <div>
                      <label htmlFor="cli-export-format" className="form-label">Export Format</label>
                      <SmoothSelect id="cli-export-format"
                        value={exportFormat}
                        onChange={v => setExportFormat(v as ExportFormat)}
                        options={[
                          { value: 'dotenv', label: '.env (KEY=VALUE)' },
                          { value: 'json', label: 'JSON Object' },
                          { value: 'shell', label: 'POSIX export KEY=VAL' },
                        ]}
                      />
                    </div>
                  )}
                  {cliSubcommand === 'get' && (
                    <>
                      <div>
                        <label htmlFor="cli-credential-name" className="form-label">Credential Name</label>
                        <input id="cli-credential-name"
                          className="form-input"
                          style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}
                          placeholder="DATABASE_URL"
                          value={secretNameInput}
                          onChange={e => setSecretNameInput(e.target.value)}
                        />
                      </div>
                      <div>
                        <label htmlFor="cli-json-field" className="form-label">JSON Field (Optional)</label>
                        <input id="cli-json-field"
                          className="form-input"
                          style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}
                          placeholder="password"
                          value={secretFieldInput}
                          onChange={e => setSecretFieldInput(e.target.value)}
                        />
                      </div>
                    </>
                  )}
                  {cliSubcommand === 'run' && watchMode && (
                    <div>
                      <label htmlFor="cli-watch-interval" className="form-label">Watch Interval (Sec)</label>
                      <input id="cli-watch-interval"
                        type="number"
                        min={5}
                        className="form-input"
                        style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}
                        value={watchInterval}
                        onChange={e => setWatchInterval(e.target.value)}
                      />
                    </div>
                  )}
                </div>

                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '1rem', fontSize: '0.79rem', color: 'var(--on-surface-variant)' }}>
                  <label style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem', cursor: 'pointer' }}>
                    <input type="checkbox" checked={useApiLoginFlag} onChange={e => setUseApiLoginFlag(e.target.checked)} />
                    <span>Exchange via <code>--api-login</code> JWT</span>
                  </label>
                  {cliSubcommand === 'run' && (
                    <label style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem', cursor: 'pointer' }}>
                      <input type="checkbox" checked={watchMode} onChange={e => setWatchMode(e.target.checked)} />
                      <span>Enable <code>--watch</code> ETag hot-reload</span>
                    </label>
                  )}
                  <label style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem', cursor: 'pointer' }}>
                    <input type="checkbox" checked={useRepoConfig} onChange={e => setUseRepoConfig(e.target.checked)} />
                    <span>Use <code>.infravault.json</code> + <code>$INFRA_VAULT_TOKEN</code></span>
                  </label>
                </div>
              </div>
            )}

            {mode === 'api' && (
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: '0.55rem', marginBottom: 'var(--space-md)' }}>
                <div>
                  <label htmlFor="cli-api-credential-name" className="form-label">Credential Name</label>
                  <input id="cli-api-credential-name"
                    className="form-input"
                    style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}
                    placeholder="DATABASE_URL"
                    value={secretNameInput}
                    onChange={e => setSecretNameInput(e.target.value)}
                  />
                </div>
                <div>
                  <label htmlFor="cli-api-bearer-jwt-expiry" className="form-label">Bearer JWT Expiry</label>
                  <SmoothSelect id="cli-api-bearer-jwt-expiry"
                    value={tokenTtl}
                    onChange={val => setTokenTtl(val as '15m' | '1h' | '4h' | '12h' | '24h')}
                    options={[
                      { value: '15m', label: '15 minutes' },
                      { value: '1h', label: '1 hour' },
                      { value: '4h', label: '4 hours' },
                      { value: '12h', label: '12 hours' },
                      { value: '24h', label: '24 hours' },
                    ]}
                  />
                </div>
              </div>
            )}

            {mode === 'templates' && (
              <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap', marginBottom: 'var(--space-md)' }}>
                {[
                  { id: 'docker', label: '🐳 Docker Entrypoint' },
                  { id: 'kubernetes', label: '☸️ Kubernetes Deployment' },
                  { id: 'github', label: '🤖 GitHub Actions CI' },
                  { id: 'sdk', label: '⚡ Node.js Loader' },
                ].map(t => (
                  <button
                    key={t.id}
                    type="button"
                    className={`vault-scope-btn ${prodTemplate === t.id ? 'accent' : ''}`}
                    onClick={() => setProdTemplate(t.id as ProdTemplate)}
                  >
                    {t.label}
                  </button>
                ))}
              </div>
            )}

            {mode === 'config' && (
              <p style={{ fontSize: '0.8rem', color: 'var(--on-surface-variant)', marginBottom: 'var(--space-sm)' }}>
                Save this non-sensitive <code>.infravault.json</code> in your repository root (like <code>.infisical.json</code>). Pass only <code>INFRA_VAULT_TOKEN</code> via CI/CD or Kubernetes Secrets — <code>scripts/iv-run.sh</code> discovers the config automatically.
              </p>
            )}

            <pre className="terminal" style={{ fontSize: '0.74rem', lineHeight: 1.55 }}>
              {activeSnippet}
            </pre>

            <div
              style={{
                marginTop: 'var(--space-md)',
                paddingTop: 'var(--space-md)',
                borderTop: '1px solid var(--border-subtle)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '0.75rem',
                flexWrap: 'wrap',
              }}
            >
              <div style={{ fontSize: '0.76rem', color: 'var(--outline)' }}>
                Paste a live <code>bv_...</code> passport above to verify API Login + atomic <code>/runtime-bundle</code> delivery.
              </div>
              <button
                type="button"
                className="btn btn-ghost"
                disabled={testingLogin}
                onClick={handleTestApiLogin}
                style={{ fontSize: '0.78rem', display: 'inline-flex', alignItems: 'center', gap: '0.38rem' }}
              >
                <IconActivity size={14} />
                <span>{testingLogin ? 'Testing Login & Bundle…' : 'Test API Login & Atomic Bundle'}</span>
              </button>
            </div>

            {loginTestResult && (
              <div
                className="surface-item"
                style={{
                  marginTop: 'var(--space-md)',
                  borderColor: 'rgba(45, 212, 191, 0.35)',
                  background: 'rgba(45, 212, 191, 0.06)',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap', marginBottom: 6 }}>
                  <div style={{ fontWeight: 700, fontSize: '0.82rem', color: 'var(--primary)' }}>
                    ✅ Authenticated as {loginTestResult.identityName}
                  </div>
                  <span className="badge badge-success">Bearer JWT · {loginTestResult.expiresIn}</span>
                </div>
                <div style={{ fontSize: '0.74rem', fontFamily: 'var(--font-mono)', color: 'var(--on-surface-variant)', display: 'grid', gap: 4 }}>
                  <div>Token Preview: {loginTestResult.bearerPreview}</div>
                  <div>Scopes: {loginTestResult.scopes.join(', ') || '—'}</div>
                  {loginTestResult.bundleCount !== null ? (
                    <div style={{ color: 'var(--primary)' }}>
                      Atomic <code>/runtime-bundle</code> ({cleanEnv}): <strong>{loginTestResult.bundleCount}</strong> credentials →{' '}
                      <strong>{loginTestResult.bundleVarCount}</strong> env variables · ETag{' '}
                      <code>{loginTestResult.bundleEtag?.slice(0, 12) || '—'}</code> ({loginTestResult.bundleMs ?? '—'} ms)
                    </div>
                  ) : loginTestResult.bundleError ? (
                    <div style={{ color: '#fda4af' }}>
                      Bundle check ({cleanEnv}): {loginTestResult.bundleError}
                    </div>
                  ) : null}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </RoutePermissionGuard>
  );
}
