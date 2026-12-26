'use client';

import AppPageHeader from '@/components/AppPageHeader';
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
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import * as api from '@/lib/api';
import Link from 'next/link';
import { useEffect, useMemo, useState } from 'react';

export default function RuntimeCliPage() {
  const { accessToken, user, activeOrganization, activeProject, projects, selectProject } = useAuth();
  const { addToast } = useToast();

  const [mode, setMode] = useState<'cli' | 'api'>('cli');
  const { mode: pageMode, setMode: setPageMode, observer: pageTabObserver } = usePageModeTab('workspace');
  const [selectedProjId, setSelectedProjId] = useState('');
  const [vaultEnvs, setVaultEnvs] = useState<api.VaultEnvironmentItem[]>([]);
  const [selectedEnv, setSelectedEnv] = useState('production');
  const [folderPath, setFolderPath] = useState('');
  const [secretNameInput, setSecretNameInput] = useState('DATABASE_URL');
  const [passportInput, setPassportInput] = useState('bv_xxxxxxxx');
  const [useApiLoginFlag, setUseApiLoginFlag] = useState(true);
  const [tokenTtl, setTokenTtl] = useState<'15m' | '1h' | '4h' | '12h' | '24h'>('1h');
  const [runCommand, setRunCommand] = useState('node server.js');

  // Live API Login Tester state
  const [testingLogin, setTestingLogin] = useState(false);
  const [loginTestResult, setLoginTestResult] = useState<{
    identityName: string;
    identityId: string;
    tenantId: string;
    scopes: string[];
    expiresIn: string;
    bearerPreview: string;
    accessibleCount: number | null;
    accessibleNames: string[];
    listError?: string | null;
  } | null>(null);

  useEffect(() => {
    if (activeProject?.id) {
      setSelectedProjId(activeProject.id);
    } else if (projects.length > 0 && !selectedProjId) {
      setSelectedProjId(projects[0].id);
    }
  }, [activeProject?.id, projects, selectedProjId]);

  const effectiveProjectId = selectedProjId || activeProject?.id || '<PROJECT_ID>';
  const effectiveProject = projects.find(p => p.id === effectiveProjectId) || activeProject;

  useEffect(() => {
    if (!accessToken || !selectedProjId) {
      setVaultEnvs([]);
      return;
    }
    api
      .listVaultEnvironments(accessToken, selectedProjId)
      .then(res => setVaultEnvs(res.data || []))
      .catch(() => setVaultEnvs([]));
  }, [accessToken, selectedProjId]);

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

  const apiUrl =
    typeof window !== 'undefined'
      ? `http://${window.location.hostname}:8081`
      : 'http://localhost:8081';

  const cleanToken = passportInput.trim() || 'bv_xxxxxxxx';
  const cleanEnv = selectedEnv || 'production';
  const cleanFolder = folderPath.trim();
  const cleanSecretName = secretNameInput.trim() || 'DATABASE_URL';

  const cliSnippet = [
    `bash scripts/iv-run.sh \\`,
    `  --url ${apiUrl} \\`,
    `  --project ${effectiveProjectId} \\`,
    `  --env ${cleanEnv} \\`,
    ...(cleanFolder ? [`  --folder ${cleanFolder} \\`] : []),
    `  --token ${cleanToken} \\`,
    ...(useApiLoginFlag ? [`  --api-login \\`] : []),
    `  -- ${runCommand.trim() || 'node server.js'}`,
  ].join('\n');

  const folderQuery = cleanFolder ? `?folderPath=${encodeURIComponent(cleanFolder)}` : '';
  const valueQuery = cleanFolder ? `?folderPath=${encodeURIComponent(cleanFolder)}&resolve=true` : '?resolve=true';

  const apiLoginCurl = `# 1. Machine Passport API Login -> obtain short-lived Bearer JWT (${tokenTtl})
ACCESS_TOKEN=$(curl -sS -X POST "${apiUrl}/api/v1/auth/passport-login" \\
  -H "Content-Type: application/json" \\
  -d '{"token":"${cleanToken}","expiresIn":"${tokenTtl}"}' | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); if(!d.accessToken){console.error(d);process.exit(1);} console.log(d.accessToken);")

# 2. List all credentials in target project & environment (any of the 35 types)
curl -sS "${apiUrl}/api/v1/projects/${effectiveProjectId}/environments/${encodeURIComponent(cleanEnv)}/secrets${folderQuery}" \\
  -H "Authorization: Bearer $ACCESS_TOKEN"

# 3. Fetch & decrypt a specific credential (returns value + structured payload JSON)
curl -sS "${apiUrl}/api/v1/projects/${effectiveProjectId}/environments/${encodeURIComponent(cleanEnv)}/secrets/${encodeURIComponent(cleanSecretName)}/value${valueQuery}" \\
  -H "Authorization: Bearer $ACCESS_TOKEN"

# Alternative (Direct Header Auth without step 1):
curl -sS "${apiUrl}/api/v1/projects/${effectiveProjectId}/environments/${encodeURIComponent(cleanEnv)}/secrets/${encodeURIComponent(cleanSecretName)}/value${valueQuery}" \\
  -H "X-Passport-Token: ${cleanToken}"`;

  async function handleTestApiLogin() {
    if (!passportInput.trim() || passportInput.trim() === 'bv_xxxxxxxx') {
      addToast('Paste a real bv_... Machine Passport token first', 'error');
      return;
    }
    setTestingLogin(true);
    setLoginTestResult(null);
    try {
      const loginRes = await api.passportLogin(passportInput.trim(), tokenTtl);
      let accessibleCount: number | null = null;
      let accessibleNames: string[] = [];
      let listError: string | null = null;

      if (selectedProjId) {
        try {
          const qs = cleanFolder ? `?folderPath=${encodeURIComponent(cleanFolder)}` : '';
          const listRes = await fetch(
            `${apiUrl}/api/v1/projects/${encodeURIComponent(selectedProjId)}/environments/${encodeURIComponent(cleanEnv)}/secrets${qs}`,
            { headers: { Authorization: `Bearer ${loginRes.accessToken}` } },
          );
          const listJson = await listRes.json().catch(() => ({}));
          if (listRes.ok) {
            const rows = Array.isArray(listJson.data) ? listJson.data : [];
            accessibleCount = rows.length;
            accessibleNames = rows.map((r: { name: string }) => r.name);
          } else {
            listError = listJson.error || `HTTP ${listRes.status}`;
          }
        } catch (err: unknown) {
          listError = (err as Error).message;
        }
      }

      setLoginTestResult({
        identityName: loginRes.identity.name,
        identityId: loginRes.identity.id,
        tenantId: loginRes.identity.tenantId,
        scopes: loginRes.identity.scopes,
        expiresIn: loginRes.expiresIn,
        bearerPreview: `${loginRes.accessToken.slice(0, 22)}…${loginRes.accessToken.slice(-10)}`,
        accessibleCount,
        accessibleNames,
        listError,
      });
      addToast('Machine Passport API login succeeded');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setTestingLogin(false);
    }
  }

  return (
    <>
      <AppPageHeader
        kicker="Zero-Disk Runtime Secret Injection & Machine API"
        title="Runtime CLI & API Login"
        icon={<IconTerminal size={20} />}
        description="Inject credentials directly into process memory with scripts/iv-run.sh or authenticate apps via Machine Passport API Login (POST /api/v1/auth/passport-login)."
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
        />
      ) : (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))', gap: 'var(--space-lg)' }}>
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
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem', color: 'var(--outline)', marginTop: 4 }}>
                  {activeOrganization.id}
                </div>
              )}
            </div>

            <div>
              <div className="form-label">Selected Project</div>
              <div style={{ fontWeight: 600 }}>{effectiveProject?.name || 'None selected'}</div>
              <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem', color: 'var(--outline)', marginTop: 3 }}>
                {effectiveProject?.id || 'Choose a project on the right or from Workspace Switcher'}
              </div>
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

        {/* Interactive Runtime CLI & Passport API Login Card */}
        <div className="card">
          <div className="section-header">
            <div className="section-header-title">
              <span className="section-icon">
                <IconTerminal size={16} />
              </span>
              <h3 style={{ margin: 0, fontSize: '1rem', display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                <span>{mode === 'cli' ? 'Memory-Only Injection CLI' : 'Machine Passport API Login'}</span>
                <code style={{ fontSize: '0.74rem', padding: '0.1rem 0.45rem', borderRadius: 6, background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)', color: 'var(--primary)' }}>
                  {mode === 'cli' ? 'scripts/iv-run.sh' : 'POST /api/v1/auth/passport-login'}
                </code>
              </h3>
            </div>
            <button
              type="button"
              className="btn btn-primary"
              style={{ fontSize: '0.76rem', padding: '0.32rem 0.78rem', display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}
              onClick={() => {
                navigator.clipboard.writeText(mode === 'cli' ? cliSnippet : apiLoginCurl);
                addToast(mode === 'cli' ? 'Runtime CLI command copied' : 'API Login curl commands copied');
              }}
            >
              <IconCopy size={14} />
              <span>{mode === 'cli' ? 'Copy CLI Command' : 'Copy API Commands'}</span>
            </button>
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
              <span>CLI Runner (iv-run.sh)</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'api'}
              className={`tab-pill ${mode === 'api' ? 'active' : ''}`}
              onClick={() => setMode('api')}
            >
              <IconKey size={13} />
              <span>API Login &amp; REST Calls</span>
            </button>
          </div>

          <p style={{ fontSize: '0.8rem', color: 'var(--on-surface-variant)', marginBottom: 'var(--space-md)' }}>
            {mode === 'cli' ? (
              <>
                Inject decrypted environment variables and structured infra credentials directly into child process RAM without writing <code>.env</code> files to disk. Supports direct <code>X-Passport-Token</code> or exchanging it via API Login (<code>--api-login</code>).
              </>
            ) : (
              <>
                Authenticate workloads via <code>POST /api/v1/auth/passport-login</code> using a Machine Passport (<code>bv_...</code>) to obtain a short-lived <code>Bearer</code> JWT and fetch any of the 35 credential types over HTTP/REST.
              </>
            )}
          </p>

          {/* Interactive Parameters */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '0.55rem', marginBottom: 'var(--space-md)' }}>
            <div>
              <label className="form-label">Project</label>
              <SmoothSelect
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
              <label className="form-label">Environment</label>
              <SmoothSelect
                value={selectedEnv}
                onChange={setSelectedEnv}
                options={availableEnvs}
              />
            </div>

            <div>
              <label className="form-label">Folder (Optional)</label>
              <input
                className="form-input"
                style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}
                placeholder="server-9/db"
                value={folderPath}
                onChange={e => setFolderPath(e.target.value)}
              />
            </div>

            <div>
              <label className="form-label">Passport Token</label>
              <input
                className="form-input"
                style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}
                placeholder="bv_xxxxxxxx"
                value={passportInput}
                onChange={e => setPassportInput(e.target.value)}
              />
            </div>

            {mode === 'cli' ? (
              <div>
                <label className="form-label">Target Process Command</label>
                <input
                  className="form-input"
                  style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}
                  placeholder="node server.js"
                  value={runCommand}
                  onChange={e => setRunCommand(e.target.value)}
                />
              </div>
            ) : (
              <>
                <div>
                  <label className="form-label">Credential Name</label>
                  <input
                    className="form-input"
                    style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}
                    placeholder="DATABASE_URL"
                    value={secretNameInput}
                    onChange={e => setSecretNameInput(e.target.value)}
                  />
                </div>
                <div>
                  <label className="form-label">JWT Expiry</label>
                  <SmoothSelect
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
              </>
            )}
          </div>

          {mode === 'cli' && (
            <label
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.45rem',
                fontSize: '0.8rem',
                color: 'var(--on-surface-variant)',
                marginBottom: 'var(--space-md)',
                cursor: 'pointer',
              }}
            >
              <input
                type="checkbox"
                checked={useApiLoginFlag}
                onChange={e => setUseApiLoginFlag(e.target.checked)}
              />
              <span>
                Use API Login exchange (<code>--api-login</code> via <code>/api/v1/auth/passport-login</code>)
              </span>
            </label>
          )}

          <pre className="terminal" style={{ fontSize: '0.74rem', lineHeight: 1.55 }}>
            {mode === 'cli' ? cliSnippet : apiLoginCurl}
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
              Paste a live <code>bv_...</code> passport above to verify API Login &amp; scoped access right now.
            </div>
            <button
              type="button"
              className="btn btn-ghost"
              disabled={testingLogin}
              onClick={handleTestApiLogin}
              style={{ fontSize: '0.78rem', display: 'inline-flex', alignItems: 'center', gap: '0.38rem' }}
            >
              <IconActivity size={14} />
              <span>{testingLogin ? 'Testing API Login…' : 'Test Passport API Login'}</span>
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
                {loginTestResult.accessibleCount !== null ? (
                  <div style={{ color: 'var(--primary)' }}>
                    Environment <strong>{cleanEnv}</strong> access check: {loginTestResult.accessibleCount} credential(s) visible
                    {loginTestResult.accessibleNames.length > 0 ? ` (${loginTestResult.accessibleNames.join(', ')})` : ''}
                  </div>
                ) : loginTestResult.listError ? (
                  <div style={{ color: '#fda4af' }}>
                    Environment <strong>{cleanEnv}</strong> check: {loginTestResult.listError}
                  </div>
                ) : null}
              </div>
            </div>
          )}
        </div>
      </div>
      )}
    </>
  );
}
