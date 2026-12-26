'use client';

import AppPageHeader from '@/components/AppPageHeader';
import OrgAvatar from '@/components/OrgAvatar';
import { IconBuilding, IconCompass, IconCopy, IconKey, IconTerminal } from '@/components/kv-icons';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import Link from 'next/link';
import { useEffect, useState } from 'react';

export default function RuntimeCliPage() {
  const { user, activeOrganization, activeProject, projects, selectProject } = useAuth();
  const { addToast } = useToast();

  const [selectedProjId, setSelectedProjId] = useState('');
  const [selectedEnv, setSelectedEnv] = useState('production');
  const [passportInput, setPassportInput] = useState('bv_xxxxxxxx');
  const [runCommand, setRunCommand] = useState('node server.js');

  useEffect(() => {
    if (activeProject?.id) {
      setSelectedProjId(activeProject.id);
    } else if (projects.length > 0 && !selectedProjId) {
      setSelectedProjId(projects[0].id);
    }
  }, [activeProject?.id, projects, selectedProjId]);

  const effectiveProjectId = selectedProjId || activeProject?.id || '<PROJECT_ID>';
  const effectiveProject = projects.find(p => p.id === effectiveProjectId) || activeProject;
  const availableEnvs = effectiveProject?.environmentDefaults?.length
    ? effectiveProject.environmentDefaults
    : ['development', 'quality', 'staging', 'production'];

  const apiUrl =
    typeof window !== 'undefined'
      ? `http://${window.location.hostname}:3000`
      : 'http://localhost:3000';

  const cliSnippet = `bash scripts/iv-run.sh \\
  --url ${apiUrl} \\
  --project ${effectiveProjectId} \\
  --env ${selectedEnv || 'production'} \\
  --token ${passportInput.trim() || 'bv_xxxxxxxx'} \\
  -- ${runCommand.trim() || 'node server.js'}`;

  return (
    <>
      <AppPageHeader
        kicker="Zero-Disk Runtime Secret Injection"
        title="Runtime CLI & Active Workspace"
        icon={<IconTerminal size={20} />}
        description="Inspect your active workspace coordinates and generate ready-to-run commands for memory-only secret injection using scripts/iv-run.sh."
      />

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
              <Link href="/access" className="vault-scope-btn accent" style={{ textDecoration: 'none' }}>
                <IconKey size={14} />
                <span>Manage Passports</span>
              </Link>
            </div>
          </div>
        </div>

        {/* Interactive Memory-Only Injection CLI Card */}
        <div className="card">
          <div className="section-header">
            <div className="section-header-title">
              <span className="section-icon">
                <IconTerminal size={16} />
              </span>
              <h3 style={{ margin: 0, fontSize: '1rem', display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                <span>Memory-Only Injection CLI</span>
                <code style={{ fontSize: '0.75rem', padding: '0.1rem 0.45rem', borderRadius: 6, background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)', color: 'var(--primary)' }}>
                  scripts/iv-run.sh
                </code>
              </h3>
            </div>
            <button
              type="button"
              className="btn btn-primary"
              style={{ fontSize: '0.76rem', padding: '0.32rem 0.78rem', display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}
              onClick={() => {
                navigator.clipboard.writeText(cliSnippet);
                addToast('Runtime CLI command copied');
              }}
            >
              <IconCopy size={14} />
              <span>Copy Command</span>
            </button>
          </div>
          <p style={{ fontSize: '0.8rem', color: 'var(--on-surface-variant)', marginBottom: 'var(--space-md)' }}>
            Inject decrypted environment variables directly into child process memory using a Machine Identity Passport without writing <code>.env</code> files to disk:
          </p>

          {/* Interactive Parameters */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '0.5rem', marginBottom: 'var(--space-md)' }}>
            <div>
              <label className="form-label">Project</label>
              <select
                className="form-input"
                value={selectedProjId}
                onChange={e => {
                  setSelectedProjId(e.target.value);
                  if (e.target.value) selectProject(e.target.value);
                }}
              >
                {projects.length === 0 && <option value="">No project available</option>}
                {projects.map(p => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="form-label">Environment</label>
              <select className="form-input" value={selectedEnv} onChange={e => setSelectedEnv(e.target.value)}>
                {availableEnvs.map(env => (
                  <option key={env} value={env}>
                    {env}
                  </option>
                ))}
              </select>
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
          </div>

          <pre className="terminal" style={{ fontSize: '0.76rem' }}>
            {cliSnippet}
          </pre>
        </div>
      </div>
    </>
  );
}
