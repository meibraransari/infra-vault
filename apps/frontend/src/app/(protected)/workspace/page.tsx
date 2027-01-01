'use client';

import AppPageHeader from '@/components/AppPageHeader';
import { WorkspacePageDashboard } from '@/components/dashboards/VaultOrgDashboards';
import { IconCompass, IconFolder, IconFolderOpen } from '@/components/kv-icons';
import OrgAvatar from '@/components/OrgAvatar';
import { PageModeTabs, usePageModeTab, useViewMode, ViewModeToggle } from '@/components/PageViewChrome';
import SmoothSelect from '@/components/SmoothSelect';
import { evaluateUiAccess } from '@/lib/access-control';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import * as api from '@/lib/api';
import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import Link from 'next/link';

export default function WorkspacePickerPage() {
  const {
    accessToken,
    user,
    organizations,
    activeOrganization,
    projects,
    activeProject,
    switchOrganization,
    selectProject,
    refreshOrganizations,
  } = useAuth();
  const uiAccess = evaluateUiAccess({ user, activeOrganization, projects });
  const { addToast } = useToast();
  const router = useRouter();

  const [busyOrg, setBusyOrg] = useState(false);
  const [receivedShares, setReceivedShares] = useState<api.ReceivedShareItem[]>([]);
  const [searchTerm, setSearchTerm] = useState('');
  const { mode: pageMode, setMode: setPageMode, observer: pageTabObserver } = usePageModeTab('workspace');
  const [dirViewMode, setDirViewMode] = useViewMode('infravault_view_workspace_orgs', 'card');

  useEffect(() => {
    if (!accessToken) return;
    refreshOrganizations().catch(() => {});
    api
      .listReceivedShares(accessToken)
      .then(res => setReceivedShares(res.data || []))
      .catch(() => setReceivedShares([]));
  }, [accessToken, refreshOrganizations]);

  async function handleDropdownOrgChange(orgId: string) {
    if (!orgId) return;
    setBusyOrg(true);
    try {
      const targetOrg = organizations.find(o => o.id === orgId);
      const firstProjId = targetOrg?.projects?.[0]?.id || null;
      await switchOrganization(orgId, firstProjId);
      addToast(`Switched to "${targetOrg?.name || 'Organization'}"`);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setBusyOrg(false);
    }
  }

  function handleDropdownProjectChange(projectId: string) {
    selectProject(projectId || null);
    if (projectId) {
      addToast('Active project selected');
    }
  }

  async function handleOpenOrgProject(orgId: string, projectId: string) {
    if (orgId !== activeOrganization?.id) {
      setBusyOrg(true);
      try {
        await switchOrganization(orgId, projectId);
      } catch (err: unknown) {
        addToast((err as Error).message, 'error');
        setBusyOrg(false);
        return;
      }
      setBusyOrg(false);
    } else {
      selectProject(projectId);
    }
    router.push('/vault');
  }

  const filteredOrgs = organizations.filter(org => {
    const q = searchTerm.trim().toLowerCase();
    if (!q) return true;
    return (
      org.name.toLowerCase().includes(q) ||
      (org.slug || '').toLowerCase().includes(q) ||
      (org.description || '').toLowerCase().includes(q) ||
      (org.projects || []).some(p => p.name.toLowerCase().includes(q))
    );
  });

  return (
    <>
      <AppPageHeader
        kicker="Organization & Project Switcher"
        title="Org & Project Workspace"
        icon={<IconCompass size={20} />}
        description="Select your active Organization and Project using the single-line dropdowns below, or browse all organizations."
      />

      <PageModeTabs
        mode={pageMode}
        onChange={setPageMode}
        observer={pageTabObserver}
        primaryLabel="Org & Project"
        primaryIcon={<IconCompass size={15} />}
      />

      {pageMode === 'dashboard' ? (
        <WorkspacePageDashboard
          accessToken={accessToken}
          organizations={organizations}
          activeOrganization={activeOrganization}
          activeProject={activeProject}
          onSelectProject={id => {
            selectProject(id);
            if (id) addToast('Project selected');
          }}
          onOpenVault={(orgId, projId) => void handleOpenOrgProject(orgId, projId)}
        />
      ) : (
        <>

      {receivedShares.length > 0 && (
        <div
          className="card"
          style={{
            marginBottom: 'var(--space-md)',
            borderColor: 'rgba(56, 220, 201, 0.45)',
            background: 'linear-gradient(135deg, rgba(15, 118, 110, 0.16), rgba(16, 28, 41, 0.95))',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: 'var(--space-md)',
            flexWrap: 'wrap',
          }}
        >
          <div>
            <div style={{ fontSize: '0.92rem', fontWeight: 600, color: 'var(--primary)' }}>
              🔗 {receivedShares.length} Micro-Shared Credential{receivedShares.length === 1 ? '' : 's'} Shared With You
            </div>
            <div style={{ fontSize: '0.8rem', color: 'var(--on-surface-variant)', marginTop: 2 }}>
              Direct time-bound credentials accessible without full organization or project membership.
            </div>
          </div>
          <Link href="/shares" className="btn btn-primary">
            Open Shared With Me →
          </Link>
        </div>
      )}

      {/* Numbered 1-2-3 Step-by-Step Organization, Project & Vault Flow */}
      <div
        className="card"
        style={{
          marginBottom: 'var(--space-lg)',
          padding: 'var(--space-md) var(--space-lg)',
          borderColor: 'rgba(45, 212, 191, 0.3)',
          display: 'flex',
          flexDirection: 'column',
          gap: 'var(--space-md)',
        }}
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: '0.6rem',
            paddingBottom: '0.55rem',
            borderBottom: '1px solid var(--border-subtle)',
            fontSize: '0.76rem',
            color: 'var(--on-surface-variant)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', flexWrap: 'wrap' }}>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', fontWeight: 600, color: '#5eead4' }}>
              <span
                style={{
                  width: 20,
                  height: 20,
                  borderRadius: '50%',
                  background: 'linear-gradient(135deg, #0d9488, #2dd4bf)',
                  color: '#042f2e',
                  fontWeight: 800,
                  fontSize: '0.7rem',
                  display: 'inline-grid',
                  placeItems: 'center',
                }}
              >
                1
              </span>
              Select Organization
            </span>
            <span style={{ color: 'var(--outline)' }}>→</span>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', fontWeight: 600, color: '#7dd3fc' }}>
              <span
                style={{
                  width: 20,
                  height: 20,
                  borderRadius: '50%',
                  background: 'linear-gradient(135deg, #2563eb, #38bdf8)',
                  color: '#082f49',
                  fontWeight: 800,
                  fontSize: '0.7rem',
                  display: 'inline-grid',
                  placeItems: 'center',
                }}
              >
                2
              </span>
              Select Project
            </span>
            <span style={{ color: 'var(--outline)' }}>→</span>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', fontWeight: 600, color: '#c4b5fd' }}>
              <span
                style={{
                  width: 20,
                  height: 20,
                  borderRadius: '50%',
                  background: 'linear-gradient(135deg, #7c3aed, #c084fc)',
                  color: '#2e1065',
                  fontWeight: 800,
                  fontSize: '0.7rem',
                  display: 'inline-grid',
                  placeItems: 'center',
                }}
              >
                3
              </span>
              Open Vault
            </span>
          </div>
          <span style={{ fontSize: '0.72rem', color: 'var(--outline)' }}>
            Follow steps 1 → 2 → 3 to enter your credentials workspace
          </span>
        </div>

        <div
          style={{
            display: 'flex',
            alignItems: 'flex-end',
            gap: 'var(--space-md)',
            flexWrap: 'wrap',
          }}
        >
          {/* Step 1: Select Organization */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', flex: '1 1 250px', minWidth: 220 }}>
            <span
              aria-hidden
              style={{
                width: 28,
                height: 28,
                borderRadius: '50%',
                background: 'linear-gradient(135deg, #0d9488, #2dd4bf)',
                color: '#042f2e',
                fontWeight: 800,
                fontSize: '0.8rem',
                display: 'inline-grid',
                placeItems: 'center',
                boxShadow: '0 0 12px rgba(45, 212, 191, 0.35)',
                flexShrink: 0,
                marginTop: 14,
              }}
            >
              1
            </span>
            <OrgAvatar
              name={activeOrganization?.name}
              icon={activeOrganization?.icon}
              imageUrl={activeOrganization?.imageUrl}
              size={34}
            />
            <div style={{ flex: 1, minWidth: 0 }}>
              <label className="form-label" htmlFor="top-org-select" style={{ marginBottom: 4, color: '#5eead4' }}>
                Select Organization
              </label>
              <SmoothSelect
                id="top-org-select"
                disabled={busyOrg || organizations.length === 0}
                value={activeOrganization?.id || ''}
                onChange={val => void handleDropdownOrgChange(val)}
                options={organizations.map(org => ({
                  value: org.id,
                  label: `${org.icon || '🏢'} ${org.name} (${org.role})`,
                }))}
              />
            </div>
          </div>

          <div style={{ color: 'var(--outline)', fontSize: '1.1rem', paddingBottom: 8 }} aria-hidden>
            ›
          </div>

          {/* Step 2: Select Project */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', flex: '1 1 250px', minWidth: 220 }}>
            <span
              aria-hidden
              style={{
                width: 28,
                height: 28,
                borderRadius: '50%',
                background: 'linear-gradient(135deg, #2563eb, #38bdf8)',
                color: '#082f49',
                fontWeight: 800,
                fontSize: '0.8rem',
                display: 'inline-grid',
                placeItems: 'center',
                boxShadow: '0 0 12px rgba(56, 189, 248, 0.35)',
                flexShrink: 0,
                marginTop: 14,
              }}
            >
              2
            </span>
            <div style={{ flex: 1, minWidth: 0 }}>
              <label className="form-label" htmlFor="top-project-select" style={{ marginBottom: 4, color: '#7dd3fc' }}>
                Select Project
              </label>
              <SmoothSelect
                id="top-project-select"
                disabled={busyOrg || projects.length === 0}
                value={activeProject?.id || ''}
                onChange={handleDropdownProjectChange}
                options={[
                  { value: '', label: 'Select Project…' },
                  ...projects.map(p => ({
                    value: p.id,
                    label: p.name,
                    icon: (
                      <span className="vault-folder-icon-wrap" style={{ width: 22, height: 22 }} aria-hidden="true">
                        {p.id === activeProject?.id ? <IconFolderOpen size={13} /> : <IconFolder size={13} />}
                      </span>
                    ),
                    description: `${p.secretCount ?? 0} secrets · ${p.role}`,
                  })),
                ]}
              />
            </div>
          </div>

          <div style={{ color: 'var(--outline)', fontSize: '1.1rem', paddingBottom: 8 }} aria-hidden>
            ›
          </div>

          {/* Step 3: Open Vault */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', flexWrap: 'wrap' }}>
            <span
              aria-hidden
              style={{
                width: 28,
                height: 28,
                borderRadius: '50%',
                background: 'linear-gradient(135deg, #7c3aed, #c084fc)',
                color: '#2e1065',
                fontWeight: 800,
                fontSize: '0.8rem',
                display: 'inline-grid',
                placeItems: 'center',
                boxShadow: '0 0 12px rgba(168, 85, 247, 0.35)',
                flexShrink: 0,
                marginTop: 14,
              }}
            >
              3
            </span>
            <div>
              <div className="form-label" style={{ marginBottom: 4, color: '#c4b5fd' }}>
                Open Vault
              </div>
              <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={!activeProject}
                  onClick={() => router.push('/vault')}
                >
                  🔐 Open Vault →
                </button>
                {uiAccess.canAccessProjects && (
                  <Link href="/projects" className="btn btn-ghost">
                    🏢 Manage Orgs
                  </Link>
                )}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Directory Listing All Organizations Below */}
      <div className="card">
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: 'var(--space-md)',
            flexWrap: 'wrap',
            marginBottom: 'var(--space-md)',
          }}
        >
          <div>
            <h2 style={{ fontSize: '1.08rem', margin: 0 }}>
              🏢 All Organizations ({filteredOrgs.length})
            </h2>
            <div style={{ fontSize: '0.78rem', color: 'var(--outline)', marginTop: 2 }}>
              Click any organization or jump directly into a project vault.
            </div>
          </div>

          <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
            <ViewModeToggle value={dirViewMode} onChange={setDirViewMode} />
            <input
              className="form-input"
              style={{ width: 220 }}
              placeholder="🔍 Filter organizations or projects…"
              value={searchTerm}
              onChange={e => setSearchTerm(e.target.value)}
            />
            {uiAccess.canAccessProjects && (
              <Link href="/projects" className="btn btn-ghost" style={{ whiteSpace: 'nowrap' }}>
                + New / Edit Org
              </Link>
            )}
          </div>
        </div>

        {filteredOrgs.length === 0 ? (
          <p style={{ color: 'var(--outline)', fontSize: '0.86rem' }}>No matching organizations found.</p>
        ) : dirViewMode === 'row' ? (
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Organization</th>
                  <th>Role</th>
                  <th>Projects (click to open)</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filteredOrgs.map(org => {
                  const isSelected = org.id === activeOrganization?.id;
                  const orgProjects = org.projects || [];
                  return (
                    <tr key={org.id} style={{ cursor: 'default' }}>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem' }}>
                          <OrgAvatar name={org.name} icon={org.icon} imageUrl={org.imageUrl} size={28} />
                          <div>
                            <div style={{ fontWeight: 600, color: '#fff' }}>{org.name}</div>
                            <div style={{ fontSize: '0.7rem', color: 'var(--outline)', fontFamily: 'var(--font-mono)' }}>{org.slug || org.id.slice(0, 8)}</div>
                          </div>
                        </div>
                      </td>
                      <td><span className="badge badge-primary">{org.role}</span></td>
                      <td>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.3rem' }}>
                          {orgProjects.map(proj => {
                            const isProjActive = isSelected && proj.id === activeProject?.id;
                            return (
                              <button
                                key={proj.id}
                                type="button"
                                onClick={() => void handleOpenOrgProject(org.id, proj.id)}
                                className={`vault-scope-btn ${isProjActive ? 'accent' : ''}`}
                                style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                              >
                                <span className="vault-folder-icon-wrap" style={{ width: 17, height: 17, borderRadius: 4 }} aria-hidden="true">
                                  {isProjActive ? <IconFolderOpen size={10} /> : <IconFolder size={10} />}
                                </span>
                                <span>{proj.name} ({proj.secretCount ?? 0})</span>
                              </button>
                            );
                          })}
                        </div>
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <button
                          type="button"
                          className={isSelected ? 'vault-scope-btn accent' : 'btn btn-primary'}
                          style={{ padding: '0.25rem 0.65rem', fontSize: '0.74rem' }}
                          disabled={busyOrg}
                          onClick={() => void handleDropdownOrgChange(org.id)}
                        >
                          {isSelected ? 'Active' : 'Select'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(min(330px, 100%), 1fr))', gap: 'var(--space-md)' }}>
            {filteredOrgs.map(org => {
              const isSelected = org.id === activeOrganization?.id;
              const orgProjects = org.projects || [];

              return (
                <div
                  key={org.id}
                  className={`surface-item ${isSelected ? 'is-active' : ''}`}
                  style={{
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 'var(--space-sm)',
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.6rem' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.7rem', minWidth: 0 }}>
                      <OrgAvatar name={org.name} icon={org.icon} imageUrl={org.imageUrl} size={42} />
                      <div style={{ minWidth: 0 }}>
                        <div style={{ fontWeight: 600, fontSize: '0.96rem', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          {org.name}
                        </div>
                        <div style={{ fontSize: '0.72rem', color: 'var(--outline)', fontFamily: 'var(--font-mono)' }}>
                          {org.slug || org.id.slice(0, 8)} · {orgProjects.length} project(s)
                        </div>
                      </div>
                    </div>
                    <span className="badge badge-primary">{org.role}</span>
                  </div>

                  {org.description && (
                    <div style={{ fontSize: '0.79rem', color: 'var(--on-surface-variant)' }}>
                      {org.description}
                    </div>
                  )}

                  {/* Quick Project Chips inside this Organization */}
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', paddingTop: 2 }}>
                    {orgProjects.length === 0 ? (
                      <span style={{ fontSize: '0.75rem', color: 'var(--outline)' }}>No accessible projects yet</span>
                    ) : (
                      orgProjects.map(proj => {
                        const isProjActive = isSelected && proj.id === activeProject?.id;
                        return (
                          <button
                            key={proj.id}
                            type="button"
                            onClick={() => void handleOpenOrgProject(org.id, proj.id)}
                            className={`vault-scope-btn ${isProjActive ? 'accent' : ''}`}
                            style={{ padding: '0.26rem 0.62rem', fontSize: '0.74rem' }}
                          >
                            <span className="vault-folder-icon-wrap" style={{ width: 18, height: 18, borderRadius: 4 }} aria-hidden="true">
                              {isProjActive ? <IconFolderOpen size={11} /> : <IconFolder size={11} />}
                            </span>
                            <span>{proj.name}</span>
                            <span className="vault-count-pill">{proj.secretCount ?? 0}</span>
                          </button>
                        );
                      })
                    )}
                  </div>

                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 'auto', paddingTop: '0.45rem', borderTop: '1px solid var(--border-subtle)' }}>
                    <button
                      type="button"
                      className={isSelected ? 'vault-scope-btn accent' : 'btn btn-primary'}
                      style={{ padding: '0.32rem 0.78rem', fontSize: '0.76rem' }}
                      disabled={busyOrg}
                      onClick={() => void handleDropdownOrgChange(org.id)}
                    >
                      {isSelected ? 'Active Organization' : 'Select Organization'}
                    </button>
                    <Link
                      href="/projects"
                      onClick={() => {
                        if (!isSelected) void handleDropdownOrgChange(org.id);
                      }}
                      className="vault-scope-btn"
                      style={{ fontSize: '0.75rem', textDecoration: 'none' }}
                    >
                      Manage →
                    </Link>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
        </>
      )}
    </>
  );
}
