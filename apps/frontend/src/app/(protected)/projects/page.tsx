'use client';

import AppPageHeader from '@/components/AppPageHeader';
import CalendarPicker from '@/components/CalendarPicker';
import CloseButton from '@/components/CloseButton';
import Modal, { ModalOverlay } from '@/components/Modal';
import ConfirmActionModal from '@/components/ConfirmActionModal';
import RoutePermissionGuard from '@/components/RoutePermissionGuard';
import { ManageOrgsPageDashboard } from '@/components/dashboards/VaultOrgDashboards';
import { FolderInlineLabel, IconBuilding, IconDownload, IconFolder, IconFolderOpen, VaultFolderIcon } from '@/components/kv-icons';
import OrgAvatar from '@/components/OrgAvatar';
import { PageModeTabs, usePageModeTab } from '@/components/PageViewChrome';
import RecipientSelect from '@/components/RecipientSelect';
import SmoothSelect from '@/components/SmoothSelect';
import ExportCredentialsModal, { type ExportChoice } from '@/components/transfer/ExportCredentialsModal';
import ImportCredentialsModal from '@/components/transfer/ImportCredentialsModal';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import { listShareLevels, mayShareWholeProject } from '@/lib/share-rights';
import * as api from '@/lib/api';
import { useState } from 'react';
import { useRouter } from 'next/navigation';

const CURATED_ORG_ICONS = ['🏢', '🛡️', '🚀', '☁️', '⚡', '🔐', '🌐', '🧩', '🏭', '💎'];

export default function OrgsAndProjectsPage() {
  const {
    accessToken,
    user,
    hasPermission,
    organizations,
    activeOrganization,
    projects,
    activeProject,
    switchOrganization,
    selectProject,
    refreshOrganizations,
  } = useAuth();
  const isUnrestrictedOwner = activeOrganization?.role === 'OWNER' && !user?.customRoleId;
  const canManageProjectsInActive = isUnrestrictedOwner || hasPermission('manage_projects');
  const canManageTenantInActive = isUnrestrictedOwner || hasPermission('manage_tenant');
  const { addToast } = useToast();
  const router = useRouter();
  const { mode: pageMode, setMode: setPageMode, observer: pageTabObserver } = usePageModeTab('workspace');

  // Create Organization state
  const [newOrgName, setNewOrgName] = useState('');
  const [newOrgDesc, setNewOrgDesc] = useState('');
  const [newOrgIcon, setNewOrgIcon] = useState('🏢');
  const [creatingOrg, setCreatingOrg] = useState(false);
  const [deleteProjectTarget, setDeleteProjectTarget] = useState<{ id: string; name: string } | null>(null);
  const [deletingProject, setDeletingProject] = useState(false);
  const [deleteOrgTarget, setDeleteOrgTarget] = useState<api.OrganizationSummary | null>(null);
  const [deleteOrgTyped, setDeleteOrgTyped] = useState('');
  const [deleteOrgChecked, setDeleteOrgChecked] = useState(false);
  const [deletingOrg, setDeletingOrg] = useState(false);

  // Create Project state
  const [newProjName, setNewProjName] = useState('');
  const [newProjDesc, setNewProjDesc] = useState('');
  const [newProjOwnerTeam, setNewProjOwnerTeam] = useState('');
  const [newProjStack, setNewProjStack] = useState('');
  const [newProjRegion, setNewProjRegion] = useState('us-east-1');
  const [newProjCriticality, setNewProjCriticality] = useState<'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'>('MEDIUM');
  const [creatingProj, setCreatingProj] = useState(false);

  // Modals: View Org, Edit Org, View Project, Edit Project
  const [viewOrgDetail, setViewOrgDetail] = useState<api.OrganizationSummary | null>(null);
  const [editOrgTarget, setEditOrgTarget] = useState<api.OrganizationSummary | null>(null);
  const [editOrgName, setEditOrgName] = useState('');
  const [editOrgDesc, setEditOrgDesc] = useState('');
  const [editOrgIcon, setEditOrgIcon] = useState('🏢');
  const [editOrgImageUrl, setEditOrgImageUrl] = useState('');
  const [savingOrg, setSavingOrg] = useState(false);

  const [viewProjDetail, setViewProjDetail] = useState<api.ProjectSummary | null>(null);
  const [editProjTarget, setEditProjTarget] = useState<api.ProjectSummary | null>(null);
  const [editProjName, setEditProjName] = useState('');
  const [editProjDesc, setEditProjDesc] = useState('');
  const [editProjEnvs, setEditProjEnvs] = useState('development, quality, staging, production');
  const [editProjOwnerTeam, setEditProjOwnerTeam] = useState('');
  const [editProjStack, setEditProjStack] = useState('');
  const [editProjRegion, setEditProjRegion] = useState('');
  const [editProjRepoUrl, setEditProjRepoUrl] = useState('');
  const [editProjCriticality, setEditProjCriticality] = useState('MEDIUM');
  const [savingProj, setSavingProj] = useState(false);

  // Share Organization (TENANT) / Project (PROJECT) modal state
  const [scopeShareTarget, setScopeShareTarget] = useState<{
    scopeLevel: 'TENANT' | 'PROJECT';
    label: string;
    projectId?: string;
  } | null>(null);
  const [scopeEmail, setScopeEmail] = useState('');
  const [scopePerm, setScopePerm] = useState<'READ' | 'WRITE'>('READ');
  const mayShareWriting = scopeShareTarget?.projectId
    ? projects.find(project => project.id === scopeShareTarget.projectId)?.canEdit
    : hasPermission('manage_secrets');
  const [scopeExpiry, setScopeExpiry] = useState(() => {
    const d = new Date(Date.now() + 24 * 3600 * 1000);
    const pad = (n: number) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
  });
  const [scopeNote, setScopeNote] = useState('');
  const [sharingScope, setSharingScope] = useState(false);

  // Import and export of credentials as files. The server decides again, row by row
  const [importOpen, setImportOpen] = useState(false);
  const [exportChoice, setExportChoice] = useState<ExportChoice | null>(null);
  const canImport = canManageProjectsInActive || projects.some(project => project.canEdit);

  async function handleCreateOrg(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !newOrgName.trim()) return;
    setCreatingOrg(true);
    try {
      const res = await api.createOrganization(accessToken, newOrgName.trim(), undefined, {
        description: newOrgDesc.trim() || undefined,
        icon: newOrgIcon,
      });
      await switchOrganization(res.organization.id, null);
      setNewOrgName('');
      setNewOrgDesc('');
      addToast(`Created organization "${res.organization.name}"`);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setCreatingOrg(false);
    }
  }

  async function handleViewOrg(orgId: string) {
    if (!accessToken) return;
    if (orgId !== activeOrganization?.id) {
      await switchOrganization(orgId, null);
    }
    try {
      const res = await api.getOrganizationDetails(accessToken, orgId);
      setViewOrgDetail(res.organization);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function openEditOrg(org: api.OrganizationSummary) {
    if (org.id !== activeOrganization?.id) {
      await switchOrganization(org.id, null);
    }
    setEditOrgTarget(org);
    setEditOrgName(org.name);
    setEditOrgDesc(org.description || '');
    setEditOrgIcon(org.icon || '🏢');
    setEditOrgImageUrl(org.imageUrl || '');
  }

  function handleOrgImageUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 240 * 1024) {
      addToast('Image file must be under 240 KB', 'error');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setEditOrgImageUrl(reader.result);
      }
    };
    reader.readAsDataURL(file);
  }

  async function handleSaveOrg(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !editOrgTarget || !editOrgName.trim()) return;
    setSavingOrg(true);
    try {
      await api.updateOrganization(accessToken, editOrgTarget.id, {
        name: editOrgName.trim(),
        description: editOrgDesc.trim() || null,
        icon: editOrgIcon,
        imageUrl: editOrgImageUrl.trim() || null,
      });
      await refreshOrganizations();
      setEditOrgTarget(null);
      addToast('Organization updated');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setSavingOrg(false);
    }
  }

  function handleDeleteOrg(org: api.OrganizationSummary) {
    if (!accessToken) return;
    if (organizations.length <= 1) {
      addToast('You cannot delete your only remaining organization.', 'error');
      return;
    }
    setDeleteOrgTarget(org);
    setDeleteOrgTyped('');
    setDeleteOrgChecked(false);
  }

  async function executeDeleteOrg(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !deleteOrgTarget) return;
    if (deleteOrgTyped.trim() !== deleteOrgTarget.name || !deleteOrgChecked) return;
    setDeletingOrg(true);
    try {
      const targetOrg = deleteOrgTarget;
      if (targetOrg.id !== activeOrganization?.id) {
        await switchOrganization(targetOrg.id, null);
      }
      await api.deleteOrganization(accessToken, targetOrg.id, deleteOrgTyped.trim());
      const remaining = organizations.find(o => o.id !== targetOrg.id);
      if (remaining) {
        await switchOrganization(remaining.id, null);
      }
      setDeleteOrgTarget(null);
      addToast(`Deleted organization "${targetOrg.name}"`);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setDeletingOrg(false);
    }
  }

  async function handleCreateProject(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !activeOrganization?.id || !newProjName.trim()) return;
    setCreatingProj(true);
    try {
      const metadata: api.ProjectMetadata = {
        ...(newProjOwnerTeam.trim() ? { ownerTeam: newProjOwnerTeam.trim() } : {}),
        ...(newProjStack.trim() ? { stack: newProjStack.trim() } : {}),
        ...(newProjRegion.trim() ? { region: newProjRegion.trim() } : {}),
        criticality: newProjCriticality,
      };
      const res = await api.createOrgProject(
        accessToken,
        activeOrganization.id,
        newProjName.trim(),
        newProjDesc.trim() || undefined,
        undefined,
        metadata,
      );
      await refreshOrganizations();
      selectProject(res.project.id);
      setNewProjName('');
      setNewProjDesc('');
      setNewProjOwnerTeam('');
      setNewProjStack('');
      addToast(`Created project "${res.project.name}"`);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setCreatingProj(false);
    }
  }

  async function handleViewProject(projectId: string) {
    if (!accessToken || !activeOrganization?.id) return;
    try {
      const res = await api.getOrgProjectDetails(accessToken, activeOrganization.id, projectId);
      setViewProjDetail(res.project);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  function openEditProject(proj: api.ProjectSummary) {
    setEditProjTarget(proj);
    setEditProjName(proj.name);
    setEditProjDesc(proj.description || '');
    setEditProjEnvs((proj.environmentDefaults || ['development', 'quality', 'staging', 'production']).join(', '));
    setEditProjOwnerTeam(proj.metadata?.ownerTeam || '');
    setEditProjStack(proj.metadata?.stack || '');
    setEditProjRegion(proj.metadata?.region || '');
    setEditProjRepoUrl(proj.metadata?.repoUrl || '');
    setEditProjCriticality(proj.metadata?.criticality || 'MEDIUM');
  }

  async function handleSaveProject(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !activeOrganization?.id || !editProjTarget || !editProjName.trim()) return;
    const envs = editProjEnvs
      .split(',')
      .map(s => s.trim())
      .filter(Boolean);
    setSavingProj(true);
    try {
      await api.updateOrgProject(accessToken, activeOrganization.id, editProjTarget.id, {
        name: editProjName.trim(),
        description: editProjDesc.trim() || null,
        environmentDefaults: envs.length > 0 ? envs : ['development', 'quality', 'staging', 'production'],
        metadata: {
          ownerTeam: editProjOwnerTeam.trim() || undefined,
          stack: editProjStack.trim() || undefined,
          region: editProjRegion.trim() || undefined,
          repoUrl: editProjRepoUrl.trim() || undefined,
          criticality: editProjCriticality,
        },
      });
      await refreshOrganizations();
      setEditProjTarget(null);
      addToast('Project updated');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setSavingProj(false);
    }
  }

  async function handleCreateScopeShare(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !scopeShareTarget || !scopeEmail.trim()) return;
    const expDate = new Date(scopeExpiry);
    if (Number.isNaN(expDate.getTime()) || expDate.getTime() <= Date.now()) {
      addToast('Expiry must be in the future', 'error');
      return;
    }
    setSharingScope(true);
    try {
      await api.createScopeShare(accessToken, {
        scopeLevel: scopeShareTarget.scopeLevel,
        projectId: scopeShareTarget.projectId,
        email: scopeEmail.trim(),
        permission: mayShareWriting ? scopePerm : 'READ',
        expiresAt: expDate.toISOString(),
        note: scopeNote.trim() || undefined,
      });
      addToast(`Granted ${scopeShareTarget.scopeLevel.toLowerCase()} share to ${scopeEmail.trim()}`);
      setScopeShareTarget(null);
      setScopeEmail('');
      setScopeNote('');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setSharingScope(false);
    }
  }

  async function handleSwitchOrg(orgId: string) {
    try {
      await switchOrganization(orgId, null);
      addToast('Organization switched');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  function handleDeleteProject(projectId: string, name: string) {
    if (!accessToken || !activeOrganization?.id) return;
    setDeleteProjectTarget({ id: projectId, name });
  }

  async function executeDeleteProject() {
    if (!accessToken || !activeOrganization?.id || !deleteProjectTarget) return;
    setDeletingProject(true);
    try {
      await api.deleteOrgProject(accessToken, activeOrganization.id, deleteProjectTarget.id);
      await refreshOrganizations();
      if (activeProject?.id === deleteProjectTarget.id) selectProject(null);
      addToast(`Deleted project "${deleteProjectTarget.name}" (moved to Recycle Bin)`);
      window.dispatchEvent(new Event('infravault:recycle-bin-updated'));
      setDeleteProjectTarget(null);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setDeletingProject(false);
    }
  }

  return (
    <RoutePermissionGuard
      allowed={canManageProjectsInActive || canManageTenantInActive}
      pageTitle="Manage Organizations & Projects"
      requiredHint="manage_projects or manage_tenant"
    >
      <AppPageHeader
        kicker="Organization & Project Lifecycle"
        title="Manage Organizations & Projects"
        icon={<IconBuilding size={20} />}
        description="View, rename, edit metadata, customize organization icons/images, and manage multi-project boundaries."
      />

      <PageModeTabs
        mode={pageMode}
        onChange={setPageMode}
        observer={pageTabObserver}
        primaryLabel="Manage Orgs"
        primaryIcon={<IconBuilding size={15} />}
      />

      {pageMode === 'dashboard' ? (
        <ManageOrgsPageDashboard
          accessToken={accessToken}
          organizations={organizations}
          activeOrganization={activeOrganization}
          onSelectOrg={orgId => {
            void switchOrganization(orgId, null);
            addToast('Organization selected');
          }}
        />
      ) : (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(360px, 100%), 1fr))', gap: 'var(--space-lg)' }}>
        {/* Organizations Panel */}
        <div className="card">
          <h3 style={{ fontSize: '1rem', marginBottom: 'var(--space-md)' }}>🏢 Organizations ({organizations.length})</h3>
          <form onSubmit={handleCreateOrg} style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', marginBottom: 'var(--space-md)', paddingBottom: 'var(--space-md)', borderBottom: '1px solid var(--border-subtle)' }}>
            <div style={{ display: 'flex', gap: '0.5rem' }}>
              <SmoothSelect
                ariaLabel="Choose Organization Icon"
                value={newOrgIcon}
                onChange={setNewOrgIcon}
                options={CURATED_ORG_ICONS.map(ic => ({ value: ic, label: ic }))}
                style={{ width: 72 }}
              />
              <input className="form-input" placeholder="New organization name" value={newOrgName} onChange={e => setNewOrgName(e.target.value)} />
              <button type="submit" className="btn btn-primary" style={{ flexShrink: 0 }} disabled={creatingOrg || !newOrgName.trim()}>
                {creatingOrg ? '…' : '+ New Org'}
              </button>
            </div>
            <input className="form-input" placeholder="Optional description (e.g. Cloud & Core Infra)" value={newOrgDesc} onChange={e => setNewOrgDesc(e.target.value)} />
          </form>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
            {organizations.map(org => {
              const active = org.id === activeOrganization?.id;
              const isOrgAdmin = active ? canManageTenantInActive : org.role === 'OWNER' || org.role === 'ADMIN';
              const isOwner = org.role === 'OWNER';

              return (
                <div
                  key={org.id}
                  className={`surface-item ${active ? 'is-active' : ''}`}
                  style={{
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.5rem',
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.6rem' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', minWidth: 0 }}>
                      <OrgAvatar name={org.name} icon={org.icon} imageUrl={org.imageUrl} size={36} />
                      <div style={{ minWidth: 0 }}>
                        <div style={{ fontWeight: 600, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          {org.name}
                        </div>
                        <div style={{ fontSize: '0.73rem', color: 'var(--outline)' }}>
                          Role: {org.role} · {(org.projects || []).length} project(s)
                        </div>
                      </div>
                    </div>
                    {active ? (
                      <span className="badge badge-primary">Active</span>
                    ) : (
                      <button type="button" className="vault-scope-btn accent" onClick={() => void handleSwitchOrg(org.id)}>
                        Switch
                      </button>
                    )}
                  </div>

                  {org.description && (
                    <div style={{ fontSize: '0.76rem', color: 'var(--on-surface-variant)' }}>{org.description}</div>
                  )}

                  <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                    <button type="button" className="vault-scope-btn" onClick={() => void handleViewOrg(org.id)}>
                      View Details
                    </button>
                    {isOrgAdmin && (
                      <button type="button" className="vault-scope-btn" onClick={() => void openEditOrg(org)}>
                        Edit / Icon
                      </button>
                    )}
                    {active && org.canShare && hasPermission('read_secrets') && (
                      <button
                        type="button"
                        className="vault-scope-btn accent"
                        onClick={() =>
                          setScopeShareTarget({ scopeLevel: 'TENANT', label: `🏢 Organization: ${org.name}` })
                        }
                      >
                        🔗 Share Org
                      </button>
                    )}
                    {active && projects.some(project => project.canExport) && (
                      <button
                        type="button"
                        className="vault-scope-btn"
                        title="Save the credentials of every project you may export as one file"
                        onClick={() =>
                          setExportChoice({
                            id: 'ORGANIZATION',
                            label: `🏢 Organization: ${org.name}`,
                            scope: { kind: 'ORGANIZATION' },
                          })
                        }
                      >
                        <IconDownload size={12} /> Export
                      </button>
                    )}
                    {isOwner && organizations.length > 1 && (
                      <button type="button" className="vault-scope-btn danger" onClick={() => void handleDeleteOrg(org)}>
                        Delete
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Projects Panel */}
        <div className="card">
          <h3 style={{ fontSize: '1rem', marginBottom: 'var(--space-md)', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <span className="vault-folder-icon-wrap" style={{ width: 26, height: 26 }} aria-hidden="true">
              <IconFolderOpen size={15} />
            </span>
            <span>Projects in {activeOrganization?.name || 'Organization'} ({projects.length})</span>
            {canImport && (
              <button
                type="button"
                className="vault-scope-btn accent"
                style={{ marginLeft: 'auto' }}
                title="Create projects, environments, folders and credentials from a file. A template is included"
                onClick={() => setImportOpen(true)}
              >
                📥 Import
              </button>
            )}
          </h3>
          {canManageProjectsInActive && (
            <form onSubmit={handleCreateProject} style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', marginBottom: 'var(--space-md)', paddingBottom: 'var(--space-md)', borderBottom: '1px solid var(--border-subtle)' }}>
              <div style={{ display: 'flex', gap: '0.5rem' }}>
                <input className="form-input" placeholder="Project name (e.g. Project Client A)" value={newProjName} onChange={e => setNewProjName(e.target.value)} />
                <button type="submit" className="btn btn-primary" style={{ flexShrink: 0 }} disabled={creatingProj || !newProjName.trim()}>
                  {creatingProj ? '…' : '+ New Project'}
                </button>
              </div>
              <input className="form-input" placeholder="Description (e.g. Production SaaS cluster & payment API)" value={newProjDesc} onChange={e => setNewProjDesc(e.target.value)} />
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(120px, 1fr))', gap: '0.4rem' }}>
                <input className="form-input" style={{ fontSize: '0.78rem' }} placeholder="Owner Team (Platform)" value={newProjOwnerTeam} onChange={e => setNewProjOwnerTeam(e.target.value)} />
                <input className="form-input" style={{ fontSize: '0.78rem' }} placeholder="Stack (Next.js/PG18)" value={newProjStack} onChange={e => setNewProjStack(e.target.value)} />
                <input className="form-input" style={{ fontSize: '0.78rem' }} placeholder="Region (us-east-1)" value={newProjRegion} onChange={e => setNewProjRegion(e.target.value)} />
                <SmoothSelect ariaLabel="Criticality"
                  value={newProjCriticality}
                  onChange={val => setNewProjCriticality(val as 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL')}
                  options={[
                    { value: 'LOW', label: 'Low' },
                    { value: 'MEDIUM', label: 'Medium' },
                    { value: 'HIGH', label: 'High' },
                    { value: 'CRITICAL', label: 'Critical' },
                  ]}
                />
              </div>
            </form>
          )}

          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
            {projects.map(p => {
              const active = p.id === activeProject?.id;
              const canEditProject = canManageProjectsInActive;

              return (
                <div
                  key={p.id}
                  className={`surface-item ${active ? 'is-active' : ''}`}
                  style={{
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.45rem',
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.5rem' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', minWidth: 0 }}>
                      <span className="vault-folder-icon-wrap" style={{ width: 26, height: 26 }} aria-hidden="true">
                        {active ? <IconFolderOpen size={14} /> : <IconFolder size={14} />}
                      </span>
                      <div style={{ minWidth: 0 }}>
                        <div style={{ fontWeight: 600 }}>{p.name}</div>
                        <div style={{ fontSize: '0.73rem', color: 'var(--outline)' }}>
                          {p.secretCount ?? 0} secrets · {p.memberCount ?? 0} members · Role: {p.role}
                        </div>
                      </div>
                    </div>
                    <button
                      type="button"
                      className="btn btn-primary"
                      style={{ padding: '0.24rem 0.68rem', fontSize: '0.74rem', flexShrink: 0 }}
                      onClick={() => {
                        selectProject(p.id);
                        router.push('/vault');
                      }}
                    >
                      Open Vault
                    </button>
                  </div>

                  {p.description && (
                    <div style={{ fontSize: '0.76rem', color: 'var(--on-surface-variant)' }}>{p.description}</div>
                  )}

                  {(p.metadata?.stack || p.metadata?.region || p.metadata?.ownerTeam || p.metadata?.criticality) && (
                    <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                      {p.metadata?.criticality && <span className="badge badge-primary" style={{ fontSize: '0.66rem' }}>{p.metadata.criticality}</span>}
                      {p.metadata?.ownerTeam && <span className="badge" style={{ fontSize: '0.66rem' }}>{p.metadata.ownerTeam}</span>}
                      {p.metadata?.stack && <span className="badge" style={{ fontSize: '0.66rem' }}>{p.metadata.stack}</span>}
                      {p.metadata?.region && <span className="badge" style={{ fontSize: '0.66rem' }}>{p.metadata.region}</span>}
                    </div>
                  )}

                  <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                    <button type="button" className="vault-scope-btn" onClick={() => void handleViewProject(p.id)}>
                      View Details
                    </button>
                    {canEditProject && (
                      <button type="button" className="vault-scope-btn" onClick={() => openEditProject(p)}>
                        Rename / Edit
                      </button>
                    )}
                    {mayShareWholeProject(p) && (
                      <button
                        type="button"
                        className="vault-scope-btn accent"
                        onClick={() =>
                          setScopeShareTarget({
                            scopeLevel: 'PROJECT',
                            label: `Project: ${p.name}`,
                            projectId: p.id,
                          })
                        }
                      >
                        🔗 Share Project
                      </button>
                    )}
                    {p.canExport && (
                      <button
                        type="button"
                        className="vault-scope-btn"
                        onClick={() =>
                          setExportChoice({
                            id: 'PROJECT',
                            label: `Project: ${p.name}`,
                            scope: { kind: 'PROJECT', projectId: p.id },
                          })
                        }
                      >
                        <IconDownload size={12} /> Export
                      </button>
                    )}
                    {canEditProject && projects.length > 1 && (
                      <button type="button" className="vault-scope-btn danger" onClick={() => void handleDeleteProject(p.id, p.name)}>
                        Delete
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>
      )}

      {/* Modal: View Organization Details */}
      {viewOrgDetail && (
        <ModalOverlay onClose={() => setViewOrgDetail(null)}>
          <Modal style={{ maxWidth: 520 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.75rem', marginBottom: 'var(--space-md)' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                <OrgAvatar name={viewOrgDetail.name} icon={viewOrgDetail.icon} imageUrl={viewOrgDetail.imageUrl} size={48} />
                <div>
                  <h3 style={{ margin: 0 }}>{viewOrgDetail.name}</h3>
                  <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem', color: 'var(--outline)' }}>{viewOrgDetail.slug}</div>
                </div>
              </div>
              <CloseButton onClick={() => setViewOrgDetail(null)} />
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.65rem', fontSize: '0.82rem', marginBottom: 'var(--space-md)' }}>
              <div><div className="form-label">Organization ID</div><code style={{ fontSize: '0.72rem' }}>{viewOrgDetail.id}</code></div>
              <div><div className="form-label">Your Role</div><span className="badge badge-primary">{viewOrgDetail.role}</span></div>
              <div><div className="form-label">Projects</div>{viewOrgDetail.counts?.projects ?? 0}</div>
              <div><div className="form-label">Members</div>{viewOrgDetail.counts?.memberships ?? 0}</div>
              <div><div className="form-label">Active Credentials</div>{viewOrgDetail.counts?.secrets ?? 0}</div>
              <div><div className="form-label">Active Micro/Folder Shares</div>{(viewOrgDetail.counts?.credentialShares ?? 0) + (viewOrgDetail.counts?.folderShares ?? 0)}</div>
              <div><div className="form-label">Created</div>{viewOrgDetail.createdAt ? new Date(viewOrgDetail.createdAt).toLocaleString() : '—'}</div>
              <div><div className="form-label">Updated</div>{viewOrgDetail.updatedAt ? new Date(viewOrgDetail.updatedAt).toLocaleString() : '—'}</div>
            </div>
            {viewOrgDetail.description && (
              <div style={{ marginBottom: 'var(--space-md)' }}>
                <div className="form-label">Description</div>
                <p style={{ margin: 0, fontSize: '0.84rem' }}>{viewOrgDetail.description}</p>
              </div>
            )}
            <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
              <button type="button" className="btn btn-primary" onClick={() => setViewOrgDetail(null)}>Close</button>
            </div>
          </Modal>
        </ModalOverlay>
      )}

      {/* Modal: Edit Organization (Rename + Description + Icon / Image) */}
      {editOrgTarget && (
        <ModalOverlay onClose={() => setEditOrgTarget(null)}>
          <Modal style={{ maxWidth: 520 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', marginBottom: 'var(--space-md)' }}>
              <h3 style={{ margin: 0 }}>✏️ Edit Organization &amp; Icon</h3>
              <CloseButton onClick={() => setEditOrgTarget(null)} />
            </div>
            <form onSubmit={handleSaveOrg} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.85rem', marginBottom: 4 }}>
                <OrgAvatar name={editOrgName} icon={editOrgIcon} imageUrl={editOrgImageUrl} size={52} />
                <div style={{ flex: 1 }}>
                  <label htmlFor="organization-name" className="form-label">Organization Name *</label>
                  <input id="organization-name" className="form-input" value={editOrgName} onChange={e => setEditOrgName(e.target.value)} required />
                </div>
              </div>

              <div>
                <label htmlFor="organization-description" className="form-label">Description</label>
                <textarea id="organization-description" className="form-input" rows={2} value={editOrgDesc} onChange={e => setEditOrgDesc(e.target.value)} placeholder="Organization scope or team summary" />
              </div>

              <div>
                <div className="form-label" id="organization-emoji">Quick Emoji Icon</div>
                <div role="group" aria-labelledby="organization-emoji" style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                  {CURATED_ORG_ICONS.map(ic => (
                    <button
                      key={ic}
                      type="button"
                      aria-pressed={!editOrgImageUrl && editOrgIcon === ic}
                      className="btn btn-ghost"
                      onClick={() => {
                        setEditOrgIcon(ic);
                        setEditOrgImageUrl('');
                      }}
                      style={{
                        padding: '0.3rem 0.55rem',
                        fontSize: '1.05rem',
                        borderColor: !editOrgImageUrl && editOrgIcon === ic ? 'var(--primary)' : 'var(--border-subtle)',
                      }}
                    >
                      {ic}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <label htmlFor="organization-image" className="form-label">Custom Logo / Image (Upload PNG/JPG/WebP/SVG or URL)</label>
                <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap', marginBottom: '0.4rem' }}>
                  <input id="organization-image" type="file" accept="image/png,image/jpeg,image/webp,image/svg+xml" onChange={handleOrgImageUpload} style={{ fontSize: '0.78rem' }} />
                  {editOrgImageUrl && (
                    <button type="button" className="btn btn-ghost" style={{ fontSize: '0.72rem' }} onClick={() => setEditOrgImageUrl('')}>
                      Remove Image
                    </button>
                  )}
                </div>
                <input
                  className="form-input"
                  placeholder="Or paste https://... image URL"
                  value={editOrgImageUrl.startsWith('data:') ? '(Uploaded image loaded)' : editOrgImageUrl}
                  onChange={e => setEditOrgImageUrl(e.target.value)}
                  readOnly={editOrgImageUrl.startsWith('data:')}
                />
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: 'var(--space-md)' }}>
                <button type="button" className="btn btn-ghost" onClick={() => setEditOrgTarget(null)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={savingOrg}>
                  {savingOrg ? 'Saving…' : 'Save Organization'}
                </button>
              </div>
            </form>
          </Modal>
        </ModalOverlay>
      )}

      {/* Modal: View Project Metadata & Info */}
      {viewProjDetail && (
        <ModalOverlay onClose={() => setViewProjDetail(null)}>
          <Modal style={{ maxWidth: 560 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.75rem', marginBottom: 'var(--space-md)' }}>
              <div>
                <h3 style={{ margin: 0, marginBottom: 4 }}>
                  <FolderInlineLabel size="sm" open>{viewProjDetail.name}</FolderInlineLabel>
                </h3>
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem', color: 'var(--outline)' }}>
                  ID: {viewProjDetail.id} · Slug: {viewProjDetail.slug}
                </div>
              </div>
              <CloseButton onClick={() => setViewProjDetail(null)} />
            </div>

            {viewProjDetail.description && (
              <p style={{ fontSize: '0.84rem', marginBottom: 'var(--space-md)' }}>{viewProjDetail.description}</p>
            )}

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.65rem', fontSize: '0.82rem', marginBottom: 'var(--space-md)' }}>
              <div><div className="form-label">Owner Team</div>{viewProjDetail.metadata?.ownerTeam || '—'}</div>
              <div><div className="form-label">Tech Stack</div>{viewProjDetail.metadata?.stack || '—'}</div>
              <div><div className="form-label">Region</div>{viewProjDetail.metadata?.region || '—'}</div>
              <div><div className="form-label">Criticality</div><span className="badge badge-primary">{viewProjDetail.metadata?.criticality || 'MEDIUM'}</span></div>
              <div><div className="form-label">Credentials</div>{viewProjDetail.secretCount ?? 0}</div>
              <div><div className="form-label">Active Shares</div>{viewProjDetail.shareCount ?? 0}</div>
              <div><div className="form-label">Created</div>{viewProjDetail.createdAt ? new Date(viewProjDetail.createdAt).toLocaleString() : '—'}</div>
              <div><div className="form-label">Updated</div>{viewProjDetail.updatedAt ? new Date(viewProjDetail.updatedAt).toLocaleString() : '—'}</div>
            </div>

            {viewProjDetail.metadata?.repoUrl && (
              <div style={{ marginBottom: 'var(--space-md)', fontSize: '0.8rem' }}>
                <div className="form-label">Repository</div>
                <code>{viewProjDetail.metadata.repoUrl}</code>
              </div>
            )}

            <div style={{ marginBottom: 'var(--space-md)' }}>
              <div className="form-label">Environments</div>
              <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                {(viewProjDetail.environmentDefaults || []).map(env => (
                  <span key={env} className="badge">{env}</span>
                ))}
              </div>
            </div>

            {viewProjDetail.members && viewProjDetail.members.length > 0 && (
              <div style={{ marginBottom: 'var(--space-md)' }}>
                <div className="form-label">Assigned Project Members ({viewProjDetail.members.length})</div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.3rem', marginTop: 4 }}>
                  {viewProjDetail.members.map(m => (
                    <div key={m.id} style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.78rem', padding: '0.3rem 0.5rem', background: 'var(--surface-container-low)', borderRadius: 6 }}>
                      <span style={{ fontFamily: 'var(--font-mono)' }}>{m.email}</span>
                      <span className="badge badge-primary">{m.role}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => {
                  selectProject(viewProjDetail.id);
                  setViewProjDetail(null);
                  router.push('/vault');
                }}
              >
                Open Vault →
              </button>
              <button type="button" className="btn btn-ghost" onClick={() => setViewProjDetail(null)}>Close</button>
            </div>
          </Modal>
        </ModalOverlay>
      )}

      {/* Modal: Edit / Rename Project & Metadata */}
      {editProjTarget && (
        <ModalOverlay onClose={() => setEditProjTarget(null)}>
          <Modal style={{ maxWidth: 540 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', marginBottom: 'var(--space-md)' }}>
              <h3 style={{ margin: 0 }}>✏️ Rename / Edit Project</h3>
              <CloseButton onClick={() => setEditProjTarget(null)} />
            </div>
            <form onSubmit={handleSaveProject} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
              <div>
                <label htmlFor="project-name" className="form-label">Project Name *</label>
                <input id="project-name" className="form-input" value={editProjName} onChange={e => setEditProjName(e.target.value)} required />
              </div>
              <div>
                <label htmlFor="project-description" className="form-label">Description</label>
                <textarea id="project-description" className="form-input" rows={2} value={editProjDesc} onChange={e => setEditProjDesc(e.target.value)} />
              </div>
              <div>
                <label htmlFor="project-environments" className="form-label">Environments (comma-separated)</label>
                <input id="project-environments" className="form-input" value={editProjEnvs} onChange={e => setEditProjEnvs(e.target.value)} />
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.5rem' }}>
                <div>
                  <label htmlFor="project-owner-team" className="form-label">Owner Team</label>
                  <input id="project-owner-team" className="form-input" value={editProjOwnerTeam} onChange={e => setEditProjOwnerTeam(e.target.value)} placeholder="Platform / SRE" />
                </div>
                <div>
                  <label htmlFor="project-tech-stack" className="form-label">Tech Stack</label>
                  <input id="project-tech-stack" className="form-input" value={editProjStack} onChange={e => setEditProjStack(e.target.value)} placeholder="Node + PostgreSQL 18" />
                </div>
                <div>
                  <label htmlFor="project-primary-region" className="form-label">Primary Region</label>
                  <input id="project-primary-region" className="form-input" value={editProjRegion} onChange={e => setEditProjRegion(e.target.value)} placeholder="us-east-1" />
                </div>
                <div>
                  <label htmlFor="project-criticality" className="form-label">Criticality</label>
                  <SmoothSelect id="project-criticality"
                    value={editProjCriticality}
                    onChange={setEditProjCriticality}
                    options={[
                      { value: 'LOW', label: 'LOW' },
                      { value: 'MEDIUM', label: 'MEDIUM' },
                      { value: 'HIGH', label: 'HIGH' },
                      { value: 'CRITICAL', label: 'CRITICAL' },
                    ]}
                  />
                </div>
              </div>
              <div>
                <label htmlFor="project-repository-url" className="form-label">Repository URL</label>
                <input id="project-repository-url" className="form-input" value={editProjRepoUrl} onChange={e => setEditProjRepoUrl(e.target.value)} placeholder="https://github.com/..." />
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: 'var(--space-md)' }}>
                <button type="button" className="btn btn-ghost" onClick={() => setEditProjTarget(null)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={savingProj}>
                  {savingProj ? 'Saving…' : 'Save Project'}
                </button>
              </div>
            </form>
          </Modal>
        </ModalOverlay>
      )}

      {/* Modal: Time-Bound Scope Share (Organization / Tenant or Project level) */}
      {scopeShareTarget && (
        <ModalOverlay onClose={() => setScopeShareTarget(null)}>
          <Modal style={{ maxWidth: 620, width: '96vw' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--space-md)' }}>
              <h3 style={{ margin: 0 }}>🔗 Share {scopeShareTarget.scopeLevel === 'TENANT' ? 'Organization (Tenant)' : 'Project'}</h3>
              <CloseButton onClick={() => setScopeShareTarget(null)} />
            </div>
            <p style={{ fontSize: '0.8rem', fontFamily: 'var(--font-mono)', color: 'var(--primary)', marginBottom: 'var(--space-md)' }}>
              {scopeShareTarget.label}
            </p>
            <form onSubmit={handleCreateScopeShare} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: '0.65rem' }}>
                <div style={{ minWidth: 0 }}>
                  <label className="form-label" htmlFor="scope-share-recipient">Recipient User *</label>
                  <RecipientSelect
                    id="scope-share-recipient"
                    value={scopeEmail}
                    onChange={setScopeEmail}
                  />
                </div>
                <div style={{ minWidth: 0 }}>
                  <label htmlFor="project-share-permission" className="form-label">Permission *</label>
                  <SmoothSelect id="project-share-permission"
                    value={mayShareWriting ? scopePerm : 'READ'}
                    onChange={v => setScopePerm(v as 'READ' | 'WRITE')}
                    options={listShareLevels(mayShareWriting)}
                  />
                </div>
              </div>
              <div>
                <label htmlFor="project-share-expires-at" className="form-label">Expires At (Date &amp; Time) *</label>
                <CalendarPicker id="project-share-expires-at" mode="datetime" minNow allowClear={false} value={scopeExpiry} onChange={setScopeExpiry} />
              </div>
              <div>
                <label htmlFor="project-share-note" className="form-label">Note (Optional)</label>
                <input id="project-share-note" className="form-input" placeholder="Auditor / contractor temporary scope" value={scopeNote} onChange={e => setScopeNote(e.target.value)} />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: 'var(--space-sm)' }}>
                <button type="button" className="btn btn-ghost" onClick={() => setScopeShareTarget(null)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={sharingScope || !scopeEmail}>
                  {sharingScope ? 'Sharing…' : '🔗 Grant Scope Share'}
                </button>
              </div>
            </form>
          </Modal>
        </ModalOverlay>
      )}

      <ConfirmActionModal
        open={Boolean(deleteProjectTarget)}
        tone="danger"
        icon={<VaultFolderIcon size="lg" open />}
        title="Delete Project (Move to Recycle Bin)"
        subtitle="Recoverable organization workspace removal"
        itemTitle={deleteProjectTarget?.name}
        itemSubtitle={activeOrganization?.name ? `Organization: ${activeOrganization.name}` : undefined}
        badge="RECOVERABLE IN RECYCLE BIN"
        message={
          <>
            Moving project <strong>{deleteProjectTarget?.name}</strong> to the <strong>Recycle Bin</strong> hides its environments, folders, stored credentials, and active shares immediately. You can restore the entire project anytime from <strong>Recycle Bin</strong> in the sidebar, or permanently purge it there.
          </>
        }
        requireCheckboxLabel="I understand this disables active vault & shared access for this project until restored."
        confirmLabel="🗑️ Move Project to Recycle Bin"
        confirmBusyLabel="Moving Project…"
        busy={deletingProject}
        onCancel={() => setDeleteProjectTarget(null)}
        onConfirm={executeDeleteProject}
      />

      {deleteOrgTarget && (
        <ModalOverlay onClose={() => !deletingOrg && setDeleteOrgTarget(null)}>
          <Modal
            style={{
              maxWidth: 500,
              borderColor: 'rgba(244, 63, 94, 0.45)',
              background: 'linear-gradient(160deg, rgba(16, 22, 34, 0.98), rgba(30, 14, 24, 0.95))',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.75rem', marginBottom: '0.85rem' }}>
              <div>
                <h3 style={{ margin: 0, color: '#fda4af' }}>🏢 Permanently Delete Organization</h3>
                <p style={{ margin: '0.2rem 0 0', fontSize: '0.76rem', color: 'var(--outline)' }}>
                  Irreversible multi-tenant workspace erasure audited under ORG_DELETE
                </p>
              </div>
              <CloseButton onClick={() => !deletingOrg && setDeleteOrgTarget(null)} />
            </div>
            <form onSubmit={executeDeleteOrg} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
              <div
                style={{
                  padding: '0.75rem 0.9rem',
                  borderRadius: 'var(--radius-md)',
                  background: 'rgba(244, 63, 94, 0.1)',
                  border: '1px solid rgba(244, 63, 94, 0.32)',
                  fontSize: '0.8rem',
                  color: '#fecdd3',
                }}
              >
                Deleting <strong>{deleteOrgTarget.name}</strong> immediately destroys all projects, credentials, micro-shares, roles, webhooks, and Recycle Bin items inside it.
              </div>
              <label
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.55rem',
                  padding: '0.6rem 0.75rem',
                  borderRadius: 'var(--radius-md)',
                  background: 'rgba(15, 23, 42, 0.55)',
                  border: '1px solid var(--border-subtle)',
                  fontSize: '0.78rem',
                  cursor: deletingOrg ? 'not-allowed' : 'pointer',
                }}
              >
                <input
                  type="checkbox"
                  checked={deleteOrgChecked}
                  disabled={deletingOrg}
                  onChange={e => setDeleteOrgChecked(e.target.checked)}
                  style={{ accentColor: '#f43f5e', width: 15, height: 15 }}
                />
                <span>I understand this permanently deletes this entire organization and cannot be undone.</span>
              </label>
              <div>
                <label htmlFor="delete-type-to-confirm" className="form-label">
                  Type <code>{deleteOrgTarget.name}</code> to confirm *
                </label>
                <input id="delete-type-to-confirm"
                  className="form-input"
                  placeholder={deleteOrgTarget.name}
                  value={deleteOrgTyped}
                  onChange={e => setDeleteOrgTyped(e.target.value)}
                  required
                />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: 'var(--space-xs)' }}>
                <button type="button" className="btn btn-ghost" disabled={deletingOrg} onClick={() => setDeleteOrgTarget(null)}>
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn"
                  disabled={deletingOrg || !deleteOrgChecked || deleteOrgTyped.trim() !== deleteOrgTarget.name}
                  style={{
                    background: 'linear-gradient(135deg, #be123c, #e11d48)',
                    color: '#fff',
                    border: '1px solid rgba(251, 113, 133, 0.45)',
                  }}
                >
                  {deletingOrg ? 'Deleting Organization…' : '💥 Delete Organization'}
                </button>
              </div>
            </form>
          </Modal>
        </ModalOverlay>
      )}

      {importOpen && (
        <ImportCredentialsModal
          projects={projects}
          start={{ projectId: '', environment: '', folderPath: '' }}
          onClose={() => setImportOpen(false)}
          onImported={() => void refreshOrganizations()}
        />
      )}
      {exportChoice && (
        <ExportCredentialsModal
          choices={[exportChoice]}
          initialChoice={exportChoice.id}
          onClose={() => setExportChoice(null)}
        />
      )}
    </RoutePermissionGuard>
  );
}
