'use client';

import AppPageHeader from '@/components/AppPageHeader';
import CalendarPicker from '@/components/CalendarPicker';
import CloseButton from '@/components/CloseButton';
import { SharesPageDashboard } from '@/components/dashboards/VaultOrgDashboards';
import { IconLink } from '@/components/kv-icons';
import { PageModeTabs, usePageModeTab, useViewMode, ViewModeToggle } from '@/components/PageViewChrome';
import SmoothSelect from '@/components/SmoothSelect';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import { getCredentialTypeDef } from '@/lib/credential-types';
import * as api from '@/lib/api';
import { useEffect, useState } from 'react';

function formatTimeRemaining(iso: string): string {
  const diff = new Date(iso).getTime() - Date.now();
  if (diff <= 0) return 'Expired';
  const mins = Math.floor(diff / 60000);
  if (mins < 60) return `${mins}m left`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ${mins % 60}m left`;
  const days = Math.floor(hrs / 24);
  return `${days}d ${hrs % 24}h left`;
}

export default function SharesPage() {
  const { accessToken, activeOrganization } = useAuth();
  const { addToast } = useToast();

  const [tab, setTab] = useState<'received' | 'folders' | 'granted' | 'external'>('received');
  const { mode: pageMode, setMode: setPageMode, observer: pageTabObserver } = usePageModeTab('workspace');
  const [sharesViewMode, setSharesViewMode] = useViewMode('infravault_view_shares_list', 'row');
  const [received, setReceived] = useState<api.ReceivedShareItem[]>([]);
  const [receivedFolders, setReceivedFolders] = useState<api.ReceivedFolderShareItem[]>([]);
  const [granted, setGranted] = useState<api.CredentialShareItem[]>([]);
  const [grantedFolders, setGrantedFolders] = useState<api.FolderShareItem[]>([]);
  const [grantedExternal, setGrantedExternal] = useState<api.GrantedExternalShareLinkItem[]>([]);
  const [editShareTarget, setEditShareTarget] = useState<api.CredentialShareItem | null>(null);
  const [editSharePerm, setEditSharePerm] = useState<'READ' | 'WRITE'>('READ');
  const [editShareExpiry, setEditShareExpiry] = useState('');
  const [editShareNote, setEditShareNote] = useState('');
  const [savingShare, setSavingShare] = useState(false);
  const [loading, setLoading] = useState(true);

  const [revealed, setRevealed] = useState<{
    shareId?: string;
    permission: 'READ' | 'WRITE';
    expiresAt: string;
    credentialType: string;
    name: string;
    folderPath: string;
    environment: string;
    value: string;
    payload: Record<string, unknown> | null;
  } | null>(null);

  const [editValue, setEditValue] = useState('');
  const [updating, setUpdating] = useState(false);

  async function loadShares() {
    if (!accessToken) return;
    setLoading(true);
    try {
      const [rec, recF] = await Promise.all([
        api.listReceivedShares(accessToken),
        api.listReceivedFolderShares(accessToken),
      ]);
      setReceived(rec.data || []);
      setReceivedFolders(recF.data || []);
    } catch {
      setReceived([]);
      setReceivedFolders([]);
    }

    try {
      const [gr, grF, grExt] = await Promise.all([
        api.listGrantedShares(accessToken),
        api.listGrantedFolderShares(accessToken),
        api.listGrantedExternalLinks(accessToken),
      ]);
      setGranted(gr.data || []);
      setGrantedFolders(grF.data || []);
      setGrantedExternal(grExt.data || []);
    } catch {
      setGranted([]);
      setGrantedFolders([]);
      setGrantedExternal([]);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadShares();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [accessToken, activeOrganization?.id]);

  async function handleReveal(shareId: string) {
    if (!accessToken) return;
    try {
      const res = await api.getReceivedShareValue(accessToken, shareId);
      setRevealed(res);
      setEditValue(res.value || '');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function handleRevealFolderSecret(folderShareId: string, secretId: string) {
    if (!accessToken) return;
    try {
      const res = await api.getFolderShareSecretValue(accessToken, folderShareId, secretId);
      setRevealed({
        permission: res.permission,
        expiresAt: res.expiresAt,
        credentialType: res.credentialType,
        name: res.name,
        folderPath: res.folderPath,
        environment: res.environment,
        value: res.value,
        payload: res.payload,
      });
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function handleUpdateShared() {
    if (!accessToken || !revealed?.shareId || !editValue.trim()) return;
    setUpdating(true);
    try {
      await api.updateReceivedShareValue(accessToken, revealed.shareId, { value: editValue });
      addToast('Shared credential updated');
      setRevealed(null);
      await loadShares();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setUpdating(false);
    }
  }

  async function handleRevoke(shareId: string) {
    if (!accessToken) return;
    try {
      await api.revokeCredentialShare(accessToken, shareId);
      addToast('Share revoked immediately');
      await loadShares();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function handleRevokeFolder(folderShareId: string) {
    if (!accessToken) return;
    try {
      await api.revokeFolderShare(accessToken, folderShareId);
      addToast('Folder share revoked immediately');
      await loadShares();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function handleRevokeExternal(linkId: string) {
    if (!accessToken) return;
    try {
      await api.revokeExternalLink(accessToken, linkId);
      addToast('External burn link revoked');
      await loadShares();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  function openEditShareModal(share: api.CredentialShareItem) {
    setEditShareTarget(share);
    setEditSharePerm(share.permission);
    const d = new Date(share.expiresAt);
    const pad = (n: number) => String(n).padStart(2, '0');
    setEditShareExpiry(
      `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`,
    );
    setEditShareNote(share.note || '');
  }

  async function handleSaveShareUpdate(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !editShareTarget) return;
    setSavingShare(true);
    try {
      await api.updateCredentialShare(accessToken, editShareTarget.id, {
        permission: editSharePerm,
        expiresAt: new Date(editShareExpiry).toISOString(),
        note: editShareNote.trim() || null,
      });
      addToast('Micro-share updated');
      setEditShareTarget(null);
      await loadShares();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setSavingShare(false);
    }
  }

  return (
    <>
      <AppPageHeader
        kicker="Micro-Level Access"
        title="🔗 Shared Credentials & Folders"
        description="Granular, time-bound credential and folder sharing across organizations and projects. Recipients see only the specific shared item."
      />

      <PageModeTabs
        mode={pageMode}
        onChange={setPageMode}
        observer={pageTabObserver}
        primaryLabel="Shared With Me"
        primaryIcon={<IconLink size={15} />}
        rightSlot={pageMode === 'workspace' ? <ViewModeToggle value={sharesViewMode} onChange={setSharesViewMode} /> : undefined}
      />

      {pageMode === 'dashboard' ? (
        <SharesPageDashboard
          accessToken={accessToken}
          activeOrganization={activeOrganization}
          received={received}
          receivedFolders={receivedFolders}
          granted={granted}
          grantedFolders={grantedFolders}
        />
      ) : (
        <>

      <div style={{ display: 'flex', gap: '0.5rem', marginBottom: 'var(--space-lg)', flexWrap: 'wrap' }}>
        <button
          type="button"
          className={`btn ${tab === 'received' ? 'btn-primary' : 'btn-ghost'}`}
          onClick={() => setTab('received')}
        >
          📥 Shared With Me ({received.length})
        </button>
        <button
          type="button"
          className={`btn ${tab === 'folders' ? 'btn-primary' : 'btn-ghost'}`}
          onClick={() => setTab('folders')}
        >
          📂 Shared Folders ({receivedFolders.length})
        </button>
        <button
          type="button"
          className={`btn ${tab === 'granted' ? 'btn-primary' : 'btn-ghost'}`}
          onClick={() => setTab('granted')}
        >
          📤 Granted by Organization ({granted.length + grantedFolders.length})
        </button>
        <button
          type="button"
          className={`btn ${tab === 'external' ? 'btn-primary' : 'btn-ghost'}`}
          onClick={() => setTab('external')}
        >
          🔥 External Burn Links ({grantedExternal.length})
        </button>
      </div>

      {tab === 'received' && (
        <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
          {loading ? (
            <div style={{ padding: 'var(--space-xl)', textAlign: 'center', color: 'var(--outline)' }}>
              Loading shared credentials…
            </div>
          ) : received.length === 0 ? (
            <div style={{ padding: 'var(--space-xl)', textAlign: 'center' }}>
              <div style={{ fontSize: '2rem', marginBottom: 8 }}>🔗</div>
              <div style={{ fontWeight: 600 }}>No active micro-shared credentials</div>
              <p style={{ fontSize: '0.82rem', color: 'var(--outline)', marginTop: 4 }}>
                When another administrator shares a specific credential with your account, it appears here with its exact path and expiry.
              </p>
            </div>
          ) : sharesViewMode === 'card' ? (
            <div className="entity-cards-grid" style={{ padding: 'var(--space-lg)' }}>
              {received.map(item => {
                const typeDef = getCredentialTypeDef(item.credential.credentialType);
                return (
                  <div key={item.shareId} className="surface-item" style={{ padding: '0.9rem', display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                      <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, color: '#fff', fontSize: '0.84rem' }}>
                        🔗 {item.credential.name}
                      </span>
                      <span className="badge badge-primary">{item.permission}</span>
                    </div>
                    <div style={{ fontSize: '0.73rem', color: 'var(--on-surface-variant)' }}>
                      {typeDef.emoji} {typeDef.shortLabel} · By {item.sharedBy.email}
                    </div>
                    <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem', color: 'var(--primary)' }}>
                      🏢 {item.organization.name} › 📁 {item.project?.name || 'Default'} › 🌿 {item.credential.environment}
                    </div>
                    <div style={{ fontSize: '0.72rem', color: 'var(--tertiary)', fontWeight: 600 }}>
                      ⏳ {formatTimeRemaining(item.expiresAt)}
                    </div>
                    <button type="button" className="btn btn-primary" style={{ marginTop: 'auto', padding: '0.32rem 0.65rem', fontSize: '0.76rem' }} onClick={() => handleReveal(item.shareId)}>
                      👁️ Access Credential
                    </button>
                  </div>
                );
              })}
            </div>
          ) : (
            <div style={{ overflowX: 'auto' }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Shared Credential</th>
                    <th>Origin Path (Org › Project › Env › Folder)</th>
                    <th>Permission</th>
                    <th>Expires</th>
                    <th>Shared By</th>
                    <th style={{ textAlign: 'right' }}>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {received.map(item => {
                    const typeDef = getCredentialTypeDef(item.credential.credentialType);
                    return (
                      <tr key={item.shareId} style={{ cursor: 'default' }}>
                        <td style={{ minWidth: 250 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                            <span title="Shared credential">🔗</span>
                            <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, color: '#fff' }}>
                              {item.credential.name}
                            </span>
                            <span
                              className="badge"
                              style={{
                                color: typeDef.color,
                                background: 'var(--surface-container-high)',
                                border: '1px solid var(--border-strong)',
                              }}
                            >
                              {typeDef.emoji} {typeDef.shortLabel}
                            </span>
                          </div>
                          {item.note && (
                            <div style={{ fontSize: '0.73rem', color: 'var(--outline)', marginTop: 4 }}>
                              {item.note}
                            </div>
                          )}
                        </td>
                        <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem', color: 'var(--primary)', minWidth: 230 }}>
                          <div>
                            🏢 {item.organization.name} › 📁 {item.project?.name || 'Default'}
                          </div>
                          <div style={{ color: 'var(--on-surface-variant)', marginTop: 2 }}>
                            🌿 {item.credential.environment}
                            {item.credential.folderPath ? ` › 📂 ${item.credential.folderPath}` : ''}
                          </div>
                        </td>
                        <td style={{ whiteSpace: 'nowrap' }}>
                          <span className="badge badge-primary">
                            {item.permission === 'READ' ? '👁️ READ ONLY' : '✏️ READ & WRITE'}
                          </span>
                        </td>
                        <td style={{ whiteSpace: 'nowrap' }}>
                          <div style={{ fontSize: '0.78rem', color: 'var(--tertiary)', fontWeight: 600 }}>
                            {formatTimeRemaining(item.expiresAt)}
                          </div>
                          <div style={{ fontSize: '0.7rem', color: 'var(--outline)', fontFamily: 'var(--font-mono)', marginTop: 2 }}>
                            {new Date(item.expiresAt).toLocaleString()}
                          </div>
                        </td>
                        <td style={{ fontSize: '0.78rem', fontFamily: 'var(--font-mono)', whiteSpace: 'nowrap' }}>
                          {item.sharedBy.email}
                        </td>
                        <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                          <button type="button" className="btn btn-primary" style={{ padding: '0.36rem 0.78rem', fontSize: '0.76rem' }} onClick={() => handleReveal(item.shareId)}>
                            👁️ Access
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {tab === 'folders' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
          {receivedFolders.length === 0 ? (
            <div className="empty-state">
              <div style={{ fontWeight: 600 }}>No active folder shares</div>
              <p style={{ margin: 0, fontSize: '0.82rem', color: 'var(--outline)' }}>
                Folder-scoped shares granted to your account will appear here.
              </p>
            </div>
          ) : (
            receivedFolders.map(fs => (
              <div key={fs.folderShareId} className="card">
                <div className="section-header">
                  <div>
                    <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 600, color: 'var(--primary)' }}>
                      {fs.organization.name} › {fs.project.name} › {fs.environment} › {fs.folderPath}/*
                    </div>
                    <div style={{ fontSize: '0.74rem', color: 'var(--outline)', marginTop: 2 }}>
                      Shared by {fs.sharedBy.email} · {formatTimeRemaining(fs.expiresAt)} ({new Date(fs.expiresAt).toLocaleString()})
                    </div>
                  </div>
                  <span className="badge badge-primary">{fs.permission}</span>
                </div>

                {fs.credentials.length === 0 ? (
                  <p style={{ fontSize: '0.82rem', color: 'var(--outline)', margin: 0 }}>No credentials currently in this folder.</p>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                    {fs.credentials.map(cred => {
                      const def = getCredentialTypeDef(cred.credentialType);
                      return (
                        <div key={cred.id} className="surface-item" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '0.55rem 0.78rem' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                            <span>{def.emoji}</span>
                            <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>{cred.name}</span>
                            <span style={{ fontSize: '0.72rem', color: 'var(--outline)' }}>{cred.folderPath}</span>
                          </div>
                          <button type="button" className="btn btn-primary" style={{ padding: '0.26rem 0.7rem', fontSize: '0.74rem' }} onClick={() => handleRevealFolderSecret(fs.folderShareId, cred.id)}>
                            Access Credential
                          </button>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      )}

      {tab === 'granted' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
          <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
            <div style={{ padding: 'var(--space-md) var(--space-lg)', borderBottom: '1px solid var(--border-subtle)', fontWeight: 600, fontSize: '0.9rem' }}>
              Credential Shares ({granted.length})
            </div>
            {granted.length === 0 ? (
              <div style={{ padding: 'var(--space-lg)', color: 'var(--outline)', fontSize: '0.84rem' }}>
                No individual credential shares granted in {activeOrganization?.name || 'this organization'}.
              </div>
            ) : sharesViewMode === 'card' ? (
              <div className="entity-cards-grid" style={{ padding: 'var(--space-lg)' }}>
                {granted.map(s => {
                  const isRevoked = !!s.revokedAt;
                  const isExpired = !isRevoked && new Date(s.expiresAt).getTime() <= Date.now();
                  return (
                    <div key={s.id} className="surface-item" style={{ padding: '0.9rem', display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                        <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, color: '#fff', fontSize: '0.84rem' }}>
                          🔗 {s.secret?.name}
                        </span>
                        <span className="badge badge-primary">{s.permission}</span>
                      </div>
                      <div style={{ fontSize: '0.73rem', color: 'var(--on-surface-variant)' }}>
                        To: <span style={{ fontFamily: 'var(--font-mono)' }}>{s.sharedWithUser.email}</span>
                      </div>
                      <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem', color: 'var(--outline)' }}>
                        📁 {s.project?.name || 'Default'} › 🌿 {s.secret?.environment}
                        {s.secret?.folderPath ? ` › 📂 ${s.secret.folderPath}` : ''}
                      </div>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 'auto', paddingTop: 4 }}>
                        <span style={{ fontSize: '0.74rem', color: isRevoked ? 'var(--error)' : isExpired ? 'var(--tertiary)' : 'var(--primary)' }}>
                          {isRevoked ? 'Revoked' : isExpired ? 'Expired' : `Active · ${formatTimeRemaining(s.expiresAt)}`}
                        </span>
                        {!isRevoked && !isExpired && (
                          <div style={{ display: 'inline-flex', gap: '0.35rem' }}>
                            <button type="button" className="vault-scope-btn" onClick={() => openEditShareModal(s)}>
                              ✏️ Extend / Edit
                            </button>
                            <button type="button" className="vault-scope-btn danger" onClick={() => handleRevoke(s.id)}>
                              Revoke
                            </button>
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            ) : (
              <div style={{ overflowX: 'auto' }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Credential</th>
                      <th>Recipient</th>
                      <th>Permission</th>
                      <th>Status / Expiry</th>
                      <th style={{ textAlign: 'right' }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {granted.map(s => {
                      const isRevoked = !!s.revokedAt;
                      const isExpired = !isRevoked && new Date(s.expiresAt).getTime() <= Date.now();
                      return (
                        <tr key={s.id} style={{ cursor: 'default' }}>
                          <td>
                            <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>🔗 {s.secret?.name}</div>
                            <div style={{ fontSize: '0.72rem', color: 'var(--outline)' }}>
                              📁 {s.project?.name || 'Default'} › 🌿 {s.secret?.environment}
                              {s.secret?.folderPath ? ` › 📂 ${s.secret.folderPath}` : ''}
                            </div>
                          </td>
                          <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem', whiteSpace: 'nowrap' }}>{s.sharedWithUser.email}</td>
                          <td style={{ whiteSpace: 'nowrap' }}><span className="badge badge-primary">{s.permission}</span></td>
                          <td style={{ whiteSpace: 'nowrap' }}>
                            {isRevoked ? (
                              <span style={{ color: 'var(--error)', fontSize: '0.78rem' }}>Revoked</span>
                            ) : isExpired ? (
                              <span style={{ color: 'var(--tertiary)', fontSize: '0.78rem' }}>Expired</span>
                            ) : (
                              <span style={{ color: 'var(--primary)', fontSize: '0.78rem' }}>
                                Active · {formatTimeRemaining(s.expiresAt)}
                              </span>
                            )}
                          </td>
                          <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                            {!isRevoked && !isExpired && (
                              <div style={{ display: 'inline-flex', gap: '0.35rem' }}>
                                <button type="button" className="vault-scope-btn" onClick={() => openEditShareModal(s)}>
                                  ✏️ Extend
                                </button>
                                <button type="button" className="vault-scope-btn danger" onClick={() => handleRevoke(s.id)}>
                                  Revoke
                                </button>
                              </div>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
            <div style={{ padding: 'var(--space-md) var(--space-lg)', borderBottom: '1px solid var(--border-subtle)', fontWeight: 600, fontSize: '0.9rem' }}>
              Folder Shares ({grantedFolders.length})
            </div>
            {grantedFolders.length === 0 ? (
              <div style={{ padding: 'var(--space-lg)', color: 'var(--outline)', fontSize: '0.84rem' }}>
                No folder shares granted in {activeOrganization?.name || 'this organization'}.
              </div>
            ) : (
              <div style={{ overflowX: 'auto' }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Folder</th>
                      <th>Recipient</th>
                      <th>Permission</th>
                      <th>Status / Expiry</th>
                      <th style={{ textAlign: 'right' }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {grantedFolders.map(fs => {
                      const isRevoked = !!fs.revokedAt;
                      const isExpired = !isRevoked && new Date(fs.expiresAt).getTime() <= Date.now();
                      return (
                        <tr key={fs.id}>
                          <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem' }}>
                            📂 {fs.project?.name} › {fs.environment} › {fs.folderPath}/*
                          </td>
                          <td>{fs.sharedWithUser.email}</td>
                          <td><span className="badge badge-primary">{fs.permission}</span></td>
                          <td>
                            {isRevoked ? 'Revoked' : isExpired ? 'Expired' : `Active · ${formatTimeRemaining(fs.expiresAt)}`}
                          </td>
                          <td style={{ textAlign: 'right' }}>
                            {!isRevoked && !isExpired && (
                              <button type="button" className="vault-scope-btn danger" onClick={() => handleRevokeFolder(fs.id)}>
                                Revoke
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {tab === 'external' && (
        <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
          <div style={{ padding: 'var(--space-md) var(--space-lg)', borderBottom: '1px solid var(--border-subtle)', fontWeight: 600, fontSize: '0.9rem' }}>
            🔥 External Burn-After-Reading Share Links ({grantedExternal.length})
          </div>
          {grantedExternal.length === 0 ? (
            <div style={{ padding: 'var(--space-lg)', color: 'var(--outline)', fontSize: '0.84rem' }}>
              No external burn-after-reading links generated in {activeOrganization?.name || 'this organization'}. Create one from any secret&apos;s Share modal in Vault Explorer.
            </div>
          ) : sharesViewMode === 'card' ? (
            <div className="entity-cards-grid" style={{ padding: 'var(--space-lg)' }}>
              {grantedExternal.map(link => {
                const isBurned = link.viewCount >= link.maxViews;
                const isRevoked = !!link.revokedAt;
                const isExpired = !isRevoked && new Date(link.expiresAt).getTime() <= Date.now();
                return (
                  <div key={link.id} className="surface-item" style={{ padding: '0.9rem', display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                      <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, color: '#fff', fontSize: '0.84rem' }}>
                        🔥 {link.secret?.name || 'Credential'}
                      </span>
                      <span className="badge badge-primary">{link.viewCount} / {link.maxViews} views</span>
                    </div>
                    <div style={{ fontSize: '0.73rem', color: 'var(--on-surface-variant)' }}>
                      📁 {link.project?.name || 'Default'} › 🌿 {link.secret?.environment} · {link.pinProtected ? '🔐 PIN Protected' : 'No PIN'}
                    </div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 'auto', paddingTop: 4 }}>
                      <span style={{ fontSize: '0.74rem', color: isRevoked || isBurned ? 'var(--error)' : isExpired ? 'var(--tertiary)' : 'var(--primary)' }}>
                        {isRevoked ? 'Revoked' : isBurned ? 'Burned' : isExpired ? 'Expired' : `Active · ${formatTimeRemaining(link.expiresAt)}`}
                      </span>
                      {!isRevoked && !isExpired && !isBurned && (
                        <button type="button" className="vault-scope-btn danger" onClick={() => void handleRevokeExternal(link.id)}>
                          Revoke
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            <div style={{ overflowX: 'auto' }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Credential</th>
                    <th>Views</th>
                    <th>PIN</th>
                    <th>Status / Expiry</th>
                    <th>Created By</th>
                    <th style={{ textAlign: 'right' }}>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {grantedExternal.map(link => {
                    const isBurned = link.viewCount >= link.maxViews;
                    const isRevoked = !!link.revokedAt;
                    const isExpired = !isRevoked && new Date(link.expiresAt).getTime() <= Date.now();
                    return (
                      <tr key={link.id} style={{ cursor: 'default' }}>
                        <td>
                          <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>🔥 {link.secret?.name || 'Credential'}</div>
                          <div style={{ fontSize: '0.72rem', color: 'var(--outline)' }}>
                            📁 {link.project?.name || 'Default'} › 🌿 {link.secret?.environment}
                          </div>
                        </td>
                        <td><span className="badge badge-primary">{link.viewCount} / {link.maxViews}</span></td>
                        <td style={{ whiteSpace: 'nowrap', fontSize: '0.76rem' }}>{link.pinProtected ? '🔐 PIN' : 'Public'}</td>
                        <td style={{ whiteSpace: 'nowrap', fontSize: '0.76rem' }}>
                          {isRevoked ? 'Revoked' : isBurned ? 'Burned' : isExpired ? 'Expired' : `Active · ${formatTimeRemaining(link.expiresAt)}`}
                        </td>
                        <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem', whiteSpace: 'nowrap' }}>{link.createdBy?.email || '—'}</td>
                        <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                          {!isRevoked && !isExpired && !isBurned && (
                            <button type="button" className="vault-scope-btn danger" onClick={() => void handleRevokeExternal(link.id)}>
                              Revoke
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {editShareTarget && (
        <div className="modal-overlay" onClick={() => setEditShareTarget(null)}>
          <div className="modal" style={{ maxWidth: 460 }} onClick={e => e.stopPropagation()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--space-md)' }}>
              <h3 style={{ margin: 0 }}>✏️ Update Micro-Share</h3>
              <CloseButton onClick={() => setEditShareTarget(null)} />
            </div>
            <p style={{ fontSize: '0.8rem', color: 'var(--outline)', marginBottom: 'var(--space-md)' }}>
              Adjust permission or extend expiry for <strong>{editShareTarget.secret?.name}</strong> shared with{' '}
              <code>{editShareTarget.sharedWithUser.email}</code>.
            </p>
            <form onSubmit={handleSaveShareUpdate} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
              <div>
                <label className="form-label">Permission</label>
                <SmoothSelect
                  value={editSharePerm}
                  onChange={v => setEditSharePerm(v as 'READ' | 'WRITE')}
                  options={[
                    { value: 'READ', label: '👁️ READ ONLY' },
                    { value: 'WRITE', label: '✏️ READ & WRITE' },
                  ]}
                />
              </div>
              <div>
                <label className="form-label">New Expiry Date &amp; Time *</label>
                <CalendarPicker
                  mode="datetime"
                  value={editShareExpiry}
                  onChange={setEditShareExpiry}
                  minNow
                />
              </div>
              <div>
                <label className="form-label">Note (Optional)</label>
                <input className="form-input" value={editShareNote} onChange={e => setEditShareNote(e.target.value)} />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: 'var(--space-sm)' }}>
                <button type="button" className="btn btn-ghost" onClick={() => setEditShareTarget(null)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={savingShare}>
                  {savingShare ? 'Saving…' : 'Save Share Changes'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {revealed && (
        <div className="modal-overlay" onClick={() => setRevealed(null)}>
          <div className="modal" style={{ maxWidth: 560 }} onClick={e => e.stopPropagation()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.75rem', marginBottom: 'var(--space-md)' }}>
              <div>
                <h3 style={{ margin: 0, marginBottom: 4 }}>
                  🔗 {getCredentialTypeDef(revealed.credentialType).emoji} {revealed.name}
                </h3>
                <div style={{ fontSize: '0.75rem', color: 'var(--outline)' }}>
                  Permission: <strong>{revealed.permission}</strong> · Expires: {new Date(revealed.expiresAt).toLocaleString()}
                </div>
              </div>
              <CloseButton onClick={() => setRevealed(null)} />
            </div>

            {revealed.payload ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                {Object.entries(revealed.payload).map(([k, v]) => (
                  <div key={k} style={{ background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)', borderRadius: 'var(--radius-md)', padding: '0.55rem 0.75rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                      <span style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)' }}>{k}</span>
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{ padding: '1px 8px', fontSize: '0.7rem' }}
                        onClick={() => {
                          navigator.clipboard.writeText(String(v ?? ''));
                          addToast(`Copied ${k}`);
                        }}
                      >
                        Copy
                      </button>
                    </div>
                    <pre style={{ marginTop: 4, fontSize: '0.8rem', fontFamily: 'var(--font-mono)', color: 'var(--primary-fixed)', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                      {String(v ?? '')}
                    </pre>
                  </div>
                ))}
              </div>
            ) : (
              <div style={{ background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)', borderRadius: 'var(--radius-md)', padding: '0.75rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 6 }}>
                  <span style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)' }}>DECRYPTED VALUE</span>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ padding: '1px 8px', fontSize: '0.7rem' }}
                    onClick={() => {
                      navigator.clipboard.writeText(revealed.value);
                      addToast('Copied value');
                    }}
                  >
                    Copy
                  </button>
                </div>
                <pre style={{ fontSize: '0.84rem', fontFamily: 'var(--font-mono)', color: 'var(--primary-fixed)', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                  {revealed.value}
                </pre>
              </div>
            )}

            {revealed.permission === 'WRITE' && revealed.shareId && !revealed.payload && (
              <div style={{ marginTop: 'var(--space-md)', borderTop: '1px solid var(--border-subtle)', paddingTop: 'var(--space-md)' }}>
                <label className="form-label">Update Shared Value (WRITE permission)</label>
                <div style={{ display: 'flex', gap: '0.5rem' }}>
                  <input className="form-input" value={editValue} onChange={e => setEditValue(e.target.value)} />
                  <button type="button" className="btn btn-primary" onClick={handleUpdateShared} disabled={updating}>
                    {updating ? 'Saving…' : 'Update'}
                  </button>
                </div>
              </div>
            )}

            <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 'var(--space-md)' }}>
              <button type="button" className="btn btn-ghost" onClick={() => setRevealed(null)}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}
        </>
      )}
    </>
  );
}
