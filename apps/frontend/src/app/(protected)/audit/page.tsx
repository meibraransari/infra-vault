'use client';

import AppPageHeader from '@/components/AppPageHeader';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import * as api from '@/lib/api';
import { useEffect, useState } from 'react';

const ACTION_OPTIONS = [
  'REGISTER',
  'LOGIN',
  'LOGIN_FAILED',
  'OTP_SEND',
  'PASSWORD_CHANGE',
  'RECOVERY_CODES_REGENERATE',
  'ORG_CREATE',
  'ORG_UPDATE',
  'ORG_DELETE',
  'ORG_SWITCH',
  'ORG_SETTINGS_UPDATE',
  'SYSTEM_SETTINGS_UPDATE',
  'SYSTEM_SETTING_REVEAL',
  'PROJECT_CREATE',
  'PROJECT_UPDATE',
  'PROJECT_DELETE',
  'ENV_CREATE',
  'ENV_UPDATE',
  'ENV_RENAME',
  'ENV_DELETE',
  'FOLDER_CREATE',
  'FOLDER_UPDATE',
  'FOLDER_RENAME',
  'FOLDER_DELETE',
  'MEMBER_INVITE',
  'MEMBER_ROLE_UPDATE',
  'ROLE_CREATE',
  'ROLE_UPDATE',
  'ROLE_DELETE',
  'MEMBER_PASSWORD_RESET',
  'MEMBER_REMOVE',
  'PROJECT_MEMBER_ADD',
  'PROJECT_MEMBER_UPDATE',
  'PROJECT_MEMBER_REMOVE',
  'JIT_REQUEST_CREATE',
  'JIT_APPROVE',
  'JIT_DENY',
  'CREATE',
  'LIST',
  'ACCESS_VALUE',
  'UPDATE',
  'ROTATE',
  'ROLLBACK',
  'DELETE',
  'BULK_IMPORT',
  'SHARE_CREATE',
  'SHARE_ACCESS',
  'SHARE_UPDATE',
  'SHARE_REVOKE',
  'FOLDER_SHARE_CREATE',
  'FOLDER_SHARE_ACCESS',
  'FOLDER_SHARE_REVOKE',
  'EXTERNAL_LINK_CREATE',
  'EXTERNAL_LINK_ACCESS',
  'EXTERNAL_LINK_REVOKE',
  'WEBHOOK_CREATE',
  'WEBHOOK_DELETE',
];

export default function AuditPage() {
  const { accessToken, activeOrganization, projects } = useAuth();
  const { addToast } = useToast();
  const [logs, setLogs] = useState<api.AuditEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [chainStatus, setChainStatus] = useState<'present' | 'empty'>('empty');
  const [verifyResult, setVerifyResult] = useState<{
    valid: boolean;
    totalChecked: number;
    brokenAtId?: string;
    verifiedAt: string;
  } | null>(null);
  const [verifying, setVerifying] = useState(false);

  const [projectFilter, setProjectFilter] = useState('');
  const [action, setAction] = useState('');
  const [actorType, setActorType] = useState('');
  const [fromDate, setFromDate] = useState('');
  const [toDate, setToDate] = useState('');

  useEffect(() => {
    if (!accessToken || !activeOrganization?.id) return;
    setLoading(true);
    api
      .listOrgAudit(accessToken, activeOrganization.id, 150, {
        projectId: projectFilter || undefined,
        action: action || undefined,
        actorType: actorType || undefined,
        from: fromDate ? `${fromDate}T00:00:00.000Z` : undefined,
        to: toDate ? `${toDate}T23:59:59.999Z` : undefined,
      })
      .then(res => {
        setLogs(res.data || []);
        setChainStatus(res.chainStatus || 'empty');
      })
      .catch(() => {
        setLogs([]);
        setChainStatus('empty');
      })
      .finally(() => setLoading(false));
  }, [accessToken, activeOrganization?.id, projectFilter, action, actorType, fromDate, toDate]);

  async function handleVerifyChain() {
    if (!accessToken || !activeOrganization?.id) return;
    setVerifying(true);
    try {
      const res = await api.verifyOrgAuditChain(accessToken, activeOrganization.id);
      setVerifyResult(res);
      addToast(res.valid ? `Verified ${res.totalChecked} chained events` : 'Chain verification failed!', res.valid ? 'success' : 'error');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setVerifying(false);
    }
  }

  async function handleExport(format: 'csv' | 'json') {
    if (!accessToken || !activeOrganization?.id) return;
    try {
      await api.downloadAuditExport(accessToken, activeOrganization.id, format);
      addToast(`Exported audit logs (${format.toUpperCase()})`);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  return (
    <>
      <AppPageHeader
        kicker={activeOrganization?.name || 'Compliance'}
        title="📜 Security Audit Trail"
        description="Immutable HMAC-chained audit log capturing every read, write, rollback, share, login, JIT request, and role event."
        actions={
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <button type="button" className="btn btn-primary" onClick={handleVerifyChain} disabled={verifying}>
              {verifying ? 'Verifying…' : '🛡️ Verify HMAC Chain'}
            </button>
            <button type="button" className="btn btn-ghost" onClick={() => handleExport('csv')}>
              ⬇️ Export CSV
            </button>
            <button type="button" className="btn btn-ghost" onClick={() => handleExport('json')}>
              ⬇️ Export JSON
            </button>
          </div>
        }
      />

      {verifyResult && (
        <div
          className="card"
          style={{
            marginBottom: 'var(--space-lg)',
            borderColor: verifyResult.valid ? 'rgba(74, 222, 128, 0.45)' : 'rgba(248, 113, 113, 0.5)',
            background: verifyResult.valid ? 'rgba(34, 197, 94, 0.08)' : 'rgba(239, 68, 68, 0.08)',
          }}
        >
          <div style={{ fontWeight: 600, color: verifyResult.valid ? '#4ade80' : 'var(--error)' }}>
            {verifyResult.valid
              ? `✓ Cryptographic HMAC Chain Verified (${verifyResult.totalChecked} events intact from genesis)`
              : `✕ Chain Integrity Mismatch at entry ${verifyResult.brokenAtId}`}
          </div>
          <div style={{ fontSize: '0.74rem', color: 'var(--outline)', marginTop: 2 }}>
            Verified at {new Date(verifyResult.verifiedAt).toLocaleString()}
          </div>
        </div>
      )}

      <div className="stats-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))' }}>
        <div className="stat-card">
          <div className="stat-label">Events</div>
          <div className="stat-value">{logs.length}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">HMAC Chain</div>
          <div className="stat-value" style={{ fontSize: '1rem' }}>
            <span className={`status-led ${chainStatus === 'present' ? 'active' : 'revoked'}`}>
              {chainStatus === 'present' ? 'Chained' : 'No events'}
            </span>
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Scope</div>
          <div className="stat-value" style={{ fontSize: '1rem' }}>
            {projectFilter ? projects.find(p => p.id === projectFilter)?.name || 'Project' : 'All Projects'}
          </div>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 'var(--space-lg)' }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-md)', alignItems: 'flex-end' }}>
          <div className="form-group" style={{ minWidth: '170px', marginBottom: 0 }}>
            <label className="form-label" htmlFor="audit-project-filter">Project</label>
            <select id="audit-project-filter" className="form-input" value={projectFilter} onChange={e => setProjectFilter(e.target.value)}>
              <option value="">All Projects</option>
              {projects.map(p => (
                <option key={p.id} value={p.id}>{p.name}</option>
              ))}
            </select>
          </div>
          <div className="form-group" style={{ minWidth: '190px', marginBottom: 0 }}>
            <label className="form-label" htmlFor="audit-action-filter">Action</label>
            <select id="audit-action-filter" className="form-input" value={action} onChange={e => setAction(e.target.value)}>
              <option value="">All Actions</option>
              {ACTION_OPTIONS.map(act => (
                <option key={act} value={act}>{act}</option>
              ))}
            </select>
          </div>
          <div className="form-group" style={{ minWidth: '160px', marginBottom: 0 }}>
            <label className="form-label" htmlFor="audit-actor-filter">Actor Type</label>
            <select id="audit-actor-filter" className="form-input" value={actorType} onChange={e => setActorType(e.target.value)}>
              <option value="">All</option>
              <option value="USER">USER</option>
              <option value="MACHINE_IDENTITY">MACHINE_IDENTITY</option>
              <option value="EXTERNAL_LINK">EXTERNAL_LINK</option>
            </select>
          </div>
          <div className="form-group" style={{ minWidth: '145px', marginBottom: 0 }}>
            <label className="form-label" htmlFor="audit-from-filter">From</label>
            <input id="audit-from-filter" type="date" className="form-input" value={fromDate} onChange={e => setFromDate(e.target.value)} />
          </div>
          <div className="form-group" style={{ minWidth: '145px', marginBottom: 0 }}>
            <label className="form-label" htmlFor="audit-to-filter">To</label>
            <input id="audit-to-filter" type="date" className="form-input" value={toDate} onChange={e => setToDate(e.target.value)} />
          </div>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => {
              setProjectFilter('');
              setAction('');
              setActorType('');
              setFromDate('');
              setToDate('');
            }}
          >
            Reset
          </button>
        </div>
      </div>

      <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
        {loading ? (
          <div className="empty-state" style={{ border: 'none', borderRadius: 0 }}>
            <div style={{ color: 'var(--outline)', fontSize: '0.86rem' }}>Loading audit stream…</div>
          </div>
        ) : logs.length === 0 ? (
          <div className="empty-state" style={{ border: 'none', borderRadius: 0 }}>
            <div style={{ fontWeight: 600 }}>No audit events</div>
            <p style={{ margin: 0, color: 'var(--outline)', fontSize: '0.82rem' }}>
              No audit events match the selected filters.
            </p>
          </div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Resource</th>
                  <th>Project</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {logs.map(entry => (
                  <tr key={entry.id}>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem', color: 'var(--outline)' }}>
                      {new Date(entry.createdAt).toLocaleString()}
                    </td>
                    <td style={{ fontSize: '0.78rem' }}>
                      <div>{entry.actorEmail || entry.actorId?.slice(0, 14) || 'system'}</div>
                      <div style={{ fontSize: '0.68rem', color: 'var(--outline)' }}>{entry.actorType}</div>
                    </td>
                    <td>
                      <span className="badge badge-primary">{entry.action}</span>
                    </td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem' }}>
                      <div>{entry.resourceId}</div>
                      <div style={{ fontSize: '0.68rem', color: 'var(--outline)' }}>{entry.resourceType}</div>
                    </td>
                    <td style={{ fontSize: '0.76rem', color: 'var(--on-surface-variant)' }}>
                      {entry.project?.name || 'Org-wide'}
                    </td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem', color: 'var(--outline)', maxWidth: 280, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {entry.metadata ? JSON.stringify(entry.metadata) : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
