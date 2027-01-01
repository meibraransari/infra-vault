'use client';

import CloseButton from '@/components/CloseButton';
import Modal, { ModalOverlay } from '@/components/Modal';
import UserAvatar from '@/components/UserAvatar';
import { describeAuthMethod } from '@/lib/auth-method';
import { summarizeUserAgent } from '@/lib/format-ua';
import * as api from '@/lib/api';

export interface SessionKickTarget {
  mode: 'single' | 'all';
  session: api.OrgActiveSession;
  activeCountForUser?: number;
}

interface SessionKickModalProps {
  target: SessionKickTarget | null;
  busy: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}

export default function SessionKickModal({ target, busy, onCancel, onConfirm }: SessionKickModalProps) {
  if (!target) return null;

  return (
    <ModalOverlay onClose={() => !busy && onCancel()}>
      <Modal
        style={{
          maxWidth: 500,
          borderColor: 'rgba(244, 63, 94, 0.45)',
          background: 'linear-gradient(160deg, rgba(16, 22, 34, 0.98), rgba(30, 14, 24, 0.95))',
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.75rem', marginBottom: '0.85rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.7rem' }}>
            <div
              style={{
                width: 40,
                height: 40,
                borderRadius: 'var(--radius-md)',
                background: 'rgba(244, 63, 94, 0.16)',
                border: '1px solid rgba(244, 63, 94, 0.35)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                fontSize: '1.1rem',
                flexShrink: 0,
              }}
            >
              {target.mode === 'all' ? '🧹' : '👢'}
            </div>
            <div>
              <h3 style={{ margin: 0, fontSize: '1.05rem', color: '#fda4af' }}>
                {target.mode === 'all' ? 'Terminate All User Sessions' : 'Kick Out Active Session'}
              </h3>
              <p style={{ margin: '0.2rem 0 0', fontSize: '0.76rem', color: 'var(--outline)' }}>
                Immediate zero-trust session revocation &amp; Redis JTI blacklisting
              </p>
            </div>
          </div>
          <CloseButton onClick={() => !busy && onCancel()} />
        </div>

        <div
          style={{
            padding: '0.85rem',
            borderRadius: 'var(--radius-md)',
            background: 'rgba(15, 23, 42, 0.72)',
            border: '1px solid var(--border-subtle)',
            marginBottom: '0.85rem',
            display: 'flex',
            flexDirection: 'column',
            gap: '0.55rem',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.5rem', flexWrap: 'wrap' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem' }}>
              <UserAvatar
                name={target.session.displayName}
                email={target.session.email}
                avatarIcon={target.session.avatarIcon}
                avatarUrl={target.session.avatarUrl}
                size={30}
              />
              <div>
                <div style={{ fontWeight: 600, fontSize: '0.86rem', color: 'var(--on-surface)' }}>
                  {target.session.displayName || target.session.email}
                </div>
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem', color: 'var(--outline)' }}>
                  {target.session.email}
                </div>
              </div>
            </div>
            <span
              className={`badge ${
                target.session.orgRole === 'OWNER'
                  ? 'badge-warning'
                  : target.session.orgRole === 'ADMIN'
                    ? 'badge-primary'
                    : ''
              }`}
            >
              {target.session.customRoleName
                ? `🎭 ${target.session.customRoleName}`
                : target.session.orgRole}
            </span>
          </div>

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(175px, 1fr))',
              gap: '0.45rem',
              paddingTop: '0.45rem',
              borderTop: '1px solid var(--border-subtle)',
              fontSize: '0.75rem',
            }}
          >
            <div>
              <span style={{ color: 'var(--outline)', display: 'block', fontSize: '0.67rem', textTransform: 'uppercase' }}>
                Source IP Address
              </span>
              <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--primary)', fontWeight: 600 }}>
                🌐 {target.session.ipAddress}
              </span>
            </div>
            <div>
              <span style={{ color: 'var(--outline)', display: 'block', fontSize: '0.67rem', textTransform: 'uppercase' }}>
                Device &amp; Auth
              </span>
              <span style={{ color: 'var(--on-surface)' }}>
                💻 {summarizeUserAgent(target.session.userAgent)} · {describeAuthMethod(target.session.authMethod)}
              </span>
            </div>
            <div>
              <span style={{ color: 'var(--outline)', display: 'block', fontSize: '0.67rem', textTransform: 'uppercase' }}>
                Last Active
              </span>
              <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--on-surface-variant)' }}>
                {new Date(target.session.lastActiveAt).toLocaleString()}
              </span>
            </div>
          </div>
        </div>

        <div
          style={{
            padding: '0.75rem 0.9rem',
            borderRadius: 'var(--radius-md)',
            background: 'rgba(244, 63, 94, 0.1)',
            border: '1px solid rgba(244, 63, 94, 0.32)',
            fontSize: '0.79rem',
            lineHeight: 1.5,
            color: '#fecdd3',
            marginBottom: 'var(--space-md)',
          }}
        >
          {target.mode === 'all' ? (
            <>
              Every active session for <strong>{target.session.email}</strong> (
              <strong>{target.activeCountForUser}</strong> live session(s) across all IPs and browsers) will be signed out immediately, JWT epochs incremented, and recorded under{' '}
              <code>SESSION_KICK_USER_ALL</code>.
            </>
          ) : (
            <>
              This session from <code>{target.session.ipAddress}</code> will be logged out immediately. Access &amp; refresh tokens are blacklisted in Redis and audited under{' '}
              <code>SESSION_KICK</code>.
            </>
          )}
        </div>

        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.55rem', paddingTop: 'var(--space-sm)', borderTop: '1px solid var(--border-subtle)' }}>
          <button type="button" className="btn btn-ghost" disabled={busy} onClick={onCancel}>
            Cancel
          </button>
          <button
            type="button"
            className="btn"
            disabled={busy}
            onClick={onConfirm}
            style={{
              background: 'linear-gradient(135deg, #be123c, #e11d48)',
              color: '#fff',
              border: '1px solid rgba(251, 113, 133, 0.45)',
              opacity: busy ? 0.65 : 1,
            }}
          >
            {busy
              ? 'Terminating…'
              : target.mode === 'all'
                ? `🧹 Terminate All (${target.activeCountForUser})`
                : '👢 Confirm Kick Out'}
          </button>
        </div>
      </Modal>
    </ModalOverlay>
  );
}
