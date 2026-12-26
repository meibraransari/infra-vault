'use client';

import { useEffect, useState } from 'react';
import { useParams } from 'next/navigation';
import * as api from '@/lib/api';
import { getCredentialTypeDef } from '@/lib/credential-types';
import { IconCopy, IconGitHub, IconShield } from '@/components/kv-icons';

export default function PublicExternalSharePage() {
  const params = useParams<{ token: string }>();
  const token = params?.token || '';

  const [meta, setMeta] = useState<{
    credentialName: string;
    credentialType: string;
    environment: string;
    requiresPin: boolean;
    remainingViews: number;
    maxViews: number;
    expiresAt: string;
    note?: string | null;
  } | null>(null);
  const [error, setError] = useState('');
  const [pin, setPin] = useState('');
  const [revealed, setRevealed] = useState<{
    credentialName: string;
    credentialType: string;
    environment: string;
    remainingViews: number;
    expiresAt: string;
    value: string;
    payload: Record<string, unknown> | null;
  } | null>(null);
  const [loading, setLoading] = useState(true);
  const [revealing, setRevealing] = useState(false);
  const [copiedMsg, setCopiedMsg] = useState('');

  useEffect(() => {
    if (!token) return;
    setLoading(true);
    api
      .getPublicShareMeta(token)
      .then(res => {
        setMeta(res);
        setError('');
      })
      .catch(err => setError((err as Error).message))
      .finally(() => setLoading(false));
  }, [token]);

  async function handleReveal(e: React.FormEvent) {
    e.preventDefault();
    if (!token) return;
    setRevealing(true);
    setError('');
    try {
      const data = await api.revealPublicShare(token, pin.trim() || undefined);
      setRevealed(data);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setRevealing(false);
    }
  }

  function copyWithAutoClear(text: string) {
    navigator.clipboard.writeText(text);
    setCopiedMsg('Copied (clipboard will clear in 30s)');
    setTimeout(() => {
      navigator.clipboard.writeText('').catch(() => {});
      setCopiedMsg('');
    }, 30000);
  }

  return (
    <div className="auth-page">
      <a
        href="https://github.com/meibraransari/infra-vault"
        target="_blank"
        rel="noopener noreferrer"
        title="Infra Vault on GitHub"
        aria-label="Infra Vault on GitHub"
        className="icon-btn"
        style={{
          position: 'fixed',
          top: '0.9rem',
          right: '1.1rem',
          zIndex: 40,
          border: '1px solid var(--border-subtle)',
          background: 'rgba(15, 22, 34, 0.85)',
          backdropFilter: 'blur(8px)',
          color: 'var(--on-surface)',
        }}
      >
        <IconGitHub size={17} />
      </a>
      <div className="auth-card" style={{ maxWidth: 540 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginBottom: '1.15rem' }}>
          <div className="page-header-icon" aria-hidden style={{ width: 38, height: 38 }}>
            <IconShield size={18} />
          </div>
          <div>
            <div style={{ fontWeight: 700, fontSize: '1.05rem' }}>Infra Vault</div>
            <div style={{ fontSize: '0.72rem', color: 'var(--primary)', fontFamily: 'var(--font-mono)' }}>
              ONE-TIME ENCRYPTED CREDENTIAL DROP
            </div>
          </div>
        </div>

        {loading ? (
          <p style={{ color: 'var(--outline)' }}>Verifying encrypted share link…</p>
        ) : revealed ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
            <div className="badge badge-warning">
              🔥 Burned 1 view · {revealed.remainingViews} view(s) remaining
            </div>
            <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>
              {getCredentialTypeDef(revealed.credentialType).emoji} {revealed.credentialName} ({revealed.environment})
            </div>

            {revealed.payload ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                {Object.entries(revealed.payload).map(([k, v]) => (
                  <div key={k} className="surface-item" style={{ padding: '0.55rem 0.75rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <span style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)' }}>{k}</span>
                      <button type="button" className="vault-scope-btn" style={{ padding: '2px 8px', fontSize: '0.7rem' }} onClick={() => copyWithAutoClear(String(v ?? ''))}>
                        <IconCopy size={12} />
                        <span>Copy</span>
                      </button>
                    </div>
                    <pre style={{ marginTop: 4, fontSize: '0.8rem', fontFamily: 'var(--font-mono)', color: 'var(--primary-fixed)', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                      {String(v ?? '')}
                    </pre>
                  </div>
                ))}
              </div>
            ) : (
              <div className="surface-item" style={{ padding: '0.75rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
                  <span style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)' }}>SECRET VALUE</span>
                  <button type="button" className="vault-scope-btn" style={{ padding: '2px 8px', fontSize: '0.7rem' }} onClick={() => copyWithAutoClear(revealed.value)}>
                    <IconCopy size={12} />
                    <span>Copy</span>
                  </button>
                </div>
                <pre style={{ fontSize: '0.84rem', fontFamily: 'var(--font-mono)', color: 'var(--primary-fixed)', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                  {revealed.value}
                </pre>
              </div>
            )}

            {copiedMsg && <div style={{ fontSize: '0.76rem', color: 'var(--primary)' }}>{copiedMsg}</div>}
          </div>
        ) : error && !meta ? (
          <div style={{ padding: '1rem', borderRadius: 'var(--radius-md)', background: 'rgba(248, 113, 113, 0.1)', border: '1px solid rgba(248, 113, 113, 0.3)', color: 'var(--error)' }}>
            {error}
          </div>
        ) : meta ? (
          <form onSubmit={handleReveal} style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
            <div style={{ padding: '0.75rem', borderRadius: 'var(--radius-md)', background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)' }}>
              <div style={{ fontWeight: 600, fontFamily: 'var(--font-mono)' }}>
                {getCredentialTypeDef(meta.credentialType).emoji} {meta.credentialName}
              </div>
              <div style={{ fontSize: '0.75rem', color: 'var(--outline)', marginTop: 4 }}>
                Remaining views: {meta.remainingViews}/{meta.maxViews} · Expires {new Date(meta.expiresAt).toLocaleString()}
              </div>
              {meta.note && <div style={{ fontSize: '0.78rem', marginTop: 6 }}>{meta.note}</div>}
            </div>

            {meta.requiresPin && (
              <div>
                <label className="form-label">PIN Required</label>
                <input
                  className="form-input"
                  type="password"
                  placeholder="Enter access PIN"
                  value={pin}
                  onChange={e => setPin(e.target.value)}
                  required
                />
              </div>
            )}

            {error && <div style={{ fontSize: '0.8rem', color: 'var(--error)' }}>{error}</div>}

            <button type="submit" className="btn btn-primary" style={{ width: '100%' }} disabled={revealing}>
              {revealing ? 'Decrypting…' : '🔥 Reveal Credential (Burns 1 View)'}
            </button>
          </form>
        ) : null}
      </div>
    </div>
  );
}
