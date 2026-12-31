'use client';

import { useEffect, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import Link from 'next/link';
import CloseButton from '@/components/CloseButton';
import { IconInfo, VaultFolderIcon } from '@/components/kv-icons';
import { useHydrated } from '@/lib/use-hydrated';

interface AppUsageInfoModalProps {
  open: boolean;
  onClose: () => void;
}

const GUIDE_STEPS: Array<{
  step: number;
  accent: string;
  accentBg: string;
  accentBorder: string;
  emoji: ReactNode;
  title: string;
  where: string;
  href: string;
  cta: string;
  summary: string;
}> = [
  {
    step: 1,
    accent: '#2dd4bf',
    accentBg: 'rgba(45, 212, 191, 0.14)',
    accentBorder: 'rgba(45, 212, 191, 0.38)',
    emoji: '🏢',
    title: 'Select Organization & Project',
    where: 'Org & Project / Manage Orgs',
    href: '/workspace',
    cta: 'Open Org & Project',
    summary:
      'Pick your active Organization (e.g. Organization A) and Project (e.g. Project A), or create separate tenants and projects for each environment or team.',
  },
  {
    step: 2,
    accent: '#38bdf8',
    accentBg: 'rgba(56, 189, 248, 0.14)',
    accentBorder: 'rgba(56, 189, 248, 0.38)',
    emoji: <VaultFolderIcon size="xs" open />,
    title: 'Organize Environments & Folders',
    where: 'Vault Explorer',
    href: '/vault',
    cta: 'Open Vault Explorer',
    summary:
      'Select Development, Quality, Staging, Production (or add custom environments), then build Linux/Windows-style folders and nested subfolders (e.g. server-9/db).',
  },
  {
    step: 3,
    accent: '#c084fc',
    accentBg: 'rgba(192, 132, 252, 0.14)',
    accentBorder: 'rgba(192, 132, 252, 0.38)',
    emoji: '🔐',
    title: 'Import or Add Your Credentials',
    where: 'Vault Explorer → 📥 Import or + Add Credential',
    href: '/vault',
    cta: 'Go to Vault',
    summary:
      'Moving in? Click 📥 Import, download the template, fill it in and upload it—or bring your .env files. For single entries there are 35 types (AWS, Postgres, SSH keys, API tokens…). Every save encrypts in RAM with AES-256-GCM, tracks versions v1 → v2, and protects deletions in the sidebar Recycle Bin.',
  },
  {
    step: 4,
    accent: '#fbbf24',
    accentBg: 'rgba(251, 191, 36, 0.14)',
    accentBorder: 'rgba(251, 191, 36, 0.38)',
    emoji: '🔗',
    title: 'Share Micro-Scopes or Burn Links',
    where: 'Shared With Me / Vault Explorer',
    href: '/shares',
    cta: 'Open Shared With Me',
    summary:
      'Grant time-bound READ or WRITE access to a Single Credential, Sub-Folder, Folder, Environment, Project, or Org—or create PIN-protected one-time external burn links.',
  },
  {
    step: 5,
    accent: '#4ade80',
    accentBg: 'rgba(74, 222, 128, 0.14)',
    accentBorder: 'rgba(74, 222, 128, 0.38)',
    emoji: '🛡️',
    title: 'Control RBAC, JIT & Runtime CLI',
    where: 'Access & Roles / Runtime CLI',
    href: '/runtime-cli',
    cta: 'Open Runtime CLI',
    summary:
      'Configure roles, live sessions, offline 2FA, and temporary JIT access. Generate Machine Passports (bv_...) to inject secrets in RAM via scripts/iv-run.sh without .env files.',
  },
  {
    step: 6,
    accent: '#f472b6',
    accentBg: 'rgba(244, 114, 182, 0.14)',
    accentBorder: 'rgba(244, 114, 182, 0.38)',
    emoji: '📜',
    title: 'Audit, Alert & Harden Settings',
    where: 'Audit Logs / Alerts / Settings',
    href: '/audit',
    cta: 'Open Audit Logs',
    summary:
      'Inspect every read, write, share, and login across organizations with HMAC verification, dispatch Slack/Google Chat/SIEM alerts, and manage IP rules or encrypted backups.',
  },
];

export default function AppUsageInfoModal({ open, onClose }: AppUsageInfoModalProps) {
  const hydrated = useHydrated();

  useEffect(() => {
    if (!open) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') onClose();
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open || !hydrated) return null;

  return createPortal(
    <div
      className="modal-overlay"
      role="dialog"
      aria-modal="true"
      aria-labelledby="app-usage-guide-title"
      onClick={onClose}
      style={{ zIndex: 1200 }}
    >
      <div
        className="card modal-card"
        onClick={e => e.stopPropagation()}
        style={{
          width: 'min(880px, 95vw)',
          maxHeight: '88vh',
          display: 'flex',
          flexDirection: 'column',
          padding: 0,
          overflow: 'hidden',
          border: '1px solid rgba(45, 212, 191, 0.28)',
          boxShadow: '0 24px 60px rgba(0, 0, 0, 0.65)',
        }}
      >
        <div
          style={{
            padding: '1rem 1.25rem',
            borderBottom: '1px solid var(--border-subtle)',
            background: 'linear-gradient(135deg, rgba(20, 184, 166, 0.12) 0%, rgba(15, 23, 42, 0.92) 100%)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '0.75rem',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.7rem', minWidth: 0 }}>
            <span
              style={{
                width: 36,
                height: 36,
                borderRadius: 10,
                background: 'rgba(45, 212, 191, 0.16)',
                border: '1px solid rgba(45, 212, 191, 0.4)',
                color: 'var(--primary)',
                display: 'inline-flex',
                alignItems: 'center',
                justifyContent: 'center',
                flexShrink: 0,
              }}
            >
              <IconInfo size={19} />
            </span>
            <div style={{ minWidth: 0 }}>
              <h2
                id="app-usage-guide-title"
                style={{ margin: 0, fontSize: '1.05rem', fontWeight: 700, color: '#ffffff' }}
              >
                Infra Vault — Quick Step-by-Step Guide
              </h2>
              <p style={{ margin: '0.15rem 0 0', fontSize: '0.78rem', color: 'var(--on-surface-variant)' }}>
                Follow these 6 simple steps to organize secrets, share securely, and run zero-disk runtime injection.
              </p>
            </div>
          </div>
          <CloseButton onClick={onClose} label="Close usage guide" />
        </div>

        <div
          style={{
            padding: '1.1rem 1.25rem',
            overflowY: 'auto',
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(250px, 1fr))',
            gap: '0.8rem',
          }}
        >
          {GUIDE_STEPS.map(item => (
            <div
              key={item.step}
              className="surface-item"
              style={{
                padding: '0.9rem 0.95rem',
                display: 'flex',
                flexDirection: 'column',
                justifyContent: 'space-between',
                gap: '0.65rem',
                borderColor: 'var(--border-subtle)',
              }}
            >
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem' }}>
                  <span
                    style={{
                      width: 24,
                      height: 24,
                      borderRadius: '999px',
                      background: item.accentBg,
                      border: `1px solid ${item.accentBorder}`,
                      color: item.accent,
                      fontFamily: 'var(--font-mono)',
                      fontSize: '0.75rem',
                      fontWeight: 700,
                      display: 'inline-flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      flexShrink: 0,
                    }}
                  >
                    {item.step}
                  </span>
                  <div style={{ fontWeight: 650, fontSize: '0.88rem', color: '#ffffff' }}>
                    {item.emoji} {item.title}
                  </div>
                </div>
                <div
                  style={{
                    fontSize: '0.7rem',
                    fontFamily: 'var(--font-mono)',
                    color: item.accent,
                  }}
                >
                  {item.where}
                </div>
                <p style={{ margin: 0, fontSize: '0.78rem', lineHeight: 1.5, color: 'var(--on-surface-variant)' }}>
                  {item.summary}
                </p>
              </div>
              <div>
                <Link
                  href={item.href}
                  onClick={onClose}
                  className="vault-scope-btn accent"
                  style={{
                    fontSize: '0.73rem',
                    padding: '0.26rem 0.65rem',
                    textDecoration: 'none',
                    border: '1px solid rgba(45, 212, 191, 0.28)',
                  }}
                >
                  {item.cta} →
                </Link>
              </div>
            </div>
          ))}
        </div>

        <div
          style={{
            padding: '0.8rem 1.25rem',
            borderTop: '1px solid var(--border-subtle)',
            background: 'rgba(8, 13, 22, 0.72)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: '0.75rem',
          }}
        >
          <div style={{ fontSize: '0.75rem', color: 'var(--outline)' }}>
            💡 <strong>Tip:</strong> Press <kbd style={{ fontFamily: 'var(--font-mono)', padding: '1px 5px', borderRadius: 4, border: '1px solid var(--border-subtle)', background: 'var(--surface-container)' }}>Ctrl+K</kbd> / <kbd style={{ fontFamily: 'var(--font-mono)', padding: '1px 5px', borderRadius: 4, border: '1px solid var(--border-subtle)', background: 'var(--surface-container)' }}>Cmd+K</kbd> anytime to search pages, orgs, or credentials.
          </div>
          <button type="button" className="btn btn-primary" onClick={onClose} style={{ padding: '0.4rem 1rem', fontSize: '0.82rem' }}>
            Got It
          </button>
        </div>
      </div>
    </div>,
    document.body,
  );
}
