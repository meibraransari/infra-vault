import Link from 'next/link';
import { IconGitHub, IconShield } from '@/components/kv-icons';

export default function DocumentationPage() {
  return (
    <div className="min-h-screen font-body" style={{ background: 'var(--surface-base)', color: 'var(--on-surface)' }}>
      <header className="sticky top-0 z-50 border-b border-[var(--border-subtle)] bg-[rgba(7,16,25,0.9)] backdrop-blur-md">
        <div className="mx-auto flex h-14 max-w-6xl items-center justify-between gap-4 px-6">
          <Link href="/" className="flex items-center gap-3 font-headline text-sm font-semibold">
            <span
              className="grid h-8 w-8 place-items-center rounded-md border border-[rgba(45,212,191,0.3)] text-[var(--primary)]"
              style={{ background: 'var(--surface-container)' }}
            >
              <IconShield size={16} />
            </span>
            Infra Vault
          </Link>
          <nav className="flex items-center gap-4 text-sm text-[var(--on-surface-variant)]">
            <Link href="/" className="hover:text-[var(--on-surface)]">
              Sign In
            </Link>
            <span className="text-[var(--on-surface)]">Documentation</span>
            <Link href="/workspace" className="rounded-md border border-[rgba(45,212,191,0.35)] bg-[var(--primary-container)] px-4 py-2 text-[var(--on-primary-container)] hover:brightness-110">
              Console
            </Link>
            <a
              href="https://github.com/meibraransari/infra-vault"
              target="_blank"
              rel="noopener noreferrer"
              title="Infra Vault on GitHub"
              aria-label="Infra Vault on GitHub"
              className="icon-btn"
              style={{ border: '1px solid var(--border-subtle)', color: 'var(--on-surface)' }}
            >
              <IconGitHub size={16} />
            </a>
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-6 py-12">
        <article
          className="rounded-lg border border-[var(--border-subtle)] p-8 lg:p-10"
          style={{ background: 'var(--surface-container)' }}
        >
          <p className="kv-kicker mb-3">Documentation</p>
          <h1 className="font-headline text-3xl font-semibold tracking-tight">Infra Vault Architecture &amp; API</h1>
          <p className="mt-4 text-[var(--on-surface-variant)] leading-relaxed">
            Infra Vault organizes infrastructure credentials across Organizations, Projects, Environments, and nested Server Folders with AES-256-GCM
            envelope encryption, micro-level time-bound credential sharing, and HMAC-chained audit logging.
          </p>

          <h2 className="font-headline mt-8 text-xl font-semibold">Hierarchy Model</h2>
          <pre className="terminal mt-4 text-xs leading-relaxed">
{`Organization A
├── Project A
│   ├── Development  -> server-9/db/DATABASE_URL, API_KEY, AUTH_SECRET
│   ├── Quality      -> QA_DATABASE_URL, QA_API_KEY
│   ├── Staging      -> STAGING_DATABASE_URL, STAGING_API_KEY
│   └── Production   -> server-9/db/readonly-user (Shared with expiry)
└── Project B
    ├── Development  -> NEXT_PUBLIC_API_URL
    └── Production   -> NEXT_PUBLIC_API_URL`}
          </pre>

          <h2 className="font-headline mt-8 text-xl font-semibold">Runtime Secret Retrieval</h2>
          <div className="terminal mt-4 text-xs">
            <div><span className="comment"># Fetch decrypted secret at runtime with a Machine Passport</span></div>
            <div><span className="keyword">GET</span> /api/v1/projects/&lt;projectId&gt;/environments/production/secrets/DATABASE_URL/value</div>
            <div>Header: X-Passport-Token: bv_...</div>
          </div>
        </article>
      </main>
    </div>
  );
}
