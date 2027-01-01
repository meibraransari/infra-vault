import Link from 'next/link';

export default function NotFound() {
  return (
    <main style={{ minHeight: '100vh', display: 'grid', placeItems: 'center', padding: '1.5rem' }}>
      <div className="card" style={{ maxWidth: 440, textAlign: 'center' }}>
        <h1 style={{ fontSize: '1.4rem', margin: '0 0 0.5rem' }}>Page not found</h1>
        <p style={{ color: 'var(--outline)', margin: '0 0 1.25rem', lineHeight: 1.6 }}>
          There is nothing at this address. Check the link, or start again from the dashboard.
        </p>
        <Link href="/dashboard" className="btn btn-primary">
          Go to the dashboard
        </Link>
      </div>
    </main>
  );
}
