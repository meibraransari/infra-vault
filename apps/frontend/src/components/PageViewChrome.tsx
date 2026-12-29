'use client';

import { Suspense, useCallback, useEffect, useState, type ReactNode } from 'react';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { IconDashboard, IconGrid, IconList } from '@/components/kv-icons';
import { useAuth } from '@/lib/auth-context';
import { useStoredValue } from '@/lib/use-stored-value';

export type PageMode = 'dashboard' | 'workspace';
export type ViewMode = 'card' | 'row';

function SearchParamTabListener({ onTabChange }: { onTabChange: (mode: PageMode) => void }) {
  const searchParams = useSearchParams();
  const tab = searchParams?.get('tab');

  useEffect(() => {
    onTabChange(tab === 'dashboard' ? 'dashboard' : 'workspace');
  }, [tab, onTabChange]);

  return null;
}

export function usePageModeTab(defaultMode: PageMode = 'workspace') {
  const router = useRouter();
  const pathname = usePathname();
  const [mode, setMode] = useState<PageMode>(defaultMode);

  const handleDetected = useCallback((detected: PageMode) => {
    setMode(detected);
  }, []);

  const switchMode = useCallback(
    (next: PageMode) => {
      setMode(next);
      const target = next === 'dashboard' ? `${pathname}?tab=dashboard` : pathname;
      router.replace(target, { scroll: false });
    },
    [pathname, router],
  );

  return {
    mode,
    setMode: switchMode,
    observer: (
      <Suspense fallback={null}>
        <SearchParamTabListener onTabChange={handleDetected} />
      </Suspense>
    ),
  };
}

export function useViewMode(storageKey: string, initial: ViewMode = 'card'): [ViewMode, (m: ViewMode) => void] {
  const [saved, save] = useStoredValue(storageKey);
  return [saved === 'card' || saved === 'row' ? saved : initial, save];
}

export function ViewModeToggle({
  value,
  onChange,
}: {
  value: ViewMode;
  onChange: (next: ViewMode) => void;
}) {
  return (
    <div className="view-mode-toggle" role="group" aria-label="Layout view switcher">
      <button
        type="button"
        className={`view-mode-btn ${value === 'card' ? 'active' : ''}`}
        onClick={() => onChange('card')}
        title="Card Grid View"
      >
        <IconGrid size={14} />
        <span>Card View</span>
      </button>
      <button
        type="button"
        className={`view-mode-btn ${value === 'row' ? 'active' : ''}`}
        onClick={() => onChange('row')}
        title="Compact Row View"
      >
        <IconList size={14} />
        <span>Row View</span>
      </button>
    </div>
  );
}

interface PageModeTabsProps {
  mode: PageMode;
  onChange: (next: PageMode) => void;
  observer?: ReactNode;
  primaryLabel: string;
  primaryIcon?: ReactNode;
  dashboardLabel?: string;
  rightSlot?: ReactNode;
}

/** Without read_audit the server sends no audit figures: say so instead of showing charts full of zeros. */
export function AuditHiddenNotice() {
  const { user, hasPermission } = useAuth();
  if (!user || hasPermission('read_audit')) return null;
  return (
    <p style={{ margin: '0 0 var(--space-md)', fontSize: '0.8rem', color: 'var(--outline)' }}>
      🔒 Activity figures stay at zero: your role does not include the <code>read_audit</code> permission.
    </p>
  );
}

export function PageModeTabs({
  mode,
  onChange,
  observer,
  primaryLabel,
  primaryIcon,
  dashboardLabel = 'Dashboard',
  rightSlot,
}: PageModeTabsProps) {
  return (
    <>
      {observer}
      <div className="page-mode-bar">
        <div className="page-mode-tabs" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'dashboard'}
            className={`page-mode-tab ${mode === 'dashboard' ? 'active' : ''}`}
            onClick={() => onChange('dashboard')}
          >
            <IconDashboard size={15} />
            <span>{dashboardLabel}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'workspace'}
            className={`page-mode-tab ${mode === 'workspace' ? 'active' : ''}`}
            onClick={() => onChange('workspace')}
          >
            {primaryIcon}
            <span>{primaryLabel}</span>
          </button>
        </div>
        {rightSlot && <div className="page-mode-right">{rightSlot}</div>}
      </div>
      {mode === 'dashboard' && <AuditHiddenNotice />}
    </>
  );
}
