'use client';

import { Suspense, useCallback, useEffect, useState, type ReactNode } from 'react';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { IconDashboard, IconGrid, IconList } from '@/components/kv-icons';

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
  const [viewMode, setViewModeState] = useState<ViewMode>(initial);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const saved = localStorage.getItem(storageKey);
    if (saved === 'card' || saved === 'row') {
      setViewModeState(saved);
    }
  }, [storageKey]);

  const setViewMode = useCallback(
    (next: ViewMode) => {
      setViewModeState(next);
      if (typeof window !== 'undefined') {
        localStorage.setItem(storageKey, next);
      }
    },
    [storageKey],
  );

  return [viewMode, setViewMode];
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
            <span>📊 {dashboardLabel}</span>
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
    </>
  );
}
