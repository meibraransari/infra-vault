'use client';

import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  IconCheck,
  IconChevronDown,
  IconChevronRight,
  IconFolder,
  IconFolderOpen,
  IconSearch,
} from '@/components/kv-icons';
import { useHydrated } from '@/lib/use-hydrated';
import { handleMenuKeys } from '@/lib/menu-keys';
import { useResetOnChange } from '@/lib/use-reset-on-change';

interface PickerTreeNode {
  name: string;
  path: string;
  children: PickerTreeNode[];
}

function buildPickerTree(paths: string[]): PickerTreeNode[] {
  const nodeMap = new Map<string, PickerTreeNode>();

  const ensureNode = (rawPath: string): PickerTreeNode => {
    const existing = nodeMap.get(rawPath);
    if (existing) return existing;

    const parts = rawPath.split('/');
    const name = parts[parts.length - 1];
    const node: PickerTreeNode = { name, path: rawPath, children: [] };
    nodeMap.set(rawPath, node);

    if (parts.length > 1) {
      const parent = ensureNode(parts.slice(0, -1).join('/'));
      if (!parent.children.some(c => c.path === node.path)) {
        parent.children.push(node);
      }
    }
    return node;
  };

  for (const raw of paths) {
    const clean = raw
      .trim()
      .replace(/\\/g, '/')
      .replace(/^\/+|\/+$/g, '')
      .replace(/\/+/g, '/');
    if (clean) ensureNode(clean);
  }

  const sortRecursive = (nodes: PickerTreeNode[]) => {
    nodes.sort((a, b) => a.name.localeCompare(b.name));
    for (const n of nodes) sortRecursive(n.children);
  };

  const roots = Array.from(nodeMap.values()).filter(n => !n.path.includes('/'));
  sortRecursive(roots);
  return roots;
}

/** Every parent folder of `path`, marked as expanded. */
function expandedAncestors(path: string): Record<string, boolean> {
  if (path === '__CUSTOM__') return {};
  const parts = path.split('/');
  return Object.fromEntries(parts.slice(1).map((_, i) => [parts.slice(0, i + 1).join('/'), true]));
}

export interface FolderTreePickerProps {
  id?: string;
  paths: string[];
  value: string;
  onChange: (path: string) => void;
  rootLabel?: string;
  allowRoot?: boolean;
  allowCustomOption?: boolean;
  customOptionLabel?: string;
  customSelected?: boolean;
  placeholder?: string;
  disabled?: boolean;
  counts?: Record<string, number>;
  emptyMessage?: string;
}

export default function FolderTreePicker({
  id,
  paths,
  value,
  onChange,
  rootLabel = '/ (Environment Root)',
  allowRoot = true,
  allowCustomOption = false,
  customOptionLabel = 'Custom / New folder path…',
  customSelected = false,
  placeholder = 'Select folder…',
  disabled = false,
  counts,
  emptyMessage = 'No folders created yet',
}: FolderTreePickerProps) {
  const hydrated = useHydrated();
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState('');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [coords, setCoords] = useState({ top: 0, left: 0, width: 260, maxHeight: 320 });

  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const listboxId = useId();

  const allNormalizedPaths = useMemo(() => {
    const set = new Set<string>();
    for (const p of paths) {
      const clean = p
        .trim()
        .replace(/\\/g, '/')
        .replace(/^\/+|\/+$/g, '')
        .replace(/\/+/g, '/');
      if (clean) set.add(clean);
    }
    if (value && value !== '__CUSTOM__') {
      const cleanVal = value
        .trim()
        .replace(/\\/g, '/')
        .replace(/^\/+|\/+$/g, '')
        .replace(/\/+/g, '/');
      if (cleanVal) set.add(cleanVal);
    }
    return Array.from(set).sort((a, b) => a.localeCompare(b));
  }, [paths, value]);

  const matchingPaths = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return allNormalizedPaths;
    return allNormalizedPaths.filter(p => p.toLowerCase().includes(q));
  }, [allNormalizedPaths, search]);

  const treeNodes = useMemo(() => buildPickerTree(matchingPaths), [matchingPaths]);

  function updatePosition() {
    const el = triggerRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const spaceBelow = window.innerHeight - rect.bottom - 12;
    const spaceAbove = rect.top - 12;
    const openUpward = spaceBelow < 220 && spaceAbove > spaceBelow;
    const maxHeight = Math.max(180, Math.min(340, openUpward ? spaceAbove : spaceBelow));
    const estimatedHeight = Math.min(320, maxHeight);
    const width = Math.max(rect.width, 250);
    const left = Math.min(rect.left, window.innerWidth - width - 12);
    const top = openUpward ? Math.max(12, rect.top - estimatedHeight - 6) : rect.bottom + 6;
    setCoords({ top, left: Math.max(12, left), width, maxHeight });
  }

  // Opening the menu reveals the selected folder; closing it clears the filter.
  useResetOnChange(open ? `open:${value}` : 'closed', () => {
    if (open) setExpanded(prev => ({ ...prev, ...expandedAncestors(value) }));
    else setSearch('');
  });

  useEffect(() => {
    if (!open) return;
    updatePosition();
    const onResizeOrScroll = () => updatePosition();
    const onMouseDown = (e: MouseEvent) => {
      const target = e.target as Node;
      if (triggerRef.current?.contains(target) || menuRef.current?.contains(target)) return;
      setOpen(false);
    };
    const onKeyDown = (e: KeyboardEvent) =>
      handleMenuKeys(e, menuRef.current, () => {
        setOpen(false);
        triggerRef.current?.focus();
      });
    window.addEventListener('resize', onResizeOrScroll);
    window.addEventListener('scroll', onResizeOrScroll, true);
    document.addEventListener('mousedown', onMouseDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('resize', onResizeOrScroll);
      window.removeEventListener('scroll', onResizeOrScroll, true);
      document.removeEventListener('mousedown', onMouseDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [open, value]);

  const isSearching = search.trim().length > 0;

  function renderNodes(nodes: PickerTreeNode[], depth = 0): React.ReactNode {
    return nodes.map(node => {
      const hasChildren = node.children.length > 0;
      const isExpanded = isSearching || Boolean(expanded[node.path]);
      const isSelected = !customSelected && value === node.path;
      const count = counts?.[node.path];

      return (
        <div key={node.path} style={{ display: 'flex', flexDirection: 'column', gap: '2px' }}>
          <div className={`vault-tree-row${isSelected ? ' is-active' : ''}`}>
            {hasChildren ? (
              <button
                type="button"
                className="vault-tree-chevron"
                title={isExpanded ? 'Collapse subfolders' : 'Expand subfolders'}
                onClick={e => {
                  e.stopPropagation();
                  setExpanded(prev => ({ ...prev, [node.path]: !isExpanded }));
                }}
              >
                {isExpanded ? <IconChevronDown size={13} /> : <IconChevronRight size={13} />}
              </button>
            ) : (
              <span className="vault-tree-leaf-guide" aria-hidden="true" />
            )}

            <button
              type="button"
              onClick={() => {
                onChange(node.path);
                setOpen(false);
                triggerRef.current?.focus();
              }}
              style={{
                flex: 1,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '0.45rem',
                textAlign: 'left',
                padding: '0.26rem 0.4rem 0.26rem 0.1rem',
                borderRadius: 'var(--radius-sm)',
                border: 'none',
                background: 'transparent',
                color: isSelected ? '#ffffff' : 'var(--on-surface)',
                fontSize: '0.82rem',
                fontFamily: 'var(--font-mono)',
                fontWeight: isSelected ? 600 : 500,
                cursor: 'pointer',
                minWidth: 0,
              }}
            >
              <span
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '0.45rem',
                  overflow: 'hidden',
                  minWidth: 0,
                }}
              >
                <span className="vault-folder-icon-wrap" style={{ width: 22, height: 22 }} aria-hidden="true">
                  {hasChildren && isExpanded ? <IconFolderOpen size={14} /> : <IconFolder size={14} />}
                </span>
                <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {node.name}
                </span>
              </span>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', flexShrink: 0 }}>
                {typeof count === 'number' && count > 0 && (
                  <span className="vault-count-pill">{count}</span>
                )}
                {isSelected && <IconCheck size={14} style={{ color: 'var(--primary)' }} />}
              </span>
            </button>
          </div>
          {hasChildren && isExpanded && (
            <div className="vault-tree-branch" data-depth={depth + 1}>
              {renderNodes(node.children, depth + 1)}
            </div>
          )}
        </div>
      );
    });
  }

  const triggerText = customSelected
    ? customOptionLabel
    : value
      ? value.split('/').join(' / ')
      : allowRoot
        ? rootLabel
        : placeholder;

  return (
    <>
      <button
        ref={triggerRef}
        id={id}
        type="button"
        role="combobox"
        aria-expanded={open}
        aria-controls={listboxId}
        disabled={disabled}
        onClick={() => !disabled && setOpen(prev => !prev)}
        onKeyDown={e => {
          if (open || e.key !== 'ArrowDown') return;
          e.preventDefault();
          setOpen(true);
        }}
        className={`smooth-select-trigger${open ? ' is-open' : ''}`}
        style={{ gap: '0.55rem' }}
      >
        <span
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: '0.5rem',
            flex: 1,
            minWidth: 0,
            overflow: 'hidden',
          }}
        >
          <span
            className="vault-folder-icon-wrap"
            style={{
              width: 22,
              height: 22,
              ...(value && !customSelected
                ? { background: 'rgba(45, 212, 191, 0.14)', borderColor: 'rgba(45, 212, 191, 0.36)', color: 'var(--primary)' }
                : {}),
            }}
            aria-hidden="true"
          >
            {value && !customSelected ? <IconFolderOpen size={14} /> : <IconFolder size={14} />}
          </span>
          <span
            style={{
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              whiteSpace: 'nowrap',
              fontFamily: value && !customSelected ? 'var(--font-mono)' : undefined,
              fontSize: '0.84rem',
              color: !value && !allowRoot && !customSelected ? 'var(--outline)' : 'var(--on-surface)',
            }}
          >
            {triggerText}
          </span>
        </span>
        <span className={`smooth-select-chevron${open ? ' is-open' : ''}`} aria-hidden="true">
          <IconChevronDown size={14} />
        </span>
      </button>

      {hydrated &&
        open &&
        createPortal(
          <div
            ref={menuRef}
            id={listboxId}
            className="smooth-select-menu"
            role="listbox"
            style={{
              top: coords.top,
              left: coords.left,
              width: coords.width,
              maxHeight: coords.maxHeight,
              zIndex: 1300,
              padding: '0.45rem',
              display: 'flex',
              flexDirection: 'column',
              gap: '0.4rem',
            }}
          >
            <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
              <span style={{ position: 'absolute', left: 9, color: 'var(--outline)', pointerEvents: 'none', display: 'inline-flex' }}>
                <IconSearch size={13} />
              </span>
              <input
                type="text"
                className="form-input"
                autoFocus
                placeholder="Filter folders…"
                value={search}
                onChange={e => setSearch(e.target.value)}
                style={{ paddingLeft: 28, height: 32, fontSize: '0.78rem', width: '100%' }}
              />
            </div>

            <div
              className="vault-tree-container"
              style={{
                maxHeight: Math.max(120, coords.maxHeight - 62),
                padding: '0.35rem 0.4rem',
                border: '1px solid rgba(148, 163, 184, 0.12)',
              }}
            >
              {allowRoot && (
                <div className={`vault-tree-row${!customSelected && value === '' ? ' is-active' : ''}`}>
                  <span className="vault-tree-leaf-guide" aria-hidden="true" />
                  <button
                    type="button"
                    onClick={() => {
                      onChange('');
                      setOpen(false);
                      triggerRef.current?.focus();
                    }}
                    style={{
                      flex: 1,
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: '0.45rem',
                      textAlign: 'left',
                      padding: '0.26rem 0.4rem 0.26rem 0.1rem',
                      borderRadius: 'var(--radius-sm)',
                      border: 'none',
                      background: 'transparent',
                      color: !customSelected && value === '' ? '#ffffff' : 'var(--on-surface)',
                      fontSize: '0.82rem',
                      fontWeight: !customSelected && value === '' ? 600 : 500,
                      cursor: 'pointer',
                      minWidth: 0,
                    }}
                  >
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.45rem', overflow: 'hidden' }}>
                      <span className="vault-folder-icon-wrap" style={{ width: 22, height: 22 }} aria-hidden="true">
                        <IconFolderOpen size={14} />
                      </span>
                      <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{rootLabel}</span>
                    </span>
                    {!customSelected && value === '' && <IconCheck size={14} style={{ color: 'var(--primary)', flexShrink: 0 }} />}
                  </button>
                </div>
              )}

              {treeNodes.length > 0 ? (
                renderNodes(treeNodes, 0)
              ) : (
                <div style={{ padding: '0.6rem 0.5rem', fontSize: '0.78rem', color: 'var(--outline)', textAlign: 'center' }}>
                  {isSearching ? `No folders matching "${search.trim()}"` : emptyMessage}
                </div>
              )}

              {allowCustomOption && (
                <div
                  className={`vault-tree-row${customSelected ? ' is-active' : ''}`}
                  style={{ marginTop: 4, borderTop: '1px solid var(--border-subtle)', paddingTop: 5 }}
                >
                  <span className="vault-tree-leaf-guide" aria-hidden="true" />
                  <button
                    type="button"
                    onClick={() => {
                      onChange('__CUSTOM__');
                      setOpen(false);
                      triggerRef.current?.focus();
                    }}
                    style={{
                      flex: 1,
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: '0.45rem',
                      textAlign: 'left',
                      padding: '0.26rem 0.4rem 0.26rem 0.1rem',
                      borderRadius: 'var(--radius-sm)',
                      border: 'none',
                      background: 'transparent',
                      color: customSelected ? '#ffffff' : 'var(--primary)',
                      fontSize: '0.8rem',
                      fontWeight: 500,
                      cursor: 'pointer',
                    }}
                  >
                    <span>✍️ {customOptionLabel}</span>
                    {customSelected && <IconCheck size={14} style={{ color: 'var(--primary)', flexShrink: 0 }} />}
                  </button>
                </div>
              )}
            </div>
          </div>,
          document.body,
        )}
    </>
  );
}
