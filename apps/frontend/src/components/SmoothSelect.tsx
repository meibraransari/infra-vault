'use client';

import { useEffect, useEffectEvent, useId, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { IconCheck, IconChevronDown, IconSearch } from '@/components/kv-icons';
import { handleMenuKeys } from '@/lib/menu-keys';
import { useResetOnChange } from '@/lib/use-reset-on-change';

export interface SmoothSelectOption {
  value: string;
  label: string;
  description?: string;
  icon?: React.ReactNode;
  group?: string;
  disabled?: boolean;
}

interface SmoothSelectProps {
  id?: string;
  ariaLabel?: string;
  value: string;
  options: SmoothSelectOption[];
  onChange: (value: string) => void;
  placeholder?: string;
  disabled?: boolean;
  searchable?: boolean;
  searchPlaceholder?: string;
  onSearchChange?: (query: string) => void;
  allowCustomValue?: boolean;
  customValueLabel?: (query: string) => string;
  /** Offer what was typed only if it can be a value; until then `customValueHint` says what is expected */
  isCustomValue?: (query: string) => boolean;
  customValueHint?: string;
  minWidth?: number | string;
  compact?: boolean;
  className?: string;
  style?: React.CSSProperties;
}

export default function SmoothSelect({
  id,
  ariaLabel,
  value,
  options,
  onChange,
  placeholder = 'Select…',
  disabled = false,
  searchable,
  searchPlaceholder = 'Filter options…',
  onSearchChange,
  allowCustomValue = false,
  customValueLabel,
  isCustomValue,
  customValueHint,
  compact = false,
  className = '',
  style,
}: SmoothSelectProps) {
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState('');
  const [coords, setCoords] = useState<{ top: number; left: number; width: number; maxHeight: number } | null>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const listboxId = useId();

  const selected = useMemo(() => {
    const match = options.find(o => o.value === value);
    if (match) return match;
    if (allowCustomValue && value.trim()) {
      return { value, label: value };
    }
    return null;
  }, [options, value, allowCustomValue]);

  const showSearch = searchable ?? options.length > 9;

  const filteredOptions = useMemo(() => {
    const raw = search.trim();
    const q = raw.toLowerCase();
    const base = !q
      ? options
      : options.filter(
          o =>
            o.value.toLowerCase().includes(q) ||
            o.label.toLowerCase().includes(q) ||
            (o.description && o.description.toLowerCase().includes(q)) ||
            (o.group && o.group.toLowerCase().includes(q)),
        );
    const isNew = allowCustomValue && raw && !options.some(o => o.value.toLowerCase() === q);
    if (isNew && (isCustomValue?.(raw) ?? true)) {
      return [
        ...base,
        {
          value: raw,
          label: customValueLabel ? customValueLabel(raw) : `➕ Use "${raw}"`,
          description: 'Use this email address',
          group: 'Custom / New Email',
        },
      ];
    }
    return base;
  }, [options, search, allowCustomValue, customValueLabel, isCustomValue]);

  const groupedSections = useMemo(() => {
    const groups: Array<{ group: string | null; items: SmoothSelectOption[] }> = [];
    for (const item of filteredOptions) {
      const grp = item.group || null;
      const last = groups[groups.length - 1];
      if (last && last.group === grp) {
        last.items.push(item);
      } else {
        groups.push({ group: grp, items: [item] });
      }
    }
    return groups;
  }, [filteredOptions]);

  const updatePosition = useEffectEvent(() => {
    const el = triggerRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const spaceBelow = window.innerHeight - rect.bottom - 12;
    const spaceAbove = rect.top - 12;
    const desiredHeight = Math.min(320, Math.max(180, options.length * 36 + (showSearch ? 52 : 16)));
    const openUpward = spaceBelow < 210 && spaceAbove > spaceBelow;
    const maxHeight = Math.max(150, Math.min(340, openUpward ? spaceAbove : spaceBelow));
    const estimatedActualHeight = Math.min(desiredHeight, maxHeight);
    const width = Math.min(window.innerWidth - 24, Math.max(rect.width, 220));
    const left = Math.min(rect.left, window.innerWidth - width - 12);
    const top = openUpward ? Math.max(12, rect.top - estimatedActualHeight - 6) : rect.bottom + 6;
    setCoords({ top, left: Math.max(12, left), width, maxHeight });
  });

  const clearParentSearch = useEffectEvent(() => onSearchChange?.(''));

  useResetOnChange(open, () => setSearch(''));

  useEffect(() => {
    if (!open) {
      clearParentSearch();
      return;
    }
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
  }, [open, options.length]);

  return (
    <>
      <button
        ref={triggerRef}
        id={id}
        type="button"
        role="combobox"
        aria-expanded={open}
        aria-controls={listboxId}
        aria-label={ariaLabel}
        disabled={disabled}
        onClick={() => !disabled && setOpen(prev => !prev)}
        onKeyDown={e => {
          if (open || e.key !== 'ArrowDown') return;
          e.preventDefault();
          setOpen(true);
        }}
        className={`smooth-select-trigger ${compact ? 'is-compact' : ''} ${open ? 'is-open' : ''} ${className}`}
        style={style}
      >
        <span className="smooth-select-label">
          {selected ? (
            selected.icon ? (
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.5rem', minWidth: 0, maxWidth: '100%' }}>
                {selected.icon}
                <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{selected.label}</span>
              </span>
            ) : (
              selected.label
            )
          ) : (
            <span style={{ color: 'var(--outline)' }}>{placeholder}</span>
          )}
        </span>
        <span className={`smooth-select-chevron ${open ? 'is-open' : ''}`} aria-hidden>
          <IconChevronDown size={14} />
        </span>
      </button>

      {open &&
        coords &&
        typeof document !== 'undefined' &&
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
            }}
          >
            {showSearch && (
              <div className="smooth-select-search">
                <IconSearch size={13} style={{ color: 'var(--outline)', flexShrink: 0 }} />
                <input
                  type="text"
                  value={search}
                  onChange={e => {
                    const nextVal = e.target.value;
                    setSearch(nextVal);
                    onSearchChange?.(nextVal);
                  }}
                  placeholder={searchPlaceholder}
                  autoFocus
                />
              </div>
            )}
            <div className="smooth-select-list">
              {filteredOptions.length === 0 ? (
                <div className="smooth-select-empty">
                  {allowCustomValue && customValueHint ? customValueHint : 'No matching options'}
                </div>
              ) : (
                groupedSections.map((sec, sIdx) => (
                  <div key={sec.group ?? `grp-${sIdx}`}>
                    {sec.group && <div className="smooth-select-group">{sec.group}</div>}
                    {sec.items.map(opt => {
                      const active = opt.value === value;
                      return (
                        <button
                          key={opt.value}
                          type="button"
                          role="option"
                          aria-selected={active}
                          disabled={opt.disabled}
                          className={`smooth-select-option ${active ? 'is-selected' : ''}`}
                          onClick={() => {
                            if (opt.disabled) return;
                            onChange(opt.value);
                            setOpen(false);
                            triggerRef.current?.focus();
                          }}
                        >
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', minWidth: 0, textAlign: 'left' }}>
                            {opt.icon}
                            <div style={{ minWidth: 0 }}>
                              <div className="smooth-select-opt-title">{opt.label}</div>
                              {opt.description && (
                                <div className="smooth-select-opt-desc">{opt.description}</div>
                              )}
                            </div>
                          </div>
                          {active && (
                            <span style={{ color: 'var(--primary)', flexShrink: 0, display: 'inline-flex' }}>
                              <IconCheck size={14} />
                            </span>
                          )}
                        </button>
                      );
                    })}
                  </div>
                ))
              )}
            </div>
          </div>,
          document.body,
        )}
    </>
  );
}
