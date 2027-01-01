'use client';

import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { IconCheck, IconChevronDown, IconPlus, IconSearch, IconX } from '@/components/kv-icons';
import { handleMenuKeys } from '@/lib/menu-keys';
import { useResetOnChange } from '@/lib/use-reset-on-change';

export interface SmoothMultiSelectOption {
  value: string;
  label: string;
  description?: string;
  group?: string;
  disabled?: boolean;
}

export interface SmoothMultiSelectQuickAction {
  label: string;
  values: string[];
}

interface SmoothMultiSelectProps {
  id?: string;
  ariaLabel?: string;
  values: string[];
  options: SmoothMultiSelectOption[];
  onChange: (values: string[]) => void;
  placeholder?: string;
  searchPlaceholder?: string;
  disabled?: boolean;
  quickActions?: SmoothMultiSelectQuickAction[];
  customOptionValidator?: (query: string) => SmoothMultiSelectOption | null;
  /** What the options are, in the singular */
  noun?: string;
  className?: string;
  style?: React.CSSProperties;
}

export default function SmoothMultiSelect({
  id,
  ariaLabel,
  values,
  options,
  onChange,
  placeholder = 'Select options…',
  searchPlaceholder = 'Filter options…',
  disabled = false,
  quickActions,
  customOptionValidator,
  noun = 'scope',
  className = '',
  style,
}: SmoothMultiSelectProps) {
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState('');
  const [coords, setCoords] = useState<{ top: number; left: number; width: number; maxHeight: number } | null>(null);
  const triggerRef = useRef<HTMLDivElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const listboxId = useId();

  const optionMap = useMemo(() => {
    const map = new Map<string, SmoothMultiSelectOption>();
    for (const opt of options) map.set(opt.value, opt);
    return map;
  }, [options]);

  const trimmedSearch = search.trim();

  const filteredOptions = useMemo(() => {
    const q = trimmedSearch.toLowerCase();
    if (!q) return options;
    return options.filter(
      o =>
        o.value.toLowerCase().includes(q) ||
        o.label.toLowerCase().includes(q) ||
        (o.description && o.description.toLowerCase().includes(q)) ||
        (o.group && o.group.toLowerCase().includes(q)),
    );
  }, [options, trimmedSearch]);

  const customCandidate = useMemo(() => {
    if (!customOptionValidator || !trimmedSearch) return null;
    const candidate = customOptionValidator(trimmedSearch);
    if (!candidate) return null;
    if (optionMap.has(candidate.value) || values.includes(candidate.value)) return null;
    return candidate;
  }, [customOptionValidator, trimmedSearch, optionMap, values]);

  const groupedSections = useMemo(() => {
    const groups: Array<{ group: string | null; items: SmoothMultiSelectOption[] }> = [];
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

  function updatePosition() {
    const el = triggerRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const spaceBelow = window.innerHeight - rect.bottom - 12;
    const spaceAbove = rect.top - 12;
    const desiredHeight = 360;
    const openUpward = spaceBelow < 230 && spaceAbove > spaceBelow;
    const maxHeight = Math.max(180, Math.min(desiredHeight, openUpward ? spaceAbove : spaceBelow));
    const width = Math.max(rect.width, 280);
    const left = Math.min(rect.left, window.innerWidth - width - 12);
    const top = openUpward ? Math.max(12, rect.top - maxHeight - 6) : rect.bottom + 6;
    setCoords({ top, left: Math.max(12, left), width, maxHeight });
  }

  useResetOnChange(open, () => setSearch(''));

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
  }, [open, options.length, values.length]);

  function toggleValue(val: string) {
    if (values.includes(val)) {
      onChange(values.filter(v => v !== val));
    } else {
      onChange([...values, val]);
    }
  }

  return (
    <>
      <div
        ref={triggerRef}
        id={id}
        role="combobox"
        tabIndex={disabled ? -1 : 0}
        aria-expanded={open}
        aria-controls={listboxId}
        aria-disabled={disabled}
        aria-label={ariaLabel}
        onClick={() => !disabled && setOpen(prev => !prev)}
        onKeyDown={e => {
          // The buttons that remove a chosen value have these keys for themselves
          if (disabled || e.target !== e.currentTarget) return;
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            setOpen(prev => !prev);
          } else if (e.key === 'ArrowDown' && !open) {
            e.preventDefault();
            setOpen(true);
          }
        }}
        className={`smooth-select-trigger smooth-multi-trigger ${open ? 'is-open' : ''} ${disabled ? 'is-disabled' : ''} ${className}`}
        style={style}
      >
        <div className="smooth-multi-values">
          {values.length === 0 ? (
            <span style={{ color: 'var(--outline)', fontSize: '0.82rem' }}>{placeholder}</span>
          ) : (
            values.map(val => {
              const opt = optionMap.get(val);
              return (
                <span key={val} className="smooth-multi-chip" title={opt?.description || val}>
                  <span>{opt ? opt.label : val}</span>
                  {!disabled && (
                    <button
                      type="button"
                      className="smooth-multi-chip-remove"
                      aria-label={`Remove ${val}`}
                      onClick={e => {
                        e.stopPropagation();
                        onChange(values.filter(v => v !== val));
                      }}
                    >
                      <IconX size={11} />
                    </button>
                  )}
                </span>
              );
            })
          )}
        </div>
        <span className={`smooth-select-chevron ${open ? 'is-open' : ''}`} aria-hidden>
          <IconChevronDown size={14} />
        </span>
      </div>

      {open &&
        coords &&
        typeof document !== 'undefined' &&
        createPortal(
          <div
            ref={menuRef}
            id={listboxId}
            className="smooth-select-menu"
            role="listbox"
            aria-multiselectable="true"
            style={{
              top: coords.top,
              left: coords.left,
              width: coords.width,
              maxHeight: coords.maxHeight,
            }}
          >
            <div className="smooth-select-search">
              <IconSearch size={13} style={{ color: 'var(--outline)', flexShrink: 0 }} />
              <input
                type="text"
                value={search}
                onChange={e => setSearch(e.target.value)}
                placeholder={searchPlaceholder}
                autoFocus
              />
            </div>

            {quickActions && quickActions.length > 0 && (
              <div className="smooth-multi-quickbar">
                {quickActions.map(action => (
                  <button
                    key={action.label}
                    type="button"
                    className="calendar-preset-btn"
                    onClick={() => onChange(action.values)}
                  >
                    {action.label}
                  </button>
                ))}
                {values.length > 0 && (
                  <button
                    type="button"
                    className="calendar-preset-btn"
                    style={{ marginLeft: 'auto', color: '#fda4af' }}
                    onClick={() => onChange([])}
                  >
                    Clear ({values.length})
                  </button>
                )}
              </div>
            )}

            <div className="smooth-select-list">
              {customCandidate && (
                <button
                  type="button"
                  className="smooth-select-option"
                  style={{ borderBottom: '1px solid var(--border-subtle)', marginBottom: 4 }}
                  onClick={() => {
                    toggleValue(customCandidate.value);
                    setSearch('');
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', color: 'var(--primary)' }}>
                    <IconPlus size={14} />
                    <div>
                      <div className="smooth-select-opt-title">Add custom scope &ldquo;{customCandidate.label}&rdquo;</div>
                      {customCandidate.description && (
                        <div className="smooth-select-opt-desc">{customCandidate.description}</div>
                      )}
                    </div>
                  </div>
                </button>
              )}

              {filteredOptions.length === 0 && !customCandidate ? (
                <div className="smooth-select-empty">No matching {noun}s</div>
              ) : (
                groupedSections.map((sec, sIdx) => (
                  <div key={sec.group ?? `grp-${sIdx}`}>
                    {sec.group && <div className="smooth-select-group">{sec.group}</div>}
                    {sec.items.map(opt => {
                      const active = values.includes(opt.value);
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
                            toggleValue(opt.value);
                          }}
                        >
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', minWidth: 0, textAlign: 'left' }}>
                            <span className={`smooth-multi-checkbox ${active ? 'is-checked' : ''}`} aria-hidden>
                              {active && <IconCheck size={11} />}
                            </span>
                            <div style={{ minWidth: 0 }}>
                              <div className="smooth-select-opt-title">{opt.label}</div>
                              {opt.description && (
                                <div className="smooth-select-opt-desc">{opt.description}</div>
                              )}
                            </div>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                ))
              )}
            </div>

            <div className="smooth-multi-footer">
              <span style={{ fontSize: '0.72rem', color: 'var(--outline)', fontFamily: 'var(--font-mono)' }}>
                {values.length} {noun}{values.length === 1 ? '' : 's'} selected
              </span>
              <button
                type="button"
                className="btn btn-primary"
                style={{ fontSize: '0.74rem', padding: '0.26rem 0.72rem', minHeight: 28 }}
                onClick={() => {
                  setOpen(false);
                  triggerRef.current?.focus();
                }}
              >
                Done
              </button>
            </div>
          </div>,
          document.body,
        )}
    </>
  );
}
