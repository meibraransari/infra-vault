'use client';

import { useEffect, useEffectEvent, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { IconCalendar, IconChevronLeft, IconChevronRight, IconX } from '@/components/kv-icons';
import { handleMenuKeys } from '@/lib/menu-keys';
import { useResetOnChange } from '@/lib/use-reset-on-change';

interface CalendarPickerProps {
  id?: string;
  mode?: 'date' | 'datetime';
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  allowClear?: boolean;
  minNow?: boolean;
  style?: React.CSSProperties;
}

const MONTH_NAMES = [
  'January', 'February', 'March', 'April', 'May', 'June',
  'July', 'August', 'September', 'October', 'November', 'December',
];
const WEEKDAYS = ['Su', 'Mo', 'Tu', 'We', 'Th', 'Fr', 'Sa'];

function pad2(n: number) {
  return String(n).padStart(2, '0');
}

function parseValue(value: string): { year: number; month: number; day: number; hour: number; minute: number } | null {
  if (!value) return null;
  const datePart = value.split('T')[0];
  const timePart = value.split('T')[1] || '00:00';
  const [y, m, d] = datePart.split('-').map(Number);
  const [hh, mm] = timePart.split(':').map(Number);
  if (!y || !m || !d) return null;
  return {
    year: y,
    month: m - 1,
    day: d,
    hour: Number.isFinite(hh) ? hh : 0,
    minute: Number.isFinite(mm) ? mm : 0,
  };
}

function formatOut(year: number, monthZero: number, day: number, hour: number, minute: number, mode: 'date' | 'datetime') {
  const base = `${year}-${pad2(monthZero + 1)}-${pad2(day)}`;
  return mode === 'datetime' ? `${base}T${pad2(hour)}:${pad2(minute)}` : base;
}

function hoursFromNow(hours: number): Date {
  return new Date(Date.now() + hours * 3600 * 1000);
}

export default function CalendarPicker({
  id,
  mode = 'date',
  value,
  onChange,
  placeholder,
  allowClear = true,
  minNow = false,
  style,
}: CalendarPickerProps) {
  const parsed = useMemo(() => parseValue(value), [value]);
  const now = new Date();
  const [open, setOpen] = useState(false);
  const [viewYear, setViewYear] = useState(parsed?.year ?? now.getFullYear());
  const [viewMonth, setViewMonth] = useState(parsed?.month ?? now.getMonth());
  const [coords, setCoords] = useState<{ top: number; left: number } | null>(null);
  const triggerRef = useRef<HTMLDivElement>(null);
  const popRef = useRef<HTMLDivElement>(null);

  // Show the month of the picked date whenever that month changes.
  useResetOnChange(parsed && `${parsed.year}-${parsed.month}`, () => {
    if (!parsed) return;
    setViewYear(parsed.year);
    setViewMonth(parsed.month);
  });

  const updatePosition = useEffectEvent(() => {
    const el = triggerRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const popWidth = 304;
    const popHeight = mode === 'datetime' ? 395 : 320;
    const spaceBelow = window.innerHeight - rect.bottom - 12;
    const openUp = spaceBelow < popHeight && rect.top > popHeight;
    const top = openUp ? Math.max(12, rect.top - popHeight - 6) : rect.bottom + 6;
    const left = Math.max(12, Math.min(rect.left, window.innerWidth - popWidth - 12));
    setCoords({ top, left });
  });

  function close() {
    setOpen(false);
    triggerRef.current?.querySelector('button')?.focus();
  }

  const handleKeys = useEffectEvent((e: KeyboardEvent) => handleMenuKeys(e, popRef.current, close, WEEKDAYS.length));

  useEffect(() => {
    if (!open) return;
    updatePosition();
    const onResizeOrScroll = () => updatePosition();
    const onMouseDown = (e: MouseEvent) => {
      const target = e.target as Node;
      if (triggerRef.current?.contains(target) || popRef.current?.contains(target)) return;
      setOpen(false);
    };
    const onKeyDown = (e: KeyboardEvent) => handleKeys(e);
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
  }, [open, mode]);

  const calendarCells = useMemo(() => {
    const firstDay = new Date(viewYear, viewMonth, 1).getDay();
    const daysInMonth = new Date(viewYear, viewMonth + 1, 0).getDate();
    const prevMonthDays = new Date(viewYear, viewMonth, 0).getDate();
    const cells: Array<{ year: number; month: number; day: number; outside: boolean }> = [];

    for (let i = firstDay - 1; i >= 0; i--) {
      const m = viewMonth === 0 ? 11 : viewMonth - 1;
      const y = viewMonth === 0 ? viewYear - 1 : viewYear;
      cells.push({ year: y, month: m, day: prevMonthDays - i, outside: true });
    }
    for (let d = 1; d <= daysInMonth; d++) {
      cells.push({ year: viewYear, month: viewMonth, day: d, outside: false });
    }
    while (cells.length < 42) {
      const nextDay = cells.length - (firstDay + daysInMonth) + 1;
      const m = viewMonth === 11 ? 0 : viewMonth + 1;
      const y = viewMonth === 11 ? viewYear + 1 : viewYear;
      cells.push({ year: y, month: m, day: nextDay, outside: true });
    }
    return cells;
  }, [viewYear, viewMonth]);

  const displayLabel = useMemo(() => {
    if (!parsed) return '';
    const d = new Date(parsed.year, parsed.month, parsed.day, parsed.hour, parsed.minute);
    const dateTxt = d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
    if (mode === 'date') return dateTxt;
    return `${dateTxt} · ${pad2(parsed.hour)}:${pad2(parsed.minute)}`;
  }, [parsed, mode]);

  function stepMonth(delta: number) {
    let nextMonth = viewMonth + delta;
    let nextYear = viewYear;
    if (nextMonth < 0) {
      nextMonth = 11;
      nextYear -= 1;
    } else if (nextMonth > 11) {
      nextMonth = 0;
      nextYear += 1;
    }
    setViewMonth(nextMonth);
    setViewYear(nextYear);
  }

  function applyPresetHours(hours: number) {
    const dt = hoursFromNow(hours);
    onChange(formatOut(dt.getFullYear(), dt.getMonth(), dt.getDate(), dt.getHours(), dt.getMinutes(), mode));
    setViewYear(dt.getFullYear());
    setViewMonth(dt.getMonth());
  }

  const todayStart = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
  const activeHour = parsed?.hour ?? now.getHours();
  const activeMinute = parsed?.minute ?? now.getMinutes();

  return (
    <>
      <div
        ref={triggerRef}
        className={`calendar-trigger ${open ? 'is-open' : ''}`}
        style={style}
      >
        <button
          id={id}
          type="button"
          className="calendar-trigger-btn"
          aria-expanded={open}
          onClick={() => setOpen(prev => !prev)}
        >
          <IconCalendar size={14} style={{ color: open ? 'var(--primary)' : 'var(--outline)', flexShrink: 0 }} />
          <span style={{ color: displayLabel ? 'var(--on-surface)' : 'var(--outline)', fontFamily: 'var(--font-mono)', fontSize: '0.78rem', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {displayLabel || placeholder || (mode === 'datetime' ? 'Pick date & time…' : 'Pick date…')}
          </span>
        </button>
        {allowClear && value && (
          <button
            type="button"
            className="calendar-clear-btn"
            aria-label="Clear date"
            title="Clear date"
            onClick={() => onChange('')}
          >
            <IconX size={12} />
          </button>
        )}
      </div>

      {open &&
        coords &&
        typeof document !== 'undefined' &&
        createPortal(
          <div
            ref={popRef}
            className="calendar-popover"
            style={{ top: coords.top, left: coords.left }}
          >
            <div className="calendar-header">
              <button type="button" className="calendar-nav-btn" onClick={() => stepMonth(-1)} aria-label="Previous month">
                <IconChevronLeft size={14} />
              </button>
              <span className="calendar-month-title">
                {MONTH_NAMES[viewMonth]} {viewYear}
              </span>
              <button type="button" className="calendar-nav-btn" onClick={() => stepMonth(1)} aria-label="Next month">
                <IconChevronRight size={14} />
              </button>
            </div>

            <div className="calendar-weekdays">
              {WEEKDAYS.map(w => (
                <span key={w}>{w}</span>
              ))}
            </div>

            <div className="calendar-grid">
              {calendarCells.map(cell => {
                const cellDateMs = new Date(cell.year, cell.month, cell.day).getTime();
                const isDisabled = minNow && cellDateMs < todayStart;
                const isToday = cellDateMs === todayStart;
                const isSelected =
                  parsed &&
                  parsed.year === cell.year &&
                  parsed.month === cell.month &&
                  parsed.day === cell.day;

                return (
                  <button
                    key={`${cell.year}-${cell.month}-${cell.day}`}
                    type="button"
                    disabled={isDisabled}
                    className={`calendar-day ${cell.outside ? 'is-outside' : ''} ${isToday ? 'is-today' : ''} ${isSelected ? 'is-selected' : ''}`}
                    onClick={() => {
                      const nextVal = formatOut(cell.year, cell.month, cell.day, activeHour, activeMinute, mode);
                      onChange(nextVal);
                      if (mode === 'date') close();
                    }}
                  >
                    {cell.day}
                  </button>
                );
              })}
            </div>

            {mode === 'datetime' ? (
              <div className="calendar-footer-datetime">
                <div className="calendar-time-row">
                  <span style={{ fontSize: '0.7rem', color: 'var(--outline)', fontFamily: 'var(--font-mono)' }}>TIME</span>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                    <input
                      type="number"
                      min={0}
                      max={23}
                      aria-label="Hour"
                      value={pad2(activeHour)}
                      onChange={e => {
                        const h = Math.max(0, Math.min(23, Number(e.target.value) || 0));
                        const base = parsed || { year: now.getFullYear(), month: now.getMonth(), day: now.getDate() };
                        onChange(formatOut(base.year, base.month, base.day, h, activeMinute, 'datetime'));
                      }}
                      className="calendar-time-input"
                    />
                    <span style={{ color: 'var(--outline)' }}>:</span>
                    <input
                      type="number"
                      min={0}
                      max={59}
                      aria-label="Minute"
                      value={pad2(activeMinute)}
                      onChange={e => {
                        const m = Math.max(0, Math.min(59, Number(e.target.value) || 0));
                        const base = parsed || { year: now.getFullYear(), month: now.getMonth(), day: now.getDate() };
                        onChange(formatOut(base.year, base.month, base.day, activeHour, m, 'datetime'));
                      }}
                      className="calendar-time-input"
                    />
                  </div>
                </div>

                <div className="calendar-presets">
                  {[
                    { label: '+1h', hours: 1 },
                    { label: '+24h', hours: 24 },
                    { label: '+7d', hours: 168 },
                    { label: '+30d', hours: 720 },
                  ].map(p => (
                    <button
                      key={p.label}
                      type="button"
                      className="calendar-preset-btn"
                      onClick={() => applyPresetHours(p.hours)}
                    >
                      {p.label}
                    </button>
                  ))}
                  <button
                    type="button"
                    className="btn btn-primary"
                    style={{ marginLeft: 'auto', padding: '0.26rem 0.65rem', fontSize: '0.72rem' }}
                    onClick={close}
                  >
                    Done
                  </button>
                </div>
              </div>
            ) : (
              <div className="calendar-footer-date">
                <button
                  type="button"
                  className="calendar-preset-btn"
                  onClick={() => {
                    onChange(formatOut(now.getFullYear(), now.getMonth(), now.getDate(), 0, 0, 'date'));
                    close();
                  }}
                >
                  Today
                </button>
                {allowClear && (
                  <button
                    type="button"
                    className="calendar-preset-btn"
                    onClick={() => {
                      onChange('');
                      close();
                    }}
                  >
                    Clear
                  </button>
                )}
              </div>
            )}
          </div>,
          document.body,
        )}
    </>
  );
}
