'use client';

import { useMemo, useState, type ReactNode } from 'react';

export const CHART_PALETTE = [
  '#2dd4bf', // primary teal
  '#38bdf8', // sky blue
  '#a78bfa', // violet
  '#f59e0b', // amber
  '#34d399', // emerald
  '#f472b6', // pink
  '#60a5fa', // indigo-blue
  '#fb7185', // rose
  '#22d3ee', // cyan
  '#facc15', // yellow
];

export interface ChartDatum {
  label: string;
  value: number;
  color?: string;
  hint?: string;
}

export interface DonutPieChartProps {
  title: ReactNode;
  subtitle?: string;
  data: ChartDatum[];
  centerLabel?: string;
  variant?: 'donut' | 'pie';
  size?: number;
  emptyMessage?: string;
}

export function DonutPieChart({
  title,
  subtitle,
  data,
  centerLabel = 'Total',
  variant = 'donut',
  size = 188,
  emptyMessage = 'No data available in this scope yet.',
}: DonutPieChartProps) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  const items = useMemo(
    () =>
      data
        .filter(d => d.value > 0)
        .map((d, i) => ({
          ...d,
          color: d.color || CHART_PALETTE[i % CHART_PALETTE.length],
        })),
    [data],
  );

  const total = useMemo(() => items.reduce((s, d) => s + d.value, 0), [items]);

  const segments = useMemo(() => {
    if (total === 0) return [];
    const radius = size * 0.38;
    const circumference = 2 * Math.PI * radius;
    let offset = 0;
    return items.map((item, index) => {
      const ratio = item.value / total;
      const strokeLength = ratio * circumference;
      const seg = {
        ...item,
        index,
        ratio,
        pct: Math.round(ratio * 1000) / 10,
        strokeLength,
        circumference,
        dashOffset: -offset,
        radius,
      };
      offset += strokeLength;
      return seg;
    });
  }, [items, total, size]);

  const hovered = hoveredIdx !== null ? segments[hoveredIdx] : null;
  const strokeWidth = variant === 'pie' ? size * 0.38 : size * 0.145;
  const radius = variant === 'pie' ? size * 0.19 : size * 0.38;

  return (
    <div className="card chart-card">
      <div className="chart-card-header">
        <div>
          <h3 className="chart-card-title">{title}</h3>
          {subtitle && <p className="chart-card-subtitle">{subtitle}</p>}
        </div>
        {total > 0 && (
          <span className="chart-total-pill">{total.toLocaleString()} total</span>
        )}
      </div>

      {total === 0 ? (
        <div className="chart-empty">{emptyMessage}</div>
      ) : (
        <div className="donut-chart-layout">
          <div className="donut-svg-wrap" style={{ width: size, height: size }}>
            <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} role="img" aria-label={typeof title === 'string' ? title : centerLabel}>
              <circle
                cx={size / 2}
                cy={size / 2}
                r={radius}
                fill="none"
                stroke="rgba(148, 163, 184, 0.08)"
                strokeWidth={strokeWidth}
              />
              <g transform={`rotate(-90 ${size / 2} ${size / 2})`}>
                {segments.map(seg => {
                  const isActive = hoveredIdx === seg.index;
                  const segR = variant === 'pie' ? radius : seg.radius;
                  const segCirc = 2 * Math.PI * segR;
                  const segLen = seg.ratio * segCirc;
                  const segOffset = (seg.dashOffset / seg.circumference) * segCirc;
                  return (
                    <circle
                      key={seg.label}
                      cx={size / 2}
                      cy={size / 2}
                      r={segR}
                      fill="none"
                      stroke={seg.color}
                      strokeWidth={isActive ? strokeWidth + 4 : strokeWidth}
                      strokeDasharray={`${Math.max(segLen - (segments.length > 1 ? 1.5 : 0), 0.5)} ${segCirc}`}
                      strokeDashoffset={segOffset}
                      style={{
                        cursor: 'pointer',
                        transition: 'stroke-width 150ms ease, opacity 150ms ease',
                        opacity: hoveredIdx !== null && !isActive ? 0.35 : 1,
                      }}
                      onMouseEnter={() => setHoveredIdx(seg.index)}
                      onMouseLeave={() => setHoveredIdx(null)}
                    />
                  );
                })}
              </g>
            </svg>
            {variant === 'donut' && (
              <div className="donut-center-label">
                <div className="donut-center-value">
                  {hovered ? hovered.value.toLocaleString() : total.toLocaleString()}
                </div>
                <div className="donut-center-caption" title={hovered?.label || centerLabel}>
                  {hovered ? `${hovered.label} (${hovered.pct}%)` : centerLabel}
                </div>
              </div>
            )}
          </div>

          <div className="chart-legend-list">
            {segments.slice(0, 8).map(seg => {
              const isActive = hoveredIdx === seg.index;
              return (
                <div
                  key={seg.label}
                  className={`chart-legend-row ${isActive ? 'is-active' : ''}`}
                  onMouseEnter={() => setHoveredIdx(seg.index)}
                  onMouseLeave={() => setHoveredIdx(null)}
                >
                  <span className="chart-legend-dot" style={{ background: seg.color }} />
                  <span className="chart-legend-name" title={seg.hint || seg.label}>
                    {seg.label}
                  </span>
                  <span className="chart-legend-val">{seg.value.toLocaleString()}</span>
                  <span className="chart-legend-pct">{seg.pct}%</span>
                </div>
              );
            })}
            {segments.length > 8 && (
              <div style={{ fontSize: '0.72rem', color: 'var(--outline)', paddingTop: 2 }}>
                +{segments.length - 8} more categories
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export interface BarChartProps {
  title: ReactNode;
  subtitle?: string;
  data: ChartDatum[];
  orientation?: 'horizontal' | 'vertical';
  maxItems?: number;
  emptyMessage?: string;
  unit?: string;
}

export function BarChart({
  title,
  subtitle,
  data,
  orientation = 'horizontal',
  maxItems = 8,
  emptyMessage = 'No metrics recorded yet.',
  unit = '',
}: BarChartProps) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  const items = useMemo(
    () =>
      data
        .slice(0, maxItems)
        .map((d, i) => ({
          ...d,
          color: d.color || CHART_PALETTE[i % CHART_PALETTE.length],
        })),
    [data, maxItems],
  );

  const maxVal = useMemo(() => Math.max(1, ...items.map(d => d.value)), [items]);

  return (
    <div className="card chart-card">
      <div className="chart-card-header">
        <div>
          <h3 className="chart-card-title">{title}</h3>
          {subtitle && <p className="chart-card-subtitle">{subtitle}</p>}
        </div>
      </div>

      {items.length === 0 || items.every(i => i.value === 0) ? (
        <div className="chart-empty">{emptyMessage}</div>
      ) : orientation === 'horizontal' ? (
        <div className="hbar-list">
          {items.map((item, idx) => {
            const pct = Math.max(item.value > 0 ? 4 : 0, Math.round((item.value / maxVal) * 100));
            const isHovered = hoveredIdx === idx;
            return (
              <div
                key={item.label}
                className={`hbar-row ${isHovered ? 'is-active' : ''}`}
                onMouseEnter={() => setHoveredIdx(idx)}
                onMouseLeave={() => setHoveredIdx(null)}
                title={item.hint || `${item.label}: ${item.value}${unit}`}
              >
                <div className="hbar-meta">
                  <span className="hbar-label">{item.label}</span>
                  <span className="hbar-value" style={{ color: item.color }}>
                    {item.value.toLocaleString()}
                    {unit}
                  </span>
                </div>
                <div className="hbar-track">
                  <div
                    className="hbar-fill"
                    style={{
                      width: `${pct}%`,
                      background: `linear-gradient(90deg, ${item.color}99, ${item.color})`,
                    }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      ) : (
        <div className="vbar-wrap">
          <div className="vbar-grid">
            {items.map((item, idx) => {
              const pct = Math.max(item.value > 0 ? 6 : 0, Math.round((item.value / maxVal) * 100));
              const isHovered = hoveredIdx === idx;
              return (
                <div
                  key={item.label}
                  className="vbar-col"
                  onMouseEnter={() => setHoveredIdx(idx)}
                  onMouseLeave={() => setHoveredIdx(null)}
                  title={item.hint || `${item.label}: ${item.value}${unit}`}
                >
                  <div className="vbar-val" style={{ opacity: isHovered || item.value > 0 ? 1 : 0.45 }}>
                    {item.value}
                    {unit}
                  </div>
                  <div className="vbar-track">
                    <div
                      className="vbar-fill"
                      style={{
                        height: `${pct}%`,
                        background: `linear-gradient(180deg, ${item.color}, ${item.color}88)`,
                        filter: isHovered ? 'brightness(1.18)' : undefined,
                      }}
                    />
                  </div>
                  <div className="vbar-label" title={item.label}>
                    {item.label}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}

export interface TrendSeries {
  key: string;
  label: string;
  color: string;
  values: number[];
}

export interface TrendAreaChartProps {
  title: string;
  subtitle?: string;
  labels: string[];
  series: TrendSeries[];
  height?: number;
  emptyMessage?: string;
}

export function TrendAreaChart({
  title,
  subtitle,
  labels,
  series,
  height = 220,
  emptyMessage = 'No trend activity recorded in the selected window.',
}: TrendAreaChartProps) {
  const [hiddenKeys, setHiddenKeys] = useState<Record<string, boolean>>({});
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const visibleSeries = useMemo(
    () => series.filter(s => !hiddenKeys[s.key]),
    [series, hiddenKeys],
  );

  const allZeros = useMemo(
    () => visibleSeries.every(s => s.values.every(v => v === 0)),
    [visibleSeries],
  );

  const maxVal = useMemo(() => {
    let m = 1;
    for (const s of visibleSeries) {
      for (const v of s.values) {
        if (v > m) m = v;
      }
    }
    return m;
  }, [visibleSeries]);

  const width = 680;
  const padLeft = 36;
  const padRight = 16;
  const padTop = 18;
  const padBottom = 30;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;
  const count = Math.max(labels.length, 2);

  function getX(i: number) {
    if (labels.length <= 1) return padLeft + plotW / 2;
    return padLeft + (i / (count - 1)) * plotW;
  }

  function getY(val: number) {
    return padTop + plotH - (val / maxVal) * plotH;
  }

  function toggleSeries(key: string) {
    setHiddenKeys(prev => ({ ...prev, [key]: !prev[key] }));
  }

  return (
    <div className="card chart-card">
      <div className="chart-card-header">
        <div>
          <h3 className="chart-card-title">{title}</h3>
          {subtitle && <p className="chart-card-subtitle">{subtitle}</p>}
        </div>
        <div className="trend-legend">
          {series.map(s => {
            const isHidden = Boolean(hiddenKeys[s.key]);
            return (
              <button
                key={s.key}
                type="button"
                className={`trend-legend-pill ${isHidden ? 'is-muted' : ''}`}
                onClick={() => toggleSeries(s.key)}
              >
                <span className="chart-legend-dot" style={{ background: s.color }} />
                <span>{s.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {labels.length === 0 ? (
        <div className="chart-empty">{emptyMessage}</div>
      ) : (
        <div style={{ position: 'relative' }}>
          <svg
            viewBox={`0 0 ${width} ${height}`}
            style={{ width: '100%', height: 'auto', display: 'block', overflow: 'visible' }}
            role="img"
            aria-label={title}
            onMouseLeave={() => setHoverIdx(null)}
          >
            <defs>
              {visibleSeries.map(s => (
                <linearGradient key={`grad-${s.key}`} id={`trend-grad-${s.key}`} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={s.color} stopOpacity="0.28" />
                  <stop offset="100%" stopColor={s.color} stopOpacity="0.01" />
                </linearGradient>
              ))}
            </defs>

            {/* Horizontal grid lines */}
            {[0, 0.25, 0.5, 0.75, 1].map((frac, idx) => {
              const y = padTop + plotH * (1 - frac);
              const valLabel = Math.round(maxVal * frac);
              return (
                <g key={idx}>
                  <line
                    x1={padLeft}
                    y1={y}
                    x2={width - padRight}
                    y2={y}
                    stroke="rgba(148, 163, 184, 0.1)"
                    strokeDasharray={frac === 0 ? undefined : '3 4'}
                  />
                  <text
                    x={padLeft - 8}
                    y={y + 3}
                    textAnchor="end"
                    fontSize="10"
                    fill="#64748b"
                    fontFamily="var(--font-mono)"
                  >
                    {valLabel}
                  </text>
                </g>
              );
            })}

            {/* Area & line paths */}
            {visibleSeries.map(s => {
              const pts = labels.map((_, i) => ({ x: getX(i), y: getY(s.values[i] || 0) }));
              const linePath = pts.map((p, idx) => `${idx === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(' ');
              const areaPath = `${linePath} L ${pts[pts.length - 1].x.toFixed(1)} ${(padTop + plotH).toFixed(1)} L ${pts[0].x.toFixed(1)} ${(padTop + plotH).toFixed(1)} Z`;
              return (
                <g key={s.key}>
                  <path d={areaPath} fill={`url(#trend-grad-${s.key})`} />
                  <path
                    d={linePath}
                    fill="none"
                    stroke={s.color}
                    strokeWidth="2.2"
                    strokeLinejoin="round"
                    strokeLinecap="round"
                  />
                  {pts.map((p, i) => (
                    <circle
                      key={i}
                      cx={p.x}
                      cy={p.y}
                      r={hoverIdx === i ? 4.5 : 2.2}
                      fill={hoverIdx === i ? '#0b1220' : s.color}
                      stroke={s.color}
                      strokeWidth={hoverIdx === i ? 2.2 : 0}
                    />
                  ))}
                </g>
              );
            })}

            {/* Hover vertical guide & invisible column hit targets */}
            {hoverIdx !== null && (
              <line
                x1={getX(hoverIdx)}
                y1={padTop}
                x2={getX(hoverIdx)}
                y2={padTop + plotH}
                stroke="rgba(45, 212, 191, 0.45)"
                strokeDasharray="3 3"
              />
            )}

            {labels.map((lbl, i) => {
              const colW = plotW / labels.length;
              const showTick = labels.length <= 7 || i === 0 || i === labels.length - 1 || i % Math.ceil(labels.length / 6) === 0;
              return (
                <g key={`${lbl}-${i}`}>
                  {showTick && (
                    <text
                      x={getX(i)}
                      y={height - 8}
                      textAnchor="middle"
                      fontSize="10"
                      fill="#94a3b8"
                      fontFamily="var(--font-mono)"
                    >
                      {lbl}
                    </text>
                  )}
                  <rect
                    x={getX(i) - colW / 2}
                    y={padTop}
                    width={colW}
                    height={plotH}
                    fill="transparent"
                    style={{ cursor: 'crosshair' }}
                    onMouseEnter={() => setHoverIdx(i)}
                  />
                </g>
              );
            })}
          </svg>

          {hoverIdx !== null && (
            <div
              className="trend-tooltip"
              style={{
                left: hoverIdx > labels.length / 2 ? '1rem' : undefined,
                right: hoverIdx <= labels.length / 2 ? '1rem' : undefined,
              }}
            >
              <div style={{ fontWeight: 700, color: '#fff', marginBottom: 4, fontFamily: 'var(--font-mono)', fontSize: '0.72rem' }}>
                {labels[hoverIdx]}
              </div>
              {visibleSeries.map(s => (
                <div key={s.key} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.75rem', fontSize: '0.74rem' }}>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5, color: 'var(--on-surface-variant)' }}>
                    <span className="chart-legend-dot" style={{ background: s.color }} />
                    {s.label}
                  </span>
                  <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, color: '#fff' }}>
                    {s.values[hoverIdx] ?? 0}
                  </span>
                </div>
              ))}
            </div>
          )}

          {allZeros && (
            <div style={{ textAlign: 'center', fontSize: '0.72rem', color: 'var(--outline)', marginTop: 4 }}>
              Baseline ready — activity peaks will plot automatically as events occur.
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function MiniSparkline({ values, color = '#2dd4bf' }: { values: number[]; color?: string }) {
  if (!values.length) return null;
  const max = Math.max(1, ...values);
  const w = 96;
  const h = 24;
  const pts = values
    .map((v, i) => {
      const x = values.length === 1 ? w / 2 : (i / (values.length - 1)) * w;
      const y = h - 3 - (v / max) * (h - 6);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(' ');
  return (
    <svg width={w} height={h} viewBox={`0 0 ${w} ${h}`} aria-hidden="true" style={{ display: 'block' }}>
      <polyline fill="none" stroke={color} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" points={pts} />
    </svg>
  );
}
