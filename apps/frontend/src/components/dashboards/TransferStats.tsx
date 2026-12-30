import type { OrganizationAnalyticsResponse } from '@/lib/api';
import { countOf, EXPORT_MODES } from '@/lib/transfer-file';

/** How many files with credentials left and entered the vault. Part of a `stats-grid`. */
export default function TransferStats({ analytics }: { analytics: OrganizationAnalyticsResponse | null }) {
  if (!analytics?.transfers) return null;
  const { days, exports, imports, refused } = analytics.transfers;
  const mode = analytics.governance?.credentialExportMode;
  return (
    <>
      <div className="stat-card">
        <div className="stat-label">📤 Exports ({days} days)</div>
        <div className="stat-value">{exports.files}</div>
        <div className={`stat-delta ${exports.readableFiles > 0 ? 'negative' : 'neutral'}`}>
          {countOf(exports.credentials, 'credential')} · {countOf(exports.readableFiles, 'readable file')}
        </div>
        {mode && <div className="stat-delta neutral">{EXPORT_MODES[mode]}</div>}
      </div>
      <div className="stat-card">
        <div className="stat-label">📥 Imports ({days} days)</div>
        <div className="stat-value">{imports.files}</div>
        <div className="stat-delta neutral">{countOf(imports.credentials, 'credential')} written</div>
        <div className={`stat-delta ${refused > 0 ? 'negative' : 'neutral'}`}>
          {countOf(refused, 'import or export', 'imports and exports')} refused
        </div>
      </div>
    </>
  );
}
