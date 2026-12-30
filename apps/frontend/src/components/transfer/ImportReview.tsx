'use client';

import { useMemo, useState } from 'react';
import { Notice } from '@/components/transfer/TransferDialog';
import styles from '@/components/transfer/transfer.module.css';
import type { ImportAction, ImportConfirmation, ImportPreview } from '@/lib/api';
import { getCredentialTypeDef } from '@/lib/credential-types';
import { countOf, sortByAttention } from '@/lib/transfer-file';

export type ImportConsent = Omit<ImportConfirmation, 'planDigest'>;

/** Shown at first, and more with every click. All 5,000 at once make the browser slow. */
const ROWS_PER_STEP = 200;

const ACTIONS: Array<{ id: ImportAction; label: string; badge: string }> = [
  { id: 'ERROR', label: '⛔ To correct', badge: 'badge-error' },
  { id: 'CREATE', label: '✨ New', badge: 'badge-success' },
  { id: 'UPDATE', label: '✏️ Update', badge: 'badge-primary' },
  { id: 'SKIP', label: '⏭️ Exists, skipped', badge: 'badge-warning' },
  { id: 'UNCHANGED', label: '☑️ Already the same', badge: 'badge-primary' },
];

interface ImportReviewProps {
  preview: ImportPreview;
  consent: ImportConsent;
  disabled: boolean;
  onConsent: (consent: ImportConsent) => void;
}

const listPlaces = (places: ImportPreview['newEnvironments']) =>
  places.slice(0, 10).map(({ project, environment }) => `${project} / ${environment}`).join(', ') +
  (places.length > 10 ? ` and ${places.length - 10} more` : '');

const placeOf = ({ project, environment, folder }: ImportPreview['rows'][number]) =>
  [project, environment, folder].filter(Boolean).join(' / ');

/** What an import would do, row by row, and what the user has to agree to. */
export default function ImportReview({ preview, consent, disabled, onConsent }: ImportReviewProps) {
  const [filter, setFilter] = useState<ImportAction | null>(null);
  const [search, setSearch] = useState('');
  const [limit, setLimit] = useState(ROWS_PER_STEP);
  const { totals, newProjects, newEnvironments, protectedEnvironments, newReaders, notes } = preview;
  const changes = totals.CREATE + totals.UPDATE;

  const rows = useMemo(() => {
    const text = search.trim().toLowerCase();
    return sortByAttention(preview.rows).filter(
      row => (!filter || row.action === filter) && `${row.name}\n${placeOf(row)}`.toLowerCase().includes(text),
    );
  }, [preview.rows, filter, search]);
  const shown = rows.slice(0, limit);

  const questions = [
    {
      key: 'createProjects' as const,
      isAsked: newProjects.length > 0,
      text: `Create ${countOf(newProjects.length, 'new project')}: ${newProjects.slice(0, 10).join(', ')}${
        newProjects.length > 10 ? ` and ${newProjects.length - 10} more` : ''
      }`,
    },
    {
      key: 'createEnvironments' as const,
      isAsked: newEnvironments.length > 0,
      text: `Create ${countOf(newEnvironments.length, 'new environment')}: ${listPlaces(newEnvironments)}`,
    },
    {
      key: 'changeProtected' as const,
      isAsked: protectedEnvironments.length > 0,
      text: `🔒 Change ${countOf(protectedEnvironments.length, 'protected environment')}: ${listPlaces(protectedEnvironments)}`,
    },
  ].filter(question => question.isAsked);

  return (
    <>
      <div className={styles.chips}>
        {ACTIONS.filter(action => totals[action.id] > 0).map(action => (
          <button
            key={action.id}
            type="button"
            className={styles.chip}
            aria-pressed={filter === action.id}
            title="Show only these rows"
            onClick={() => setFilter(filter === action.id ? null : action.id)}
          >
            {action.label}: {totals[action.id].toLocaleString('en-US')}
          </button>
        ))}
      </div>

      {totals.ERROR > 0 && (
        <Notice tone="danger">
          <strong>{countOf(totals.ERROR, 'row')} cannot be imported.</strong> Nothing is imported until every row is
          right: correct the file, go back and choose it again.
        </Notice>
      )}
      {totals.ERROR === 0 && changes === 0 && (
        <Notice>
          There is nothing to import: all of these credentials exist already.
          {totals.SKIP > 0 && ' To overwrite them, go back and choose “Update it”.'}
        </Notice>
      )}
      {newReaders > 0 && (
        <Notice tone="warning">
          👥 {newReaders === 1 ? 'One other person' : `${newReaders} other people`} can read the new credentials at once,
          because these places are shared with them.
        </Notice>
      )}
      {notes.map(note => <Notice key={note}>ℹ️ {note}</Notice>)}

      {preview.rows.length > 10 && (
        <input
          type="search"
          className="form-input"
          style={{ flexShrink: 0 }}
          aria-label="Search the rows"
          placeholder="🔎 Search by credential, project, environment or folder"
          value={search}
          onChange={e => setSearch(e.target.value)}
        />
      )}
      <div className={styles.tableFrame} tabIndex={0} role="region" aria-label="Rows of the file">
        <table className={styles.table}>
          <thead>
            <tr>
              <th>Row</th>
              <th>Credential</th>
              <th>Place</th>
              <th>What happens</th>
            </tr>
          </thead>
          <tbody>
            {shown.map(row => {
              const action = ACTIONS.find(item => item.id === row.action);
              return (
                <tr key={row.position}>
                  <td>{row.position}</td>
                  <td>
                    <code>{row.name || '—'}</code>
                    {row.type && <div className={styles.place}>{getCredentialTypeDef(row.type).shortLabel}</div>}
                  </td>
                  <td className={styles.place}>{placeOf(row) || '—'}</td>
                  <td>
                    <span className={`badge ${action?.badge}`}>{action?.label}</span>
                    {row.problems.map(problem => <p key={problem} className={styles.problem}>{problem}</p>)}
                    {row.hints.map(hint => <p key={hint} className={styles.hint}>{hint}</p>)}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {rows.length === 0 && <p style={{ margin: 0 }}>No row matches.</p>}
      {rows.length > shown.length && (
        <div className={styles.inline}>
          <span>
            The first {shown.length.toLocaleString('en-US')} of {countOf(rows.length, 'row')} are shown, starting with
            those that need attention.
          </span>
          <button type="button" className={styles.chip} onClick={() => setLimit(limit + ROWS_PER_STEP)}>
            Show more
          </button>
        </div>
      )}

      {totals.ERROR === 0 && changes > 0 && questions.length > 0 && (
        <section className={styles.section}>
          <h4>Please confirm</h4>
          {questions.map(({ key, text }) => (
            <label key={key} className={styles.confirm}>
              <input
                type="checkbox"
                checked={consent[key]}
                disabled={disabled}
                onChange={e => onConsent({ ...consent, [key]: e.target.checked })}
              />
              <span>{text}</span>
            </label>
          ))}
        </section>
      )}
    </>
  );
}
