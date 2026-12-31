'use client';

import { useEffect, useState } from 'react';
import PasswordInput from '@/components/PasswordInput';
import SmoothSelect from '@/components/SmoothSelect';
import { VaultFolderIcon } from '@/components/kv-icons';
import TransferDialog, { Chips, Choice, Notice } from '@/components/transfer/TransferDialog';
import styles from '@/components/transfer/transfer.module.css';
import * as api from '@/lib/api';
import { useAuth } from '@/lib/auth-context';
import { getCredentialTypeDef } from '@/lib/credential-types';
import { generatePassphrase } from '@/lib/passphrase';
import { saveFile } from '@/lib/save-file';
import { useToast } from '@/lib/toast-context';
import { countOf } from '@/lib/transfer-file';
import { useLatestRequest } from '@/lib/use-latest-request';
import { useResetOnChange } from '@/lib/use-reset-on-change';

const FORMATS: Array<{ id: api.TransferFormat; title: string; text: string }> = [
  {
    id: 'encrypted',
    title: '🔒 Encrypted file (recommended)',
    text: 'Opens only with your passphrase. Made for backups and for moving to another Infra Vault.',
  },
  { id: 'json', title: '📄 JSON', text: 'Every detail of each credential. Can be imported again.' },
  { id: 'csv', title: '📊 CSV', text: 'A table for Excel and other spreadsheets. Can be imported again.' },
  { id: 'env', title: '🧩 .env', text: 'Variables of one environment, the way programs read them.' },
];

const MIN_PASSPHRASE_LENGTH = 12;
const MIN_REASON_LENGTH = 5;

/** Something the user can export from where they are. */
export interface ExportChoice {
  id: string;
  label: string;
  scope: api.ExportScope;
}

interface ExportCredentialsModalProps {
  choices: ExportChoice[];
  initialChoice: string;
  initialFormat?: api.TransferFormat;
  onClose: () => void;
}

export default function ExportCredentialsModal({
  choices,
  initialChoice,
  initialFormat = 'encrypted',
  onClose,
}: ExportCredentialsModalProps) {
  const { accessToken } = useAuth();
  const { addToast } = useToast();
  const [choiceId, setChoiceId] = useState(initialChoice);
  const choice = choices.find(item => item.id === choiceId) ?? choices[0];
  const [withSubfolders, setWithSubfolders] = useState(
    choice.scope.kind !== 'FOLDER' || choice.scope.includeSubfolders,
  );
  const [wantedFormat, setWantedFormat] = useState<api.TransferFormat>(initialFormat);
  const [passphrase, setPassphrase] = useState('');
  const [repeated, setRepeated] = useState('');
  const [isGenerated, setIsGenerated] = useState(false);
  const [reason, setReason] = useState('');
  const [isUnderstood, setIsUnderstood] = useState(false);
  const [preview, setPreview] = useState<api.ExportPreview | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [savedAs, setSavedAs] = useState('');

  const scope: api.ExportScope =
    choice.scope.kind === 'FOLDER' ? { ...choice.scope, includeSubfolders: withSubfolders } : choice.scope;
  const scopeKey = JSON.stringify(scope);
  const startPreview = useLatestRequest();

  useResetOnChange(scopeKey, () => {
    setPreview(null);
    setError('');
  });

  useEffect(() => {
    if (!accessToken) return;
    const isLatest = startPreview();
    api
      .previewExport(accessToken, JSON.parse(scopeKey) as api.ExportScope)
      .then(result => {
        if (isLatest()) setPreview(result);
      })
      .catch((err: unknown) => {
        if (isLatest()) setError((err as Error).message);
      });
  }, [accessToken, scopeKey, startPreview]);

  const rules = new Map(preview?.formats.map(item => [item.format, item]));
  const isAllowed = (id: api.TransferFormat) => rules.get(id)?.allowed ?? true;
  const format = isAllowed(wantedFormat) ? wantedFormat : 'encrypted';
  const isEncrypted = format === 'encrypted';

  const isPassphraseReady =
    passphrase.length >= MIN_PASSPHRASE_LENGTH && (isGenerated || passphrase === repeated);
  const isReasonReady = reason.trim().length >= MIN_REASON_LENGTH && isUnderstood;
  const filledProjects = preview?.projects.filter(project => project.count > 0) ?? [];
  const hasContent = preview !== null && preview.total > 0 && preview.total <= preview.limit;
  const isReady = hasContent && isAllowed(format) && (isEncrypted ? isPassphraseReady : isReasonReady);

  async function handleExport() {
    if (!accessToken || !isReady) return;
    setBusy(true);
    setError('');
    try {
      const file = await api.exportCredentials(accessToken, {
        scope,
        format,
        ...(isEncrypted ? { passphrase } : { reason: reason.trim() }),
      });
      saveFile(file.blob, file.name);
      setSavedAs(file.name);
    } catch (err: unknown) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function copyPassphrase() {
    try {
      await navigator.clipboard.writeText(passphrase);
      addToast('Passphrase copied');
    } catch {
      addToast('The browser did not allow copying. Select the passphrase and copy it yourself', 'error');
    }
  }

  const generatedPassphrase = (
    <div className={styles.inline}>
      <code className={styles.passphrase}>{passphrase}</code>
      <button type="button" className="btn btn-ghost" onClick={() => void copyPassphrase()}>
        📋 Copy
      </button>
    </div>
  );

  if (savedAs) {
    return (
      <TransferDialog
        icon="✅"
        title="Export finished"
        subtitle={savedAs}
        busy={false}
        onClose={onClose}
        onSubmit={onClose}
        footer={<button type="submit" className="btn btn-primary">Done</button>}
      >
        {isEncrypted ? (
          <>
            <Notice tone="warning">
              🔑 <strong>Keep the passphrase, apart from the file.</strong> Nobody can open the file without it, and
              nobody can recover it for you.
            </Notice>
            {isGenerated && generatedPassphrase}
            <p style={{ margin: 0 }}>To bring the credentials back, choose this file under 📥 Import.</p>
          </>
        ) : (
          <Notice tone="warning">
            🧹 <strong>This file is not encrypted.</strong> Delete it as soon as you no longer need it, also from the
            recycle bin of your computer and from synchronized folders.
          </Notice>
        )}
      </TransferDialog>
    );
  }

  return (
    <TransferDialog
      icon="📤"
      title="Export credentials"
      subtitle="Save credentials as a file. Every export is recorded in the audit log."
      busy={busy}
      error={error}
      onClose={onClose}
      onSubmit={() => void handleExport()}
      footer={
        <>
          <button type="button" className="btn btn-ghost" disabled={busy} onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy || !isReady}>
            {busy ? 'Exporting…' : `📤 Export${hasContent ? ` ${countOf(preview.total, 'credential')}` : ''}`}
          </button>
        </>
      }
    >
      <section className={styles.section}>
        <h4>What to export</h4>
        <SmoothSelect
          ariaLabel="What to export"
          value={choice.id}
          options={choices.map(({ id, label }) => ({ value: id, label }))}
          onChange={setChoiceId}
          disabled={busy}
        />
        {scope.kind === 'FOLDER' && scope.folderPath && (
          <label className={styles.confirm}>
            <input
              type="checkbox"
              checked={withSubfolders}
              disabled={busy}
              onChange={e => setWithSubfolders(e.target.checked)}
            />
            <span>Include subfolders</span>
          </label>
        )}
        {!preview && !error && <p>Counting the credentials…</p>}
        {preview?.total === 0 && <Notice>There are no credentials here.</Notice>}
        {preview && preview.total > preview.limit && (
          <Notice tone="warning">
            These are {countOf(preview.total, 'credential')}, and one file holds up to{' '}
            {preview.limit.toLocaleString('en-US')}. Export a smaller part, for example one project at a time.
          </Notice>
        )}
        {preview && preview.total > 0 && (
          <Chips
            items={[
              ...(filledProjects.length > 1
                ? filledProjects.map(({ name, count }) => (
                    <span key={name} style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                      <VaultFolderIcon size="xs" open />
                      <span>{name}: {count}</span>
                    </span>
                  ))
                : preview.environments.map(({ name, count }) => `🌿 ${name}: ${count}`)),
              ...preview.types
                .slice(0, 4)
                .map(({ type, count }) => `${getCredentialTypeDef(type).emoji} ${getCredentialTypeDef(type).shortLabel}: ${count}`),
            ]}
          />
        )}
        {preview && preview.leftOut.length > 0 && (
          <Notice>
            ℹ️ Not included, because you may not export {preview.leftOut.length === 1 ? 'it' : 'them'}:{' '}
            {preview.leftOut.slice(0, 5).join(', ')}
            {preview.leftOut.length > 5 && ` and ${countOf(preview.leftOut.length - 5, 'more project')}`}
          </Notice>
        )}
      </section>

      <section className={styles.section}>
        <h4>File type</h4>
        <div className={styles.choices} role="radiogroup" aria-label="File type">
          {FORMATS.map(({ id, title, text }) => (
            <Choice
              key={id}
              name="export-format"
              title={title}
              text={rules.get(id)?.reason ?? text}
              checked={format === id}
              disabled={busy || !isAllowed(id)}
              onChoose={() => setWantedFormat(id)}
            />
          ))}
        </div>
      </section>

      {isEncrypted ? (
        <section className={styles.section}>
          <h4>Passphrase</h4>
          <p>
            At least {MIN_PASSPHRASE_LENGTH} characters. It is not stored anywhere: without it, nobody can open the file.
          </p>
          {isGenerated ? (
            <>
              {generatedPassphrase}
              <div>
                <button
                  type="button"
                  className="vault-scope-btn"
                  disabled={busy}
                  onClick={() => {
                    setPassphrase('');
                    setIsGenerated(false);
                  }}
                >
                  Choose my own instead
                </button>
              </div>
            </>
          ) : (
            <>
              <div className={styles.columns}>
                <PasswordInput
                  aria-label="Passphrase"
                  placeholder="Passphrase"
                  autoComplete="new-password"
                  maxLength={256}
                  value={passphrase}
                  disabled={busy}
                  onChange={e => setPassphrase(e.target.value)}
                />
                <PasswordInput
                  aria-label="Repeat the passphrase"
                  placeholder="Repeat the passphrase"
                  autoComplete="new-password"
                  maxLength={256}
                  value={repeated}
                  disabled={busy}
                  onChange={e => setRepeated(e.target.value)}
                />
              </div>
              {repeated && repeated !== passphrase && <p className={styles.hint}>The two passphrases are different.</p>}
              <div>
                <button
                  type="button"
                  className="vault-scope-btn accent"
                  disabled={busy}
                  onClick={() => {
                    setPassphrase(generatePassphrase());
                    setRepeated('');
                    setIsGenerated(true);
                  }}
                >
                  🎲 Generate a strong passphrase
                </button>
              </div>
            </>
          )}
        </section>
      ) : (
        <section className={styles.section}>
          <Notice tone="warning">
            ⚠️ <strong>This file will not be encrypted.</strong> Everyone who gets it can read all passwords and keys in it.
          </Notice>
          <label className="form-label" htmlFor="export-reason" style={{ margin: 0 }}>
            What do you need it for?
          </label>
          <input
            id="export-reason"
            className="form-input"
            placeholder="For example: Setting up the new build server"
            maxLength={240}
            value={reason}
            disabled={busy}
            onChange={e => setReason(e.target.value)}
          />
          <p>Your answer is kept in the audit log.</p>
          <label className={styles.confirm}>
            <input
              type="checkbox"
              checked={isUnderstood}
              disabled={busy}
              onChange={e => setIsUnderstood(e.target.checked)}
            />
            <span>I will keep the file safe and delete it when I no longer need it.</span>
          </label>
        </section>
      )}
    </TransferDialog>
  );
}
