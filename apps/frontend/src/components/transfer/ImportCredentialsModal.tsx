'use client';

import { useEffect, useMemo, useState } from 'react';
import PasswordInput from '@/components/PasswordInput';
import SmoothMultiSelect from '@/components/SmoothMultiSelect';
import SmoothSelect from '@/components/SmoothSelect';
import ImportReview, { type ImportConsent } from '@/components/transfer/ImportReview';
import TransferDialog, { Choice, Notice } from '@/components/transfer/TransferDialog';
import styles from '@/components/transfer/transfer.module.css';
import * as api from '@/lib/api';
import { useAuth } from '@/lib/auth-context';
import { CREDENTIAL_TYPE_CATALOG } from '@/lib/credential-types';
import { saveFile } from '@/lib/save-file';
import { countOf, findSizeProblem, fitsIntoRequest, isEncryptedExport } from '@/lib/transfer-file';
import { useLatestRequest } from '@/lib/use-latest-request';

const COMMON_TYPES = ['ENV_VAR', 'PASSWORD', 'API_KEY', 'SSH_KEY', 'POSTGRES'];
const TYPE_OPTIONS = CREDENTIAL_TYPE_CATALOG.map(type => ({
  value: type.id,
  label: `${type.emoji} ${type.shortLabel}`,
  // The word that belongs into the file
  description: `${type.id} · ${type.label}`,
  group: type.category,
})).sort((a, b) => a.group.localeCompare(b.group));

const TOO_LARGE = 'This file is too large to send. Split it into several files, for example by project.';
const NO_CONSENT: ImportConsent = { createProjects: false, createEnvironments: false, changeProtected: false };

/** Where the user is. Rows that do not name a place go there. */
export interface ImportPlace {
  projectId: string;
  environment: string;
  folderPath: string;
}

interface ImportCredentialsModalProps {
  projects: api.ProjectSummary[];
  start: ImportPlace;
  onClose: () => void;
  onImported: () => void;
}

export default function ImportCredentialsModal({ projects, start, onClose, onImported }: ImportCredentialsModalProps) {
  const { accessToken } = useAuth();
  const [templateTypes, setTemplateTypes] = useState(COMMON_TYPES);
  const [templateFormat, setTemplateFormat] = useState<'csv' | 'json'>('csv');
  const [file, setFile] = useState<{ name: string; content: string } | null>(null);
  const [isDropping, setIsDropping] = useState(false);
  const [needsPassphrase, setNeedsPassphrase] = useState(false);
  const [passphrase, setPassphrase] = useState('');
  const [placement, setPlacement] = useState<api.ImportOptions['placement']>('FILE');
  const [place, setPlace] = useState(start);
  const [environments, setEnvironments] = useState<api.VaultEnvironmentItem[]>([]);
  const [folders, setFolders] = useState<string[]>([]);
  const [onConflict, setOnConflict] = useState<api.ImportOptions['onConflict']>('SKIP');
  const [preview, setPreview] = useState<api.ImportPreview | null>(null);
  const [consent, setConsent] = useState(NO_CONSENT);
  const [result, setResult] = useState<api.ImportResult | null>(null);
  const [busy, setBusy] = useState<'template' | 'check' | 'import' | null>(null);
  const [error, setError] = useState('');

  const startEnvironments = useLatestRequest();
  const startFolders = useLatestRequest();
  const targets = useMemo(() => projects.filter(project => project.role !== 'VIEWER'), [projects]);

  useEffect(() => {
    const isLatest = startEnvironments();
    if (!accessToken || !place.projectId) return;
    api
      .listVaultEnvironments(accessToken, place.projectId)
      .then(res => {
        if (isLatest()) setEnvironments(res.data);
      })
      .catch(() => {
        if (isLatest()) setEnvironments([]);
      });
  }, [accessToken, place.projectId, startEnvironments]);

  useEffect(() => {
    const isLatest = startFolders();
    if (!accessToken || !place.projectId || !place.environment) return;
    api
      .listVaultFolders(accessToken, place.projectId, place.environment)
      .then(res => {
        if (isLatest()) setFolders(res.data.map(folder => folder.path));
      })
      .catch(() => {
        if (isLatest()) setFolders([]);
      });
  }, [accessToken, place.projectId, place.environment, startFolders]);

  function showError(err: unknown) {
    const { status, code, message } = err as api.ApiError;
    if (code === 'PASSPHRASE_REQUIRED') setNeedsPassphrase(true);
    setError(status === 413 ? TOO_LARGE : message);
  }

  async function handleDownloadTemplate() {
    if (!accessToken) return;
    setBusy('template');
    setError('');
    try {
      const template = await api.downloadImportTemplate(accessToken, templateFormat, templateTypes);
      saveFile(template.blob, template.name);
    } catch (err: unknown) {
      showError(err);
    } finally {
      setBusy(null);
    }
  }

  async function handleChooseFile(chosen: File | undefined) {
    if (!chosen) return;
    setFile(null);
    setPassphrase('');
    setNeedsPassphrase(false);
    const sizeProblem = findSizeProblem(chosen.size);
    if (sizeProblem) {
      setError(sizeProblem);
      return;
    }
    try {
      const content = await chosen.text();
      if (!fitsIntoRequest(content)) {
        setError(TOO_LARGE);
        return;
      }
      setFile({ name: chosen.name, content });
      setNeedsPassphrase(isEncryptedExport(content));
      setError('');
    } catch {
      setError('The browser could not read this file. Choose it again.');
    }
  }

  const isPlaceReady = placement === 'FILE' || Boolean(place.projectId && place.environment);
  const canCheck = file !== null && isPlaceReady && (!needsPassphrase || passphrase.length > 0);

  const readOptions = (chosen: { name: string; content: string }): api.ImportOptions => ({
    fileName: chosen.name.slice(0, 200),
    content: chosen.content,
    ...(needsPassphrase ? { passphrase } : {}),
    placement,
    ...(place.projectId ? { projectId: place.projectId } : {}),
    ...(place.environment ? { environment: place.environment } : {}),
    folderPath: place.folderPath.trim(),
    onConflict,
  });

  async function handleCheck(messageAfter = '') {
    if (!accessToken || !file) return;
    setBusy('check');
    setError('');
    try {
      setPreview(await api.previewImport(accessToken, readOptions(file)));
      setConsent(NO_CONSENT);
      setError(messageAfter);
    } catch (err: unknown) {
      setPreview(null);
      showError(err);
    } finally {
      setBusy(null);
    }
  }

  const isConsentComplete =
    preview !== null &&
    (preview.newProjects.length === 0 || consent.createProjects) &&
    (preview.newEnvironments.length === 0 || consent.createEnvironments) &&
    (preview.protectedEnvironments.length === 0 || consent.changeProtected);
  const changes = preview ? preview.totals.CREATE + preview.totals.UPDATE : 0;
  const canImport = preview !== null && preview.totals.ERROR === 0 && changes > 0 && isConsentComplete;

  async function handleImport() {
    if (!accessToken || !file || !preview || !canImport) return;
    setBusy('import');
    setError('');
    try {
      const done = await api.importCredentials(accessToken, {
        ...readOptions(file),
        ...consent,
        planDigest: preview.planDigest,
      });
      setResult(done);
      onImported();
    } catch (err: unknown) {
      if ((err as api.ApiError).code === 'PLAN_CHANGED') {
        await handleCheck('The vault has changed in the meantime, so the file was checked again. Look through the result once more.');
      } else {
        showError(err);
      }
    } finally {
      setBusy(null);
    }
  }

  if (result && file) {
    const places = [
      result.newProjects > 0 && countOf(result.newProjects, 'new project'),
      result.newEnvironments > 0 && countOf(result.newEnvironments, 'new environment'),
    ].filter(Boolean);
    return (
      <TransferDialog
        icon="✅"
        title={`${countOf(result.totals.CREATE + result.totals.UPDATE, 'credential')} imported`}
        subtitle={[`${result.totals.CREATE} new`, `${result.totals.UPDATE} updated`, ...places].join(' · ')}
        busy={false}
        onClose={onClose}
        onSubmit={onClose}
        footer={<button type="submit" className="btn btn-primary">Done</button>}
      >
        {needsPassphrase ? (
          <Notice tone="success">All values are stored encrypted, and the import is recorded in the audit log.</Notice>
        ) : (
          <Notice tone="warning">
            🧹 <strong>Now delete &ldquo;{file.name}&rdquo;.</strong> It still contains every password in readable form.
            Also think of the recycle bin of your computer, synchronized folders and emails.
          </Notice>
        )}
      </TransferDialog>
    );
  }

  if (preview && file) {
    return (
      <TransferDialog
        icon="🔎"
        title="Check before importing"
        subtitle={`${file.name} · ${countOf(preview.rows.length, 'row')} · nothing has been changed yet`}
        busy={busy !== null}
        error={error}
        onClose={onClose}
        footer={
          <>
            <button
              type="button"
              className="btn btn-ghost"
              disabled={busy !== null}
              onClick={() => {
                setPreview(null);
                setError('');
              }}
            >
              ← Back
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy !== null || !canImport}
              onClick={() => void handleImport()}
            >
              {busy === 'import' ? 'Importing…' : busy === 'check' ? 'Checking…' : `📥 Import ${countOf(changes, 'credential')}`}
            </button>
          </>
        }
      >
        <ImportReview preview={preview} consent={consent} disabled={busy !== null} onConsent={setConsent} />
      </TransferDialog>
    );
  }

  return (
    <TransferDialog
      icon="📥"
      title="Import credentials"
      subtitle="Bring many credentials into the vault at once. First you see what would happen."
      busy={busy !== null}
      error={error}
      onClose={onClose}
      onSubmit={() => {
        if (canCheck) void handleCheck();
      }}
      footer={
        <>
          <button type="button" className="btn btn-ghost" disabled={busy !== null} onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy !== null || !canCheck}>
            {busy === 'check' ? 'Checking…' : '🔎 Check the file'}
          </button>
        </>
      }
    >
      <section className={styles.section}>
        <h4>1️⃣ Get the template</h4>
        <p>Choose what you want to store, download the template and fill in one row per credential. It explains itself.</p>
        <SmoothMultiSelect
          ariaLabel="Credential types in the template"
          noun="type"
          values={templateTypes}
          options={TYPE_OPTIONS}
          onChange={setTemplateTypes}
          placeholder="Choose at least one type…"
          searchPlaceholder="Search types…"
          quickActions={[
            { label: 'Common types', values: COMMON_TYPES },
            { label: 'All types', values: TYPE_OPTIONS.map(option => option.value) },
          ]}
          disabled={busy !== null}
        />
        <div className={styles.inline}>
          <SmoothSelect
            compact
            ariaLabel="Template format"
            value={templateFormat}
            options={[
              { value: 'csv', label: '📊 CSV for Excel and other spreadsheets' },
              { value: 'json', label: '📄 JSON for scripts' },
            ]}
            onChange={value => setTemplateFormat(value as 'csv' | 'json')}
            disabled={busy !== null}
            style={{ width: 'auto', minWidth: 290 }}
          />
          <button
            type="button"
            className="btn btn-ghost"
            disabled={busy !== null || templateTypes.length === 0}
            onClick={() => void handleDownloadTemplate()}
          >
            {busy === 'template' ? 'Preparing…' : '⬇️ Download template'}
          </button>
        </div>
      </section>

      <section className={styles.section}>
        <h4>2️⃣ Choose your file</h4>
        <label
          className={`${styles.dropzone} ${isDropping ? styles.dropping : ''}`}
          onDragOver={e => {
            e.preventDefault();
            setIsDropping(true);
          }}
          onDragLeave={() => setIsDropping(false)}
          onDrop={e => {
            e.preventDefault();
            setIsDropping(false);
            if (busy === null) void handleChooseFile(e.dataTransfer.files[0]);
          }}
        >
          <input
            type="file"
            accept=".csv,.json,.env,.ivexport,.txt"
            disabled={busy !== null}
            onChange={e => {
              void handleChooseFile(e.target.files?.[0]);
              // Lets the user choose the same file again after correcting it
              e.target.value = '';
            }}
          />
          <strong>{file ? `📄 ${file.name}` : 'Drop the file here, or click to choose it'}</strong>
          <small>
            {file
              ? 'Click to choose another file'
              : 'The template, any .env file, or an export from Infra Vault. Up to 5,000 credentials and 7 MB'}
          </small>
        </label>
        {needsPassphrase && (
          <div>
            <label className="form-label" htmlFor="import-passphrase">🔒 Passphrase of this encrypted export</label>
            <PasswordInput
              id="import-passphrase"
              autoComplete="off"
              maxLength={256}
              value={passphrase}
              disabled={busy !== null}
              onChange={e => setPassphrase(e.target.value)}
            />
          </div>
        )}
      </section>

      <section className={styles.section}>
        <h4>3️⃣ Where do the credentials go?</h4>
        <div className={styles.choices} role="radiogroup" aria-label="Where the credentials go">
          <Choice
            name="import-placement"
            title="Where each row says"
            text="Rows without a project, environment and folder go to the place below."
            checked={placement === 'FILE'}
            disabled={busy !== null}
            onChoose={() => setPlacement('FILE')}
          />
          <Choice
            name="import-placement"
            title="All into the place below"
            text="Project and environment in the file are ignored. Its folders are created inside the folder below."
            checked={placement === 'TARGET'}
            disabled={busy !== null}
            onChoose={() => setPlacement('TARGET')}
          />
        </div>
        <div className={styles.columns}>
          <div>
            <label className="form-label" htmlFor="import-project">Project</label>
            <SmoothSelect
              id="import-project"
              value={place.projectId}
              options={[
                { value: '', label: placement === 'FILE' ? 'Only as in the file' : 'Choose a project…' },
                ...targets.map(project => ({ value: project.id, label: project.name })),
              ]}
              onChange={projectId => {
                setEnvironments([]);
                setFolders([]);
                setPlace({ projectId, environment: '', folderPath: '' });
              }}
              disabled={busy !== null}
            />
          </div>
          <div>
            <label className="form-label" htmlFor="import-environment">Environment</label>
            <SmoothSelect
              id="import-environment"
              value={place.environment}
              options={[
                { value: '', label: placement === 'FILE' ? 'Only as in the file' : 'Choose an environment…' },
                ...environments.map(environment => ({ value: environment.slug, label: environment.name })),
              ]}
              onChange={environment => {
                setFolders([]);
                setPlace(before => ({ ...before, environment, folderPath: '' }));
              }}
              disabled={busy !== null || !place.projectId}
            />
          </div>
          <div>
            <label className="form-label" htmlFor="import-folder">Folder (optional)</label>
            <input
              id="import-folder"
              className="form-input"
              list="import-folders"
              placeholder="For example: backend/api"
              maxLength={200}
              value={place.folderPath}
              disabled={busy !== null || !place.environment}
              onChange={e => {
                const folderPath = e.target.value;
                setPlace(before => ({ ...before, folderPath }));
              }}
            />
            <datalist id="import-folders">
              {folders.map(folder => <option key={folder} value={folder} />)}
            </datalist>
          </div>
        </div>
      </section>

      <section className={styles.section}>
        <h4>4️⃣ If a credential already exists</h4>
        <div className={styles.choices} role="radiogroup" aria-label="If a credential already exists">
          <Choice
            name="import-conflict"
            title="Keep the stored one"
            text="The row in the file is skipped."
            checked={onConflict === 'SKIP'}
            disabled={busy !== null}
            onChoose={() => setOnConflict('SKIP')}
          />
          <Choice
            name="import-conflict"
            title="Update it"
            text="Only what the file contains is changed. The old value stays in the version history."
            checked={onConflict === 'UPDATE'}
            disabled={busy !== null}
            onChoose={() => setOnConflict('UPDATE')}
          />
        </div>
      </section>
    </TransferDialog>
  );
}
