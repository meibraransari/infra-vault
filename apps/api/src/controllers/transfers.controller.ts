/** Import and export of credentials as files. Bodies and answers contain secrets and are never logged. */

import { Request, Response } from 'express';
import { z } from 'zod';
import {
  exportPreviewSchema,
  exportSchema,
  importPreviewSchema,
  importSchema,
  templateQuerySchema,
} from '../schemas/transfer-schema';
import { exportCredentials, previewExport, recordRefusedExport } from '../services/credential-export.service';
import { commitImport, previewImport, recordRefusedImport } from '../services/credential-import.service';
import { TransferError, writeTemplate } from '../utils/credential-file';
import { logger } from '../utils/logger';
import { getAuthContext } from '../utils/request';

function readInput<T extends z.ZodType>(schema: T, input: unknown, res: Response): z.infer<T> | null {
  const parsed = schema.safeParse(input);
  if (parsed.success) return parsed.data;
  res.status(400).json({ error: parsed.error.issues[0].message, details: parsed.error.flatten() });
  return null;
}

function sendProblem(res: Response, err: unknown, message: string): void {
  if (err instanceof TransferError) {
    res.status(err.status).json({ error: err.message, code: err.code });
    return;
  }
  const { code, name } = err as { code?: string; name?: string };
  logger.error(`[Transfers] ${message}`, { error: code || name || 'unknown' });
  res.status(500).json({ error: message });
}

const isRefusal = (err: unknown): err is TransferError => err instanceof TransferError && err.status === 403;

function sendFile(res: Response, fileName: string, content: string): void {
  // A generic type and no transformation: the file has to arrive exactly as it was written
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Content-Disposition', `attachment; filename="${fileName}"`);
  res.setHeader('Cache-Control', 'no-store, no-transform');
  res.send(Buffer.from(content, 'utf8'));
}

/** GET /api/v1/transfers/template */
export async function downloadTemplate(req: Request, res: Response): Promise<void> {
  const input = readInput(templateQuerySchema, req.query, res);
  if (!input) return;
  sendFile(res, `infra-vault-import-template.${input.format}`, writeTemplate(input.format, input.types));
}

/** POST /api/v1/transfers/export/preview */
export async function previewCredentialExport(req: Request, res: Response): Promise<void> {
  const input = readInput(exportPreviewSchema, req.body, res);
  if (!input) return;
  try {
    res.json(await previewExport(getAuthContext(req), input.scope));
  } catch (err) {
    sendProblem(res, err, 'Failed to prepare the export');
  }
}

/** POST /api/v1/transfers/export */
export async function downloadCredentialExport(req: Request, res: Response): Promise<void> {
  const input = readInput(exportSchema, req.body, res);
  if (!input) return;
  const authCtx = getAuthContext(req);
  try {
    const { fileName, content } = await exportCredentials(authCtx, input);
    sendFile(res, fileName, content);
  } catch (err) {
    if (isRefusal(err)) await recordRefusedExport(authCtx, input, err.code);
    sendProblem(res, err, 'Failed to export the credentials. No file was created');
  }
}

/** POST /api/v1/transfers/import/preview */
export async function previewCredentialImport(req: Request, res: Response): Promise<void> {
  const input = readInput(importPreviewSchema, req.body, res);
  if (!input) return;
  const authCtx = getAuthContext(req);
  try {
    res.json(await previewImport(authCtx, input));
  } catch (err) {
    if (isRefusal(err)) await recordRefusedImport(authCtx, err.code);
    sendProblem(res, err, 'Failed to check the file');
  }
}

/** POST /api/v1/transfers/import */
export async function importCredentials(req: Request, res: Response): Promise<void> {
  const input = readInput(importSchema, req.body, res);
  if (!input) return;
  const authCtx = getAuthContext(req);
  try {
    res.status(201).json(await commitImport(authCtx, input));
  } catch (err) {
    if (isRefusal(err)) await recordRefusedImport(authCtx, err.code);
    sendProblem(res, err, 'Failed to import the file. Nothing was changed');
  }
}
