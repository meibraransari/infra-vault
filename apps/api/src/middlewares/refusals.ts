/**
 * Refusals belong in the audit log, whichever function decides them. Most functions write an entry
 * that says what exactly was attempted. This adds one for every other request of somebody signed in
 * that is answered with 403, so that no function can forget it.
 */

import { Request, Response } from 'express';
import { getAuthContext } from '../utils/request';
import { getRequestContext } from '../utils/request-context';
import { auditDenial } from './rbac';

export function recordRefusals(req: Request, res: Response): void {
  const sendJson = res.json.bind(res);
  res.json = body => {
    // Being asked to confirm the sign-in is a step on the way, not a refusal
    const isRefused = res.statusCode === 403 && body?.code !== 'REAUTH_REQUIRED';
    if (isRefused && !getRequestContext()?.refusalRecorded) {
      void auditDenial(req, getAuthContext(req), { reason: body?.error, code: body?.code ?? null });
    }
    return sendJson(body);
  };
}
