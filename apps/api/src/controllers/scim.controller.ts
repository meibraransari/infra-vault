import type { Request, Response } from 'express';
import { ScimCaller, scimService } from '../services/scim.service';
import { logger } from '../utils/logger';
import { SCIM_CONTENT_TYPE, ScimBody, ScimError, sendScimError } from '../utils/scim-protocol';

/** Answers with the result, or with the refusal in the words of the protocol. */
async function answer(
  req: Request,
  res: Response,
  run: (caller: ScimCaller, body: ScimBody) => Promise<unknown>,
  status = 200,
): Promise<void> {
  try {
    const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? (req.body as ScimBody) : {};
    const result = await run(req.scimContext as ScimCaller, body);
    res.status(status);
    if (status === 204) res.send();
    else res.type(SCIM_CONTENT_TYPE).json(result);
  } catch (err) {
    if (err instanceof ScimError) {
      sendScimError(res, err.status, err.message, err.scimType);
      return;
    }
    logger.error('[SCIM] Request failed', { error: err instanceof Error ? err.name : 'unknown' });
    sendScimError(res, 500, 'The request could not be completed');
  }
}

export const scimServiceProviderConfig = (req: Request, res: Response) =>
  answer(req, res, async () => scimService.getServiceProviderConfig());

export const scimResourceTypes = (req: Request, res: Response) =>
  answer(req, res, async () => scimService.getResourceTypes());

export const scimSchemas = (req: Request, res: Response) => answer(req, res, async () => scimService.getSchemas());

export const scimListUsers = (req: Request, res: Response) =>
  answer(req, res, caller => scimService.listUsers(caller, req.query));

export const scimGetUser = (req: Request, res: Response) =>
  answer(req, res, caller => scimService.getUser(caller, req.params.id));

export const scimCreateUser = (req: Request, res: Response) =>
  answer(req, res, (caller, body) => scimService.createUser(caller, body), 201);

export const scimReplaceUser = (req: Request, res: Response) =>
  answer(req, res, (caller, body) => scimService.replaceUser(caller, req.params.id, body));

export const scimPatchUser = (req: Request, res: Response) =>
  answer(req, res, (caller, body) => scimService.patchUser(caller, req.params.id, body));

export const scimDeleteUser = (req: Request, res: Response) =>
  answer(req, res, caller => scimService.deleteUser(caller, req.params.id), 204);

export const scimListGroups = (req: Request, res: Response) =>
  answer(req, res, caller => scimService.listGroups(caller, req.query));

export const scimGetGroup = (req: Request, res: Response) =>
  answer(req, res, caller => scimService.getGroup(caller, req.params.id));

export const scimCreateGroup = (req: Request, res: Response) =>
  answer(req, res, (caller, body) => scimService.createGroup(caller, body), 201);

export const scimReplaceGroup = (req: Request, res: Response) =>
  answer(req, res, (caller, body) => scimService.replaceGroup(caller, req.params.id, body));

export const scimPatchGroup = (req: Request, res: Response) =>
  answer(req, res, (caller, body) => scimService.patchGroup(caller, req.params.id, body));

export const scimDeleteGroup = (req: Request, res: Response) =>
  answer(req, res, caller => scimService.deleteGroup(caller, req.params.id), 204);
