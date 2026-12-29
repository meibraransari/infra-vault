import { NextFunction, Request, RequestHandler, Response, Router } from 'express';

/**
 * Express 4 does not see rejected promises. Without this wrapper one failing query inside a handler
 * would end the whole process instead of answering that request with an error.
 */
export function asyncRoute(
  handler: (req: Request, res: Response, next: NextFunction) => unknown,
): RequestHandler {
  return (req, res, next) => {
    Promise.resolve()
      .then(() => handler(req, res, next))
      .catch(next);
  };
}

/** A router that wraps every handler and middleware of its routes with asyncRoute(). */
export function asyncRouter(): Router {
  const router = Router();
  for (const method of ['get', 'post', 'put', 'patch', 'delete'] as const) {
    const register = router[method].bind(router) as (path: string, ...handlers: RequestHandler[]) => Router;
    (router as any)[method] = (path: string, ...handlers: RequestHandler[]) =>
      register(path, ...handlers.map(handler => asyncRoute(handler)));
  }
  return router;
}
