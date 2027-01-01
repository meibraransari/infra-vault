import { AsyncLocalStorage } from 'async_hooks';

export interface RequestMetaContext {
  /** Random id that links log lines, audit records and the client's X-Request-Id response header. */
  requestId?: string;
  ipAddress?: string;
  userAgent?: string;
  /** Set as soon as the audit log says that something in this request was refused. */
  refusalRecorded?: boolean;
}

const storage = new AsyncLocalStorage<RequestMetaContext>();

export function runWithRequestContext<T>(ctx: RequestMetaContext, fn: () => T): T {
  return storage.run(ctx, fn);
}

export function getRequestContext(): RequestMetaContext | undefined {
  return storage.getStore();
}
