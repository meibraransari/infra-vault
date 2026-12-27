import { AsyncLocalStorage } from 'async_hooks';

export interface RequestMetaContext {
  ipAddress?: string;
  userAgent?: string;
}

const storage = new AsyncLocalStorage<RequestMetaContext>();

export function runWithRequestContext<T>(ctx: RequestMetaContext, fn: () => T): T {
  return storage.run(ctx, fn);
}

export function getRequestContext(): RequestMetaContext | undefined {
  return storage.getStore();
}
