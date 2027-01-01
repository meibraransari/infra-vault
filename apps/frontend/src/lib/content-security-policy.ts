interface PolicyOptions {
  /** One-time value of this page view. Only scripts that carry it may run. */
  nonce: string;
  /** Addresses of the API when it is not reached through the address of the web app. */
  apiOrigins: string[];
  isDevelopment: boolean;
}

/**
 * What a page of the web app may load, run and connect to. Text that somebody managed to plant in a
 * page as markup can neither run a script nor send anything to another server.
 */
export function contentSecurityPolicy({ nonce, apiOrigins, isDevelopment }: PolicyOptions): string {
  const ownScripts = ["'self'", `'nonce-${nonce}'`, "'strict-dynamic'"];
  const ownStyles = ["'self'", `'nonce-${nonce}'`];
  const directives: Record<string, string[]> = {
    'default-src': ["'self'"],
    // The development server needs eval() and adds style elements without the one-time value
    'script-src': isDevelopment ? [...ownScripts, "'unsafe-eval'"] : ownScripts,
    'style-src': isDevelopment ? ["'self'", "'unsafe-inline'"] : ownStyles,
    'style-src-attr': ["'unsafe-inline'"], // the components use style attributes
    'img-src': ["'self'", 'data:', 'blob:'],
    'font-src': ["'self'"],
    'connect-src': isDevelopment ? ["'self'", 'ws:', ...apiOrigins] : ["'self'", ...apiOrigins],
    'object-src': ["'none'"],
    'frame-src': ["'none'"],
    'base-uri': ["'none'"],
    'form-action': ["'self'"],
    'frame-ancestors': ["'none'"],
  };
  return Object.entries(directives)
    .map(([name, sources]) => `${name} ${sources.join(' ')}`)
    .join('; ');
}

/** Where the browser finds the API, following the same rules as getApiBase() in api.ts. */
export function findApiOrigins(configured: string | undefined, port: string | undefined, host: string | null): string[] {
  const address = configured?.trim() ?? '';
  const mode = address.toLowerCase();
  if (mode === 'same-origin') return [];
  if (address && mode !== 'auto') {
    const url = URL.parse(address);
    return url && /^https?:$/.test(url.protocol) ? [url.origin] : [];
  }
  // The name comes from the request, so only characters of a host name get into the policy
  const name = /^([a-z0-9.-]+)(:\d+)?$/i.exec(host ?? '')?.[1];
  const apiPort = /^\d+$/.test(port ?? '') ? port : '8081';
  return name ? [`http://${name}:${apiPort}`, `https://${name}:${apiPort}`] : [];
}
