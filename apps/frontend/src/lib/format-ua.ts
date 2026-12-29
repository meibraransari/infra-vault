/** Summarize raw HTTP User-Agent headers into compact Browser · OS labels. */
export function summarizeUserAgent(ua: string | null | undefined): string {
  const s = (ua || '').toLowerCase();
  if (!s || s === 'unknown client') return 'Unknown Client';
  if (s.includes('curl/')) return 'curl CLI';
  if (s.includes('node') || s.includes('undici')) return 'Node.js / API Client';

  const has = (...markers: string[]) => markers.some(marker => s.includes(marker));

  // Nearly every browser also claims to be Safari, and Edge also claims to be Chrome,
  // so the specific names are checked first. CriOS, FxiOS and EdgiOS are the iOS builds.
  const browser = has('edg/', 'edga/', 'edgios/')
    ? 'Edge'
    : has('chrome/', 'crios/')
      ? 'Chrome'
      : has('firefox/', 'fxios/')
        ? 'Firefox'
        : has('safari/')
          ? 'Safari'
          : 'Browser';

  // iPhone and iPad also say "like Mac OS X", and Android also says "Linux".
  const os = has('windows')
    ? 'Windows'
    : has('iphone', 'ipad', 'ipod')
      ? 'iOS'
      : has('mac os', 'macintosh')
        ? 'macOS'
        : has('android')
          ? 'Android'
          : has('linux')
            ? 'Linux'
            : 'Device';

  return `${browser} · ${os}`;
}
