/** Summarize raw HTTP User-Agent headers into compact Browser · OS labels. */
export function summarizeUserAgent(ua: string): string {
  const s = (ua || '').toLowerCase();
  if (!s || s === 'unknown client') return 'Unknown Client';
  if (s.includes('curl/')) return 'curl CLI';
  if (s.includes('node') || s.includes('undici')) return 'Node.js / API Client';
  const browser = s.includes('edg/')
    ? 'Edge'
    : s.includes('chrome/') || s.includes('crios/')
      ? 'Chrome'
      : s.includes('firefox/')
        ? 'Firefox'
        : s.includes('safari/') && !s.includes('chrome')
          ? 'Safari'
          : 'Browser';
  const os = s.includes('windows')
    ? 'Windows'
    : s.includes('mac os') || s.includes('macintosh')
      ? 'macOS'
      : s.includes('android')
        ? 'Android'
        : s.includes('iphone') || s.includes('ipad')
          ? 'iOS'
          : s.includes('linux')
            ? 'Linux'
            : 'Device';
  return `${browser} · ${os}`;
}
