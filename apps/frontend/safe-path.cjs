/**
 * Request path for the log. The link of a public share contains the credential itself, and a query
 * string can hold anything, so neither is logged. Decoding first keeps encoded forms out as well.
 */
function safePath(url) {
  let path = String(url || '/').split(/[?#]/)[0];
  for (let i = 0; i < 3 && path.includes('%'); i++) {
    try {
      path = decodeURIComponent(path);
    } catch {
      break;
    }
  }
  return path
    .replace(/\p{Cc}/gu, '')
    .replace(/(\/share\/+)[^/\s]+/gi, '$1[REDACTED]')
    .replace(/\b(ext|bv|ivs)_[A-Za-z0-9_-]+/g, '$1_[REDACTED]')
    .slice(0, 300);
}

module.exports = { safePath };
