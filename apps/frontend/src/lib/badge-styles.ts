/**
 * Maps an AuditLog action name to a semantic badge class for fast security triage.
 */
export function getAuditActionBadgeClass(action?: string | null): string {
  const upper = (action || '').toUpperCase();
  if (!upper) return 'badge badge-primary';

  if (
    upper.includes('DELETE') ||
    upper.includes('PURGE') ||
    upper.includes('DENIED') ||
    upper.includes('FAILED') ||
    upper.includes('LOCKED') ||
    upper.includes('BLOCKED') ||
    upper.includes('REJECTED') ||
    upper.includes('REFUSED') ||
    upper.includes('REUSE') ||
    upper.includes('DEPROVISION') ||
    upper.includes('KICK') ||
    upper.includes('REVOKED_GLOBAL') ||
    upper.includes('CLEAN_ALL') ||
    upper.includes('REMOVE')
  ) {
    return 'badge badge-error';
  }

  if (
    upper.includes('RESTORE') ||
    upper.includes('APPROVE') ||
    upper.includes('VERIFY') ||
    upper.includes('ENABLED') ||
    upper.includes('REACTIVATE') ||
    upper.includes('VERSION_ACTIVATE') ||
    upper === 'LOGIN' ||
    upper === 'REGISTER'
  ) {
    return 'badge badge-success';
  }

  if (
    upper.includes('UPDATE') ||
    upper.includes('RENAME') ||
    upper.includes('ROTATE') ||
    upper.includes('REVOKE') ||
    upper.includes('SHARE') ||
    upper.includes('JIT') ||
    upper.includes('RESET') ||
    upper.includes('DIGEST') ||
    upper.includes('DISABLED') ||
    upper.includes('EXPIRE') ||
    upper === 'CREDENTIAL_EXPORT'
  ) {
    return 'badge badge-warning';
  }

  return 'badge badge-primary';
}
