/**
 * Commands for a terminal that contain stored values. Everybody who may write a credential decides
 * what is in its fields, and somebody else copies the command. So a value must never be able to end
 * the text it stands in, in no usual shell: in PowerShell, typographic quotes count as quotes, too.
 */
const UNQUOTABLE = /['\u2018-\u201b\p{Cc}\p{Zl}\p{Zp}]/u;
const HOST = /^(?:[a-z0-9_][\w.-]*|\[?[\da-f]*:[\da-f:.]+\]?)$/i;
const LOGIN = /^\w[\w.@+-]*$/;
const PORT = /^\d{1,5}$/;

const quote = (text: string): string | null => (text && !UNQUOTABLE.test(text) ? `'${text}'` : null);
const urlPart = (text: string): string =>
  encodeURIComponent(text).replace(/[!'()*]/g, char => `%${char.charCodeAt(0).toString(16).toUpperCase()}`);

/** For names in commands somebody puts together for themself: only quoted if it is needed. */
export const shellArgument = (text: string): string =>
  /^[\w.:/@%+=,][\w.:/@%+=,-]*$/.test(text) ? text : `'${text.replaceAll("'", "'\\''")}'`;

export interface ConnectionCommand {
  label: string;
  command: string;
}

/** Null if the credential is no connection, or one that cannot be written as a harmless command. */
export function buildConnectionCommand(credentialType: string, payload: Record<string, unknown> | null): ConnectionCommand | null {
  const field = (name: string) => (typeof payload?.[name] === 'string' || typeof payload?.[name] === 'number' ? String(payload[name]) : '');
  const [host, username, password, database] = ['host', 'username', 'password', 'database'].map(field);
  const portOr = (standard: string) => field('port') || standard;
  const isReachable = (standard: string) => HOST.test(host) && PORT.test(portOr(standard));

  if (credentialType === 'POSTGRES' && username && database && isReachable('5432')) {
    try {
      const login = [username, ...(password ? [password] : [])].map(urlPart).join(':');
      const address = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
      return { label: 'psql command', command: `psql "postgresql://${login}@${address}:${portOr('5432')}/${urlPart(database)}"` };
    } catch {
      return null;
    }
  }
  if (credentialType === 'MYSQL' && isReachable('3306')) {
    const [login, name] = [quote(username), quote(database)];
    if (!login || !name) return null;
    // Without the password, the program asks for it
    return { label: 'mysql command', command: `mysql -h ${host} -P ${portOr('3306')} -u ${login} -p${quote(password) ?? ''} -D ${name}` };
  }
  if (credentialType === 'REDIS' && isReachable('6379')) {
    const login = username ? quote(username) : '';
    if (login === null) return null;
    const secret = password ? (quote(password) ? ` -a ${quote(password)}` : ' --askpass') : '';
    return { label: 'redis-cli command', command: `redis-cli -h ${host} -p ${portOr('6379')}${login && ` --user ${login}`}${secret}` };
  }
  if (credentialType === 'SSH_KEY' && LOGIN.test(username) && isReachable('22')) {
    return { label: 'ssh command', command: `ssh ${username}@${host}${portOr('22') === '22' ? '' : ` -p ${portOr('22')}`}` };
  }
  return null;
}
