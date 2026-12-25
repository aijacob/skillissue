// Network access. Downloads are held in memory, size capped, and never
// written to disk or run. Only https is allowed, except for localhost.
import { execFile } from 'node:child_process';

export class FetchError extends Error {
  constructor(message, { status, url, cause } = {}) {
    super(message);
    this.status = status;
    this.url = url;
    this.cause = cause;
  }
}

const UA = 'skillissue (+https://github.com/aijacob/skillissue)';

export function assertAllowedUrl(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    throw new FetchError(`Not a valid URL: ${url}`, { url });
  }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && local)) {
    throw new FetchError(`Refusing to fetch over ${u.protocol.replace(':', '')}. Only https sources are checked.`, { url });
  }
  return u;
}

async function viaFetch(url, { maxBytes, timeoutMs, headers }) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      redirect: 'follow',
      signal: ctrl.signal,
      headers: { 'user-agent': UA, accept: '*/*', ...headers },
    });
    if (!res.ok) {
      try {
        await res.body?.cancel();
      } catch {
        // nothing to release
      }
      return { status: res.status, bytes: null, finalUrl: res.url };
    }
    const chunks = [];
    let total = 0;
    if (res.body) {
      for await (const chunk of res.body) {
        total += chunk.length;
        if (total > maxBytes) {
          ctrl.abort();
          throw new FetchError(`Download is larger than the ${Math.round(maxBytes / 1024 / 1024)} MB limit`, { url });
        }
        chunks.push(Buffer.from(chunk));
      }
    }
    return { status: res.status, bytes: Buffer.concat(chunks), finalUrl: res.url };
  } finally {
    clearTimeout(timer);
  }
}

// Some environments (corporate proxies, agent sandboxes) route traffic in a
// way Node's built-in fetch does not follow but curl does. curl is called
// with an argument list, never through a shell.
function viaCurl(url, { maxBytes, timeoutMs, headers }) {
  return new Promise((resolve, reject) => {
    const args = [
      '-sS', '-L', '--proto', '=https,http', '--proto-redir', '=https', '--max-redirs', '5',
      '--max-time', String(Math.ceil(timeoutMs / 1000)),
      '--max-filesize', String(maxBytes),
      '-A', UA, '-o', '-', '-w', '\n%{http_code}',
    ];
    for (const [k, v] of Object.entries(headers || {})) args.push('-H', `${k}: ${v}`);
    args.push('--', url);
    execFile('curl', args, { encoding: 'buffer', maxBuffer: maxBytes + 4096, windowsHide: true }, (err, stdout) => {
      if (err && !(stdout && stdout.length)) {
        reject(new FetchError(`Could not reach ${new URL(url).hostname}`, { url, cause: err }));
        return;
      }
      const nl = stdout.lastIndexOf(0x0a);
      const status = parseInt(stdout.subarray(nl + 1).toString('latin1'), 10) || 0;
      const body = stdout.subarray(0, Math.max(0, nl));
      if (status >= 200 && status < 300) resolve({ status, bytes: body, finalUrl: url });
      else resolve({ status, bytes: null, finalUrl: url });
    });
  });
}

// Returns { status, bytes, finalUrl }. bytes is null for a non-2xx answer.
export async function fetchBytes(url, opts = {}) {
  assertAllowedUrl(url);
  const o = { maxBytes: 150 * 1024 * 1024, timeoutMs: 30000, headers: {}, ...opts };
  if (typeof o.fetchImpl === 'function') return o.fetchImpl(url, o);
  // Node's built-in fetch ignores HTTPS_PROXY unless told otherwise, while
  // curl follows it. Behind a proxy, try curl first.
  const env = process.env;
  const proxied = !!(env.HTTPS_PROXY || env.https_proxy) && !env.NODE_USE_ENV_PROXY;
  const order = proxied ? [viaCurl, viaFetch] : [viaFetch, viaCurl];
  let first;
  for (const fn of order) {
    try {
      return await fn(url, o);
    } catch (err) {
      if (err instanceof FetchError && /larger than/.test(err.message)) throw err;
      first ||= err;
    }
  }
  const host = new URL(url).hostname;
  const why = first?.name === 'AbortError' ? 'timed out' : first?.cause?.code || first?.code || 'network error';
  throw new FetchError(`Could not reach ${host} (${why})`, { url, cause: first });
}

export async function fetchJson(url, opts = {}) {
  const res = await fetchBytes(url, { maxBytes: 8 * 1024 * 1024, ...opts });
  if (!res.bytes) return { status: res.status, json: null };
  try {
    return { status: res.status, json: JSON.parse(res.bytes.toString('utf8')) };
  } catch {
    return { status: res.status, json: null };
  }
}

export function githubToken(env = process.env) {
  const t = env.GITHUB_TOKEN || env.GH_TOKEN || '';
  // Placeholders injected by sandboxes are not real tokens.
  return /^(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{20,}$/.test(t) ? t : '';
}

export function codeloadBase(env = process.env) {
  return (env.SKILLISSUE_CODELOAD_URL || 'https://codeload.github.com').replace(/\/+$/, '');
}

export function githubApiBase(env = process.env) {
  return (env.SKILLISSUE_GITHUB_API_URL || 'https://api.github.com').replace(/\/+$/, '');
}
