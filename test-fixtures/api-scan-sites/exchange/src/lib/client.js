import { hmac } from './hash.js';

export const boot = JSON.parse(document.getElementById('boot').textContent);
const STORE = 'exchange.session';
const listeners = new Set();

export let session = JSON.parse(localStorage.getItem(STORE) || 'null');
let drift = null;

export function setSession(next) {
  session = next;
  if (next) localStorage.setItem(STORE, JSON.stringify(next));
  else localStorage.removeItem(STORE);
  listeners.forEach((tell) => tell(session));
}
export function onSession(tell) {
  listeners.add(tell);
  return () => listeners.delete(tell);
}

export class Refusal extends Error {
  constructor(status, body) {
    super((body && body.message) || 'Something went wrong. Try again.');
    this.status = status;
    this.code = body && body.error;
  }
}

const query = (fields) => {
  const pairs = Object.entries(fields || {}).filter(([, value]) => value !== undefined && value !== null && value !== '');
  return pairs.length ? `?${new URLSearchParams(pairs)}` : '';
};

async function send(method, path, { params, data, signed, signal } = {}) {
  const url = new URL(boot.base + path + query(params));
  const body = data === undefined ? undefined : JSON.stringify(data);
  const headers = {};
  if (body) headers['Content-Type'] = 'application/json';
  if (signed) {
    if (!session) throw new Refusal(401, { message: 'Log in first.' });
    const stamp = String(Date.now() + (await clock()));
    headers['X-Access-Key'] = session.accessKey;
    headers['X-Timestamp'] = stamp;
    headers['X-Signature'] = hmac(session.secretKey, stamp + method + url.pathname + url.search + (body || ''));
  }
  const answer = await fetch(url, { method, headers, body, signal });
  const reply = answer.status === 204 ? null : await answer.json().catch(() => null);
  if (!answer.ok) {
    if (answer.status === 401 && signed) setSession(null);
    throw new Refusal(answer.status, reply);
  }
  return reply;
}

// A signature holds for a few seconds of the server's clock and not of this one.
function clock() {
  drift = drift || send('GET', '/time').then((now) => now.serverTime - Date.now(), () => 0);
  return drift;
}

export const get = (path, params, options) => send('GET', path, { params, ...options });
export const post = (path, data, options) => send('POST', path, { data, ...options });
export const remove = (path, options) => send('DELETE', path, options);
