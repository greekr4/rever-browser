import { runtime } from '../lib/runtime.js';
import { decode } from '../lib/msgpack.js';
import { session } from '../state/session.js';

export class Refusal extends Error {
  constructor(status, body) {
    super((body && body.message) || 'Something went wrong. Try again.');
    this.status = status;
    this.code = body && body.error;
  }
}

async function read(answer) {
  if (answer.status === 204) return null;
  const type = answer.headers.get('content-type') || '';
  if (type.includes('msgpack')) return decode(await answer.arrayBuffer());
  return answer.json().catch(() => null);
}

/** A client for one of our services. Its address comes from the runtime settings. */
export function service(name, { signed = false } = {}) {
  async function call(method, path, { params, data, headers = {}, signal } = {}) {
    const url = new URL(runtime().services[name] + path);
    Object.entries(params || {}).forEach(([key, value]) => {
      if (value !== undefined && value !== null && value !== '') url.searchParams.set(key, value);
    });
    const known = signed && session.get();
    if (known) headers.Authorization = `Bearer ${known.token}`;
    if (data) headers['Content-Type'] = 'application/json';
    let answer;
    try {
      answer = await fetch(url, { method, headers, signal, body: data && JSON.stringify(data) });
    } catch (error) {
      if (error.name === 'AbortError') throw error;
      throw new Refusal(0, { message: 'You seem to be offline. Try again in a moment.' });
    }
    const body = await read(answer);
    if (answer.ok) return body;
    if (answer.status === 401 && known) session.set(null);
    throw new Refusal(answer.status, body);
  }
  return {
    get: (path, params, options) => call('GET', path, { params, ...options }),
    post: (path, data, options) => call('POST', path, { data, ...options }),
    put: (path, data) => call('PUT', path, { data }),
    patch: (path, data) => call('PATCH', path, { data }),
    remove: (path) => call('DELETE', path),
  };
}
