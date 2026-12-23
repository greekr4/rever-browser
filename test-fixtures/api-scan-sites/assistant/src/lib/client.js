import { kept } from './store.js';

export const config = JSON.parse(document.getElementById('config').textContent);
export const session = kept('assistant.session', null);
// Logging in or out counts for every open tab.
addEventListener('storage', ({ key, newValue }) => key === 'assistant.session' && session.set(JSON.parse(newValue)));

const BASE = '/api';

export class Refusal extends Error {
  constructor(status, body) {
    super(body?.message || 'Something went wrong. Try again in a moment.');
    this.status = status;
    this.code = body?.error;
  }
}

async function call(method, path, { data, params, signal } = {}) {
  const pairs = Object.entries(params || {}).filter(([, value]) => value);
  const query = pairs.length ? `?${new URLSearchParams(pairs)}` : '';
  const headers = {};
  const who = session.get();
  if (who) headers.Authorization = `Bearer ${who.token}`;
  let body = data;
  if (data && !(data instanceof FormData)) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(data);
  }
  const answer = await fetch(BASE + path + query, { method, headers, body, signal }).catch((error) => {
    if (signal?.aborted) throw error;
    throw new Refusal(0, { message: 'The connection was lost.' });
  });
  if (answer.ok) return answer;
  if (answer.status === 401 && who) session.set(null);
  throw new Refusal(answer.status, await answer.json().catch(() => null));
}

const read = async (answer) => ((await answer).status === 204 ? null : (await answer).json());

export const get = (path, params) => read(call('GET', path, { params }));
export const post = (path, data) => read(call('POST', path, { data }));
export const put = (path, data) => read(call('PUT', path, { data }));
export const patch = (path, data) => read(call('PATCH', path, { data }));
export const remove = (path, data) => read(call('DELETE', path, { data }));

/** Sends a question and hands out the events of the answer as they arrive. */
export async function* stream(path, data, signal) {
  const answer = await call('POST', path, { data, signal });
  const reader = answer.body.getReader();
  const decoder = new TextDecoder();
  let rest = '';
  for (;;) {
    const { value, done } = await reader.read();
    if (done) return;
    rest += decoder.decode(value, { stream: true });
    const blocks = rest.split('\n\n');
    rest = blocks.pop();
    for (const block of blocks) {
      const field = (name) => block.split('\n').find((line) => line.startsWith(`${name}: `))?.slice(name.length + 2);
      yield { name: field('event'), data: JSON.parse(field('data')) };
    }
  }
}
