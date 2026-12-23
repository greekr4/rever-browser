import { useState } from 'preact/hooks';
import { router } from './router.js';

const FAILED = 'Something went wrong. Try again in a moment.';

function encodeReply(args) {
  if (!(args[0] instanceof FormData)) return JSON.stringify(args);
  const body = new FormData();
  args[0].forEach((value, name) => body.append(`1_${name}`, value));
  body.append('0', '["$K1"]');
  return body;
}

// The answer comes in rows. Row 0 names the row that holds the result.
function decodeRows(text) {
  const rows = new Map(text.split('\n').filter(Boolean).map((row) => {
    const at = row.indexOf(':');
    return [row.slice(0, at), JSON.parse(row.slice(at + 1))];
  }));
  return rows.get(rows.get('0').a.slice(2));
}

/** A function of the server. It is called at the address of the page that is open. */
export const createServerReference = (id) => async (...args) => {
  const answer = await fetch(location.pathname + location.search, {
    method: 'POST',
    headers: { accept: 'text/x-component', 'next-action': id },
    body: encodeReply(args),
  });
  if (answer.status === 401) {
    location.href = `/login?next=${encodeURIComponent(location.pathname)}`;
    throw new Error('Log in to go on.');
  }
  if (!answer.ok) throw new Error(FAILED);
  const result = decodeRows(await answer.text());
  router.forget();
  const target = answer.headers.get('x-action-redirect');
  if (target) router.push(target, { notice: result.message });
  return result;
};

/** The state of a call: whether it runs and what it said. */
export function useAction(action) {
  const [state, setState] = useState({ busy: false, result: null });
  const run = async (...args) => {
    setState({ busy: true, result: null });
    const result = await action(...args).catch((error) => ({
      ok: false,
      message: error instanceof TypeError ? FAILED : error.message,
    }));
    setState({ busy: false, result });
    return result;
  };
  return { ...state, run };
}
