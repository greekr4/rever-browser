import { useEffect, useState } from 'preact/hooks';

const FAILED = 'This did not load.';

export async function getJson(path, params = {}, options) {
  const filled = Object.entries(params).filter(([, value]) => value);
  const answer = await fetch(filled.length ? `${path}?${new URLSearchParams(filled)}` : path, options)
    .catch((error) => { throw error instanceof TypeError ? new Error(FAILED) : error; });
  const body = await answer.json().catch(() => null);
  if (!answer.ok) throw new Error((body && body.message) || FAILED);
  return body;
}

/** Data that a part of a page loads after the page is there. */
export function useData(ask, on) {
  const [state, setState] = useState({ data: null, error: null });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let live = true;
    setState({ data: null, error: null });
    ask().then(
      (data) => live && setState({ data, error: null }),
      (error) => live && setState({ data: null, error }),
    );
    return () => { live = false; };
  }, [...on, attempt]);
  return { ...state, retry: () => setAttempt(attempt + 1) };
}
