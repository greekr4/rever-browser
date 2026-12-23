import { useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';
import { runtime } from './runtime.js';

/** What a call gave or why it failed. `retry` asks once more. */
export function useRequest(ask, inputs) {
  const [state, setState] = useState({ data: null, error: null });
  const [turn, setTurn] = useState(0);
  useEffect(() => {
    let live = true;
    setState((old) => ({ data: old.data, error: null }));
    ask().then(
      (data) => live && setState({ data, error: null }),
      (error) => live && setState({ data: null, error }),
    );
    return () => { live = false; };
  }, [...inputs, turn]);
  return { ...state, retry: () => setTurn((n) => n + 1) };
}

/** Rows that come page by page behind a cursor. */
export function usePages(ask, name, inputs) {
  const [state, setState] = useState({ rows: [], next: null, first: null, error: null });
  const [busy, setBusy] = useState(true);
  const round = useRef(0);
  const load = (cursor) => {
    const mine = round.current;
    setBusy(true);
    ask(cursor).then((page) => {
      if (mine !== round.current) return;
      setState((old) => ({
        rows: cursor ? [...old.rows, ...page[name]] : page[name],
        next: page.next,
        first: cursor ? old.first : page,
        error: null,
      }));
      setBusy(false);
    }, (error) => {
      if (mine !== round.current) return;
      setState((old) => ({ ...old, error }));
      setBusy(false);
    });
  };
  useEffect(() => {
    round.current += 1;
    load();
    return () => { round.current += 1; };
  }, inputs);
  return {
    ...state,
    busy,
    more: () => !busy && state.next && load(state.next),
    retry: () => load(state.rows.length ? state.next : undefined),
  };
}

/** The same question every few seconds until the answer says that it is over. */
export function usePolling(ask, isOver, inputs) {
  const [state, setState] = useState({ data: null, error: null });
  useEffect(() => {
    let timer = 0;
    let live = true;
    const turn = () => ask().then((data) => {
      if (!live) return;
      setState({ data, error: null });
      if (!isOver(data)) timer = setTimeout(turn, runtime().trackEveryMs);
    }, (error) => {
      if (!live) return;
      setState((old) => ({ data: old.data, error }));
      if (!error.status) timer = setTimeout(turn, runtime().trackEveryMs * 2);
    });
    turn();
    return () => { live = false; clearTimeout(timer); };
  }, inputs);
  return state;
}

/** Tells when an element comes near the screen. */
export function useNear(tell) {
  const mark = useRef(null);
  const last = useRef(tell);
  last.current = tell;
  useEffect(() => {
    if (!mark.current) return undefined;
    const watch = new IntersectionObserver((entries) => entries.some((entry) => entry.isIntersecting) && last.current(), { rootMargin: '160px' });
    watch.observe(mark.current);
    return () => watch.disconnect();
  });
  return mark;
}

export function useTitle(title) {
  useEffect(() => { document.title = title || 'Delivery'; }, [title]);
}

export function useEscape(close) {
  const last = useRef(close);
  last.current = close;
  useLayoutEffect(() => {
    const press = (event) => event.key === 'Escape' && last.current();
    addEventListener('keydown', press);
    return () => removeEventListener('keydown', press);
  }, []);
}

/** The element that takes the focus when it appears. */
export function useFocus() {
  const target = useRef(null);
  useEffect(() => target.current.focus(), []);
  return target;
}
