import { useEffect, useRef, useState } from 'preact/hooks';

/** The answer of a call and what became of it. The old answer stays until the new one is here. */
export function useLoad(ask, on) {
  const [state, set] = useState({ data: null, error: null, busy: true });
  const [turn, setTurn] = useState(0);
  useEffect(() => {
    let live = true;
    set((old) => ({ ...old, error: null, busy: true }));
    Promise.resolve(ask()).then(
      (data) => live && set({ data, error: null, busy: false }),
      (error) => live && set({ data: null, error, busy: false }),
    );
    return () => { live = false; };
  }, [...on, turn]);
  return {
    ...state,
    patch: (change) => set((old) => (old.data ? { ...old, data: change(old.data) } : old)),
    again: () => setTurn((n) => n + 1),
  };
}

const typing = (target) => target.closest && target.closest('input, textarea, select, [role="dialog"]');

/** Single key shortcuts. They rest while somebody types or a window is open. */
export function useKeys(keys) {
  const last = useRef(keys);
  last.current = keys;
  useEffect(() => {
    const press = (event) => {
      if (event.metaKey || event.ctrlKey || event.altKey || typing(event.target)) return;
      if (document.querySelector('[role="dialog"]')) return;
      const run = last.current[event.key.length === 1 ? event.key.toLowerCase() : event.key];
      if (run && run(event) !== false) event.preventDefault();
    };
    addEventListener('keydown', press);
    return () => removeEventListener('keydown', press);
  }, []);
}

export function useTitle(title) {
  useEffect(() => { document.title = title || 'Tracker'; }, [title]);
}
