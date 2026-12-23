import { useEffect, useRef, useState } from 'preact/hooks';
import { onSession, session } from './client.js';
import { listen } from './feed.js';

export function useSession() {
  const [value, set] = useState(session);
  useEffect(() => onSession(set), []);
  return value;
}

/** The answer of a call and what became of it. `again` asks once more. */
export function useLoad(ask, on) {
  const [state, set] = useState({ data: null, error: null });
  const [turn, setTurn] = useState(0);
  useEffect(() => {
    let live = true;
    set((old) => ({ ...old, error: null }));
    Promise.resolve(ask()).then(
      (data) => live && set({ data, error: null }),
      (error) => live && set({ data: null, error }),
    );
    return () => { live = false; };
  }, [...on, turn]);
  return { ...state, set: (data) => set({ data, error: null }), again: () => setTurn((n) => n + 1) };
}

export function useTopic(topic, tell) {
  const last = useRef(tell);
  last.current = tell;
  useEffect(() => (topic ? listen(topic, (message) => last.current(message)) : undefined), [topic]);
}

/** The value once it held still for a moment. */
export function useStill(value, pause) {
  const [still, set] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => set(value), pause);
    return () => clearTimeout(timer);
  }, [value, pause]);
  return still;
}
