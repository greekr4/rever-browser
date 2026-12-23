import { useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';

/** The answer of a call and what became of it. `again` asks once more. */
export function useLoad(ask, on = []) {
  const [state, set] = useState({ data: null, error: null });
  const [turn, setTurn] = useState(0);
  useEffect(() => {
    let live = true;
    set({ data: null, error: null });
    ask().then((data) => live && set({ data, error: null }), (error) => live && set({ data: null, error }));
    return () => { live = false; };
  }, [...on, turn]);
  return { ...state, set: (data) => set({ data, error: null }), again: () => setTurn((n) => n + 1) };
}

/** Closes a menu on Escape and on a click somewhere else. The arrow keys walk through it. */
export function useAway(open, close) {
  const box = useRef(null);
  useLayoutEffect(() => {
    if (!open) return undefined;
    const click = (event) => box.current && !box.current.contains(event.target) && close();
    const key = (event) => {
      if (event.key === 'Escape') {
        close();
        box.current?.querySelector('[aria-expanded]').focus();
      }
      if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
      event.preventDefault();
      const rows = [...box.current.querySelectorAll('[role=option]:not(:disabled), [role=menuitem]')];
      const at = rows.indexOf(document.activeElement);
      rows.at((event.key === 'ArrowDown' ? at + 1 : Math.max(at, 0) - 1) % rows.length)?.focus();
    };
    addEventListener('pointerdown', click);
    addEventListener('keydown', key);
    return () => {
      removeEventListener('pointerdown', click);
      removeEventListener('keydown', key);
    };
  }, [open]);
  return box;
}

/** A ref for a part that opens near the edge of what scrolls. */
export const reveal = (part) => part?.scrollIntoView({ block: 'nearest' });

/** Copies a text and says so for a moment. */
export function useCopy() {
  const [said, say] = useState('');
  const copy = (text) =>
    navigator.clipboard.writeText(text).then(() => say('Copied'), () => say('Could not copy')).then(() => setTimeout(say, 1600, ''));
  return [said, copy];
}
