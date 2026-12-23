import { useEffect, useState } from 'preact/hooks';

/** A value that many components read. */
export function store(value) {
  const readers = new Set();
  return {
    get: () => value,
    set(next) {
      value = next;
      readers.forEach((read) => read(next));
    },
    subscribe(read) {
      readers.add(read);
      return () => readers.delete(read);
    },
  };
}

export function useStore(source) {
  const [, turn] = useState(0);
  useEffect(() => source.subscribe(() => turn((n) => n + 1)), [source]);
  return source.get();
}

export const toast = store(null);
export function notify(text, link) {
  const note = { text, link };
  toast.set(note);
  setTimeout(() => toast.get() === note && toast.set(null), 5000);
}

/** The window that is open: its `name` is `compose`, `palette` or `keys`. */
export const overlay = store(null);
