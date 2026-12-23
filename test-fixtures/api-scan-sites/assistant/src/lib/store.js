import { useLayoutEffect, useState } from 'preact/hooks';

/** A value that several parts of the page share. */
export function store(value) {
  const tellers = new Set();
  return {
    get: () => value,
    set(next) {
      value = typeof next === 'function' ? next(value) : next;
      tellers.forEach((tell) => tell());
    },
    use() {
      const [, draw] = useState(0);
      useLayoutEffect(() => {
        const tell = () => draw((n) => n + 1);
        tellers.add(tell);
        return () => tellers.delete(tell);
      }, []);
      return value;
    },
  };
}

/** A store that survives a reload. */
export function kept(name, standard) {
  const saved = localStorage.getItem(name);
  const all = store(saved === null ? standard : JSON.parse(saved));
  return {
    ...all,
    set(next) {
      all.set(next);
      if (all.get() === null) localStorage.removeItem(name);
      else localStorage.setItem(name, JSON.stringify(all.get()));
    },
  };
}
