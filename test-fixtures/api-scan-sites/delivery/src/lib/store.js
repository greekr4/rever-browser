import { useEffect, useState } from 'preact/hooks';

function read(key) {
  try {
    return JSON.parse(localStorage.getItem(key));
  } catch {
    return null;
  }
}

/** A value that components follow. With a key it survives a reload. */
export function store(key) {
  let value = key ? read(key) : null;
  const listeners = new Set();
  const get = () => value;
  const set = (next) => {
    value = next;
    if (key && next === null) localStorage.removeItem(key);
    else if (key) localStorage.setItem(key, JSON.stringify(next));
    listeners.forEach((tell) => tell(next));
  };
  const use = () => {
    const [seen, setSeen] = useState(value);
    useEffect(() => {
      listeners.add(setSeen);
      setSeen(value);
      return () => listeners.delete(setSeen);
    }, []);
    return seen;
  };
  return { get, set, use };
}
