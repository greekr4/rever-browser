import { useEffect, useState } from 'preact/hooks';

const listeners = new Set();
const tell = () => listeners.forEach((listener) => listener());
const here = () => location.pathname + location.search;

export function go(address, { replace = false, stay = false } = {}) {
  if (address === here()) {
    if (!stay) scrollTo(0, 0);
    return;
  }
  if (replace) history.replaceState(null, '', address);
  else history.pushState(null, '', address);
  if (!stay) scrollTo(0, 0);
  tell();
}

addEventListener('popstate', tell);
document.addEventListener('click', (event) => {
  const link = event.target.closest && event.target.closest('a[href^="/"]');
  if (!link || event.defaultPrevented || event.button || event.metaKey || event.ctrlKey || event.shiftKey) return;
  event.preventDefault();
  go(link.getAttribute('href'));
});

/** The path and the query of the address bar. */
export function useAddress() {
  const [address, setAddress] = useState(here());
  useEffect(() => {
    const listener = () => setAddress(here());
    listeners.add(listener);
    return () => listeners.delete(listener);
  }, []);
  const [path, query = ''] = address.split('?');
  return { path, query: new URLSearchParams(query) };
}
