import { useEffect, useState } from 'preact/hooks';

const tellers = new Set();
export function go(path, replace = false) {
  if (path === location.pathname + location.search) return;
  history[replace ? 'replaceState' : 'pushState'](null, '', path);
  scrollTo(0, 0);
  tellers.forEach((tell) => tell());
}
addEventListener('popstate', () => tellers.forEach((tell) => tell()));
addEventListener('click', (event) => {
  const link = event.target.closest && event.target.closest('a[href^="/"]');
  if (!link || event.defaultPrevented || event.metaKey || event.ctrlKey || event.shiftKey || event.button) return;
  event.preventDefault();
  go(link.getAttribute('href'));
});
export function usePath() {
  const [path, set] = useState(location.pathname);
  useEffect(() => {
    const tell = () => set(location.pathname);
    tellers.add(tell);
    return () => tellers.delete(tell);
  }, []);
  return path;
}
