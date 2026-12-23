import { store, useStore } from './store.js';

const read = () => ({ path: location.pathname, search: location.search });
const address = store(read());

export function go(href, replace = false) {
  history[replace ? 'replaceState' : 'pushState'](null, '', href);
  address.set(read());
}
/** Changes some parameters of the address and keeps the others. */
export function setParams(changes) {
  const params = new URLSearchParams(location.search);
  for (const [name, value] of Object.entries(changes)) {
    if (value === null || value === undefined || value === '') params.delete(name);
    else params.set(name, value);
  }
  const text = params.toString();
  go(location.pathname + (text ? `?${text}` : ''), true);
}
export const useAddress = () => useStore(address);

addEventListener('popstate', () => address.set(read()));
addEventListener('click', (event) => {
  const link = event.target.closest && event.target.closest('a[href^="/"]');
  if (!link || event.defaultPrevented || event.metaKey || event.ctrlKey || event.shiftKey || event.button) return;
  event.preventDefault();
  go(link.getAttribute('href'));
});
