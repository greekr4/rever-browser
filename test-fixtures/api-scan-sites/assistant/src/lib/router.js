import { store } from './store.js';

// `turn` grows with each step of the visitor. A page that only corrects its own address
// keeps its turn and stays as it is.
const place = store({ path: location.pathname, turn: 0 });

const arrive = (step) => place.set(({ turn }) => ({ path: location.pathname, turn: turn + step }));

export function go(path) {
  history.pushState(null, '', path);
  arrive(1);
}
export function redirect(path) {
  history.replaceState(null, '', path);
  arrive(1);
}
export function rename(path) {
  history.replaceState(null, '', path);
  arrive(0);
}
export const usePlace = place.use;

addEventListener('popstate', () => arrive(1));
addEventListener('click', (event) => {
  const link = event.target.closest?.('a[href^="/"]');
  if (!link || link.target || event.defaultPrevented || event.metaKey || event.ctrlKey || event.shiftKey || event.button) return;
  event.preventDefault();
  go(link.getAttribute('href'));
});
