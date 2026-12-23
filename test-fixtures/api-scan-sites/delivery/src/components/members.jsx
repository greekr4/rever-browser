import { useEffect } from 'preact/hooks';
import { go } from '../lib/router.js';
import { session } from '../state/session.js';

/** A page for people who are logged in. The others log in first and come back. */
export function Members({ children }) {
  const who = session.use();
  useEffect(() => { if (!who) go(`/login?next=${location.pathname}`, { replace: true }); }, [who]);
  return who ? children(who.customer) : <main class="page" />;
}
