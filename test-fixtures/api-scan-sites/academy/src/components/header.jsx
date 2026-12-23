import { useEffect, useState } from 'preact/hooks';
import { Link } from '../client/link.jsx';
import { router } from '../client/router.js';
import { useSession } from '../lib/session.js';
import { Down, Glass } from './icons.jsx';

function Account({ viewer }) {
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (!open) return undefined;
    const shut = (event) => { if (event.type === 'click' || event.key === 'Escape') setOpen(false); };
    addEventListener('click', shut);
    addEventListener('keydown', shut);
    return () => { removeEventListener('click', shut); removeEventListener('keydown', shut); };
  }, [open]);
  const leave = async () => {
    await fetch('/api/logout', { method: 'POST' });
    router.forget();
    router.push('/', { notice: 'You are logged out.' });
  };
  return (
    <div class="account">
      <button type="button" aria-expanded={open} aria-haspopup="true" onClick={(event) => { event.stopPropagation(); setOpen(!open); }}>{viewer.name} <Down /></button>
      {open && (
        <div class="menu">
          <Link href="/account">Account</Link>
          <button type="button" onClick={leave}>Log out</button>
        </div>
      )}
    </div>
  );
}

export function Header({ route }) {
  const { viewer } = useSession();
  const [Search, setSearch] = useState(null);
  const [asking, setAsking] = useState(false);
  const ask = () => {
    setAsking(true);
    if (!Search) import('./search.jsx').then((module) => setSearch(() => module.default));
  };
  useEffect(() => {
    const key = (event) => {
      if (event.key !== '/' || event.metaKey || event.ctrlKey || /^(INPUT|TEXTAREA|SELECT)$/.test(event.target.tagName)) return;
      event.preventDefault();
      ask();
    };
    addEventListener('keydown', key);
    return () => removeEventListener('keydown', key);
  });
  return (
    <header class="top">
      <Link href="/" class="brand">Academy</Link>
      <nav aria-label="Main">
        <Link prefetch href="/courses" aria-current={route === '/courses' ? 'page' : undefined}>Courses</Link>
        {viewer && <Link href="/learn" aria-current={route === '/learn' ? 'page' : undefined}>My courses</Link>}
      </nav>
      <button type="button" class="find" onClick={ask}><Glass /> Search</button>
      {viewer ? <Account viewer={viewer} /> : <Link href="/login" class="enter">Log in</Link>}
      {asking && Search && <Search onClose={() => setAsking(false)} />}
    </header>
  );
}

export const Footer = () => (
  <footer class="foot">
    <p class="brand">Academy</p>
    <p>Short courses in craft and nature and history. Made slowly and kept for good.</p>
    <p>You can return a course within 14 days.</p>
  </footer>
);
