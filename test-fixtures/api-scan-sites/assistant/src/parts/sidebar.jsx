import { useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';
import { patch, remove, session } from '../lib/client.js';
import { byDay, drop, find, more, retitle, start, useHistory } from '../lib/history.js';
import { reveal, useAway } from '../lib/hooks.js';
import { closeOverlay, overlay } from '../lib/overlay.js';
import { go } from '../lib/router.js';
import { theme } from '../lib/theme.js';
import { Confirm } from './dialog.jsx';
import { Icon, Mark } from './icons.jsx';
import { Share } from './share.jsx';

function Rename({ title, onSave }) {
  const [name, setName] = useState(title);
  const field = useRef(null);
  const done = useRef(false);
  useLayoutEffect(() => { field.current.focus(); field.current.select(); }, []);
  // Leaving the field saves the name. Enter and Escape leave it too and must count once.
  const finish = (next) => {
    if (done.current) return;
    done.current = true;
    onSave(next);
  };
  return (
    <form class="rename" onSubmit={(event) => { event.preventDefault(); finish(name); }}>
      <input ref={field} aria-label="Name of the chat" value={name} maxLength={80} onInput={(event) => setName(event.target.value)}
        onBlur={() => finish(name)} onKeyDown={(event) => event.key === 'Escape' && finish(title)} />
    </form>
  );
}

function Row({ row, current, onShare, onDelete }) {
  const [open, setOpen] = useState(false);
  const [naming, setNaming] = useState(false);
  const box = useAway(open, () => setOpen(false));
  const pick = (then) => () => { setOpen(false); then(); };
  const save = (next) => {
    const title = next.trim();
    setNaming(false);
    if (!title || title === row.title) return;
    retitle(row.id, title);
    patch(`/chats/${row.id}`, { title }).catch(() => retitle(row.id, row.title));
  };
  if (naming) return <li><Rename title={row.title} onSave={save} /></li>;
  return (
    <li ref={box} class={open ? 'open' : undefined}>
      <a href={`/c/${row.id}`} aria-current={current ? 'page' : undefined}>
        <span>{row.title}</span>
        {row.found && <small>{row.found}</small>}
      </a>
      <button type="button" class="more" aria-label={`More for ${row.title}`} aria-expanded={open} onClick={() => setOpen(!open)}><Icon name="dots" /></button>
      {open && (
        <div class="menu" role="menu" ref={reveal}>
          <button type="button" role="menuitem" onClick={pick(() => setNaming(true))}><Icon name="edit" />Rename</button>
          <button type="button" role="menuitem" onClick={pick(onShare)}><Icon name="share" />Share</button>
          <button type="button" role="menuitem" onClick={pick(onDelete)}><Icon name="trash" />Delete</button>
        </div>
      )}
    </li>
  );
}

function History({ path }) {
  const { rows, next, now, q, busy, error } = useHistory();
  const [text, setText] = useState('');
  const field = useRef(null);
  const end = useRef(null);
  useEffect(() => { start(); }, []);
  useEffect(() => {
    if (text.trim() === q) return undefined;
    const timer = setTimeout(() => find(text.trim()), 280);
    return () => clearTimeout(timer);
  }, [text]);
  useEffect(() => {
    if (!next) return undefined;
    const watch = new IntersectionObserver(([seen]) => seen.isIntersecting && more());
    watch.observe(end.current);
    return () => watch.disconnect();
  }, [next]);
  useEffect(() => {
    const key = (event) => {
      if (event.key.toLowerCase() !== 'k' || !(event.metaKey || event.ctrlKey)) return;
      event.preventDefault();
      document.body.classList.add('drawer');
      field.current.focus();
    };
    addEventListener('keydown', key);
    return () => removeEventListener('keydown', key);
  }, []);
  const share = (row) => overlay.set(<Share chat={row} onClose={closeOverlay} />);
  const erase = (row) => {
    const action = () => remove(`/chats/${row.id}`).then(() => {
      drop(row.id);
      if (path === `/c/${row.id}`) go('/');
    });
    overlay.set(<Confirm title="Delete this chat?" text={`"${row.title}" and its shared link will be gone.`} label="Delete chat" action={action} onClose={closeOverlay} />);
  };
  return (
    <>
      <label class="find">
        <Icon name="search" size={16} />
        <input ref={field} type="search" placeholder="Search chats" aria-label="Search chats" value={text} onInput={(event) => setText(event.target.value)} />
      </label>
      <nav class="history" aria-label="Your chats" aria-busy={busy}>
        {!rows && !error && <ul class="ghosts">{[70, 52, 84, 60, 74, 45].map((width) => <li key={width} style={{ width: `${width}%` }} />)}</ul>}
        {rows && byDay(rows, now).map((group) => (
          <section key={group.name}>
            <h2>{group.name}</h2>
            <ul>{group.rows.map((row) => <Row key={row.id} row={row} current={path === `/c/${row.id}`} onShare={() => share(row)} onDelete={() => erase(row)} />)}</ul>
          </section>
        ))}
        {rows && !rows.length && <p>{q ? `Nothing found for "${q}".` : 'Your chats will show up here.'}</p>}
        {error && <p role="alert">{error.message} <button type="button" onClick={() => find(q)}>Try again</button></p>}
        {next && <p ref={end} class="end">Loading older chats</p>}
      </nav>
    </>
  );
}

function Account({ who }) {
  const [open, setOpen] = useState(false);
  const box = useAway(open, () => setOpen(false));
  return (
    <div class="account" ref={box}>
      <button type="button" aria-expanded={open} aria-haspopup="menu" onClick={() => setOpen(!open)}>
        <span class="face" aria-hidden="true">{who.name[0]}</span>
        <span>{who.name}</span>
      </button>
      {open && (
        <div class="menu up" role="menu">
          <p>{who.email}</p>
          <a role="menuitem" href="/settings" onClick={() => setOpen(false)}><Icon name="gear" />Settings</a>
          <button type="button" role="menuitem" onClick={() => { session.set(null); go('/'); }}><Icon name="leave" />Log out</button>
        </div>
      )}
    </div>
  );
}

export function Sidebar({ path, onLibrary }) {
  const who = session.use();
  const dark = theme.use() === 'dark';
  return (
    <aside class="side">
      <header>
        <a class="brand" href="/"><Mark />Assistant</a>
        <button type="button" class="round shut" aria-label="Close the side bar" onClick={() => document.body.classList.remove('drawer')}><Icon name="close" /></button>
      </header>
      <button type="button" class="wide" onClick={() => go('/')}><Icon name="plus" />New chat</button>
      <button type="button" class="wide" onClick={onLibrary}><Icon name="book" />Prompt library</button>
      {who ? <History key={who.token} path={path} /> : (
        <div class="guest">
          <h2>Keep your chats</h2>
          <p>With an account you find every chat here again. You can also share them and use the Deep model.</p>
          <a class="main" href="/login">Log in</a>
        </div>
      )}
      <footer>
        {who ? <Account who={who} /> : <span class="as">You are a guest</span>}
        <button type="button" class="round" aria-label={dark ? 'Light mode' : 'Dark mode'} title={dark ? 'Light mode' : 'Dark mode'} onClick={() => theme.set(dark ? 'light' : 'dark')}><Icon name={dark ? 'sun' : 'moon'} /></button>
      </footer>
    </aside>
  );
}
