import { render } from 'preact';
import { useEffect, useRef, useState } from 'preact/hooks';
import { boot } from './lib/graphql.js';
import { useKeys } from './lib/hooks.js';
import { newIssue } from './lib/issues.js';
import { follow, latest } from './lib/live.js';
import { go, useAddress } from './lib/router.js';
import { loadViewer, loadWorkspace, signOut, useViewer, useWorkspace } from './lib/session.js';
import { notify, overlay, toast, useStore } from './lib/store.js';
import { Empty, Failure } from './parts/dialog.jsx';
import { stateName } from './parts/fields.jsx';
import { Avatar, Icon } from './parts/icons.jsx';
import { MenuHost, openMenu } from './parts/menu.jsx';
import { SignInHost } from './parts/signin.jsx';

const routes = [
  [/^\/team\/([A-Z]+)\/board$/, () => import('./pages/board.jsx')],
  [/^\/team\/([A-Z]+)\/list$/, () => import('./pages/list.jsx')],
  [/^\/team\/([A-Z]+)\/cycles$/, () => import('./pages/cycles.jsx')],
  [/^\/issues$/, () => import('./pages/list.jsx')],
  [/^\/issue\/([A-Z]+-\d+)$/, () => import('./pages/issue.jsx')],
  [/^\/inbox$/, () => import('./pages/inbox.jsx')],
  [/^\/insights$/, () => import('./pages/insights.jsx')],
  [/^\/settings$/, () => import('./pages/settings.jsx')],
  [/^\/login$/, () => import('./pages/login.jsx')],
];
const windows = {
  compose: () => import('./parts/compose.jsx'),
  palette: () => import('./parts/palette.jsx'),
  keys: () => import('./parts/keys.jsx'),
};
const views = [
  ['Urgent work', 'priority=1'],
  ['Bugs nobody has', 'assignee=none&label=bug'],
  ['Everything', ''],
];

const Lost = () => (
  <main class="page"><Empty title="There is no page here"><p>The address may have changed. <a href="/">Go to the board</a></p></Empty></main>
);

function find(path) {
  const [match, open] = routes.map(([pattern, load]) => [path.match(pattern), load]).find(([found]) => found) || [];
  if (!match) return Promise.resolve({ path, View: Lost });
  return open().then((module) => ({ path, View: module.default, name: match[1] }));
}

/** What somebody else did last. */
function Latest() {
  const event = useStore(latest);
  if (!event) return null;
  const { actor, issue, kind } = event;
  const what = {
    state: `moved ${issue.id} to ${stateName(issue.state)}`,
    comment: `wrote on ${issue.id}`,
    assignee: `took ${issue.id}`,
  }[kind];
  return (
    <a class="latest" key={event.id} href={`/issue/${issue.id}`} aria-live="polite">
      <Avatar person={actor} size={20} />
      <span><b>{actor.name}</b> {what}</span>
    </a>
  );
}

function Account({ viewer }) {
  const items = [
    { id: 'issues', name: 'My issues', icon: <Icon name="people" /> },
    { id: 'settings', name: 'Settings', icon: <Icon name="cog" /> },
    { id: 'keys', name: 'Keyboard shortcuts', icon: <Icon name="keys" /> },
    { id: 'out', name: 'Sign out', icon: <Icon name="leave" /> },
  ];
  const run = (id) => ({
    issues: () => go(`/issues?assignee=${viewer.id}`),
    settings: () => go('/settings'),
    keys: () => overlay.set({ name: 'keys' }),
    out: () => signOut().then(() => go(`/team/${boot.team}/board`), (error) => notify(error.message)),
  })[id]();
  return (
    <button type="button" class="account" aria-label="Account" onClick={(event) => openMenu({ anchor: event.currentTarget, label: 'Account', items, picked: [], onPick: run })}>
      <Avatar person={viewer} size={24} />
      <span><b>{viewer.name}</b><small>{viewer.email}</small></span>
    </button>
  );
}

function Side({ path, search }) {
  const viewer = useViewer();
  const space = useWorkspace();
  const link = (href, icon, name, extra) => (
    <a href={href} aria-current={path + search === href || (path === href && !href.startsWith('/issues')) ? 'page' : undefined}><Icon name={icon} />{name}{extra}</a>
  );
  return (
    <nav class="side" aria-label="Workspace">
      <header>
        <a href="/" class="brand">
          <svg viewBox="0 0 32 32" width="22" height="22" aria-hidden="true"><rect width="32" height="32" rx="8" fill="#8a2f62" /><path d="M9 10h14M9 16h9M9 22h5" fill="none" stroke="#fff" stroke-width="2.8" stroke-linecap="round" /><circle cx="22" cy="21" r="3.2" fill="#f3c98b" /></svg>
          {space ? space.name : 'Tracker'}
        </a>
        <button type="button" class="square" aria-label="Search and commands" title="Search and commands" onClick={() => overlay.set({ name: 'palette' })}><Icon name="search" /></button>
        <button type="button" class="square raised" aria-label="New issue" title="New issue" onClick={() => newIssue()}><Icon name="plus" /></button>
      </header>
      <div class="links">
        {link('/inbox', 'inbox', 'Inbox', viewer && viewer.unread > 0 && <em aria-label={`${viewer.unread} unread`}>{viewer.unread}</em>)}
        {viewer && link(`/issues?assignee=${viewer.id}`, 'people', 'My issues')}
        {link('/insights', 'chart', 'Insights')}
        {link('/settings', 'cog', 'Settings')}
        <h2>Views</h2>
        {views.map(([name, query]) => <span key={name}>{link(`/issues${query && `?${query}`}`, 'layers', name)}</span>)}
        {(space ? space.teams : []).map((team) => (
          <section key={team.id} aria-label={team.name}>
            <h2>{team.name}<small>{team.id}</small></h2>
            {link(`/team/${team.id}/board`, 'board', 'Board')}
            {link(`/team/${team.id}/list`, 'list', 'List')}
            {link(`/team/${team.id}/cycles`, 'cycle', 'Cycles')}
          </section>
        ))}
      </div>
      <footer>
        <Latest />
        {viewer ? <Account viewer={viewer} /> : viewer === null && <a class="plain" href={`/login?next=${encodeURIComponent(path + search)}`}>Sign in</a>}
      </footer>
    </nav>
  );
}

function Overlay({ wanted }) {
  const [View, setView] = useState(null);
  const name = wanted && wanted.name;
  useEffect(() => {
    if (!name) { setView(null); return undefined; }
    let live = true;
    windows[name]().then((module) => live && setView(() => module.default));
    return () => { live = false; setView(null); };
  }, [name]);
  return wanted && View && <View {...wanted} />;
}

function Toast() {
  const note = useStore(toast);
  return (
    <div class="toasts" role="status">
      {note && <p key={note}>{note.text}{note.link && <a href={note.link.href} onClick={() => toast.set(null)}>{note.link.name}</a>}</p>}
    </div>
  );
}

function App({ first }) {
  const { path, search } = useAddress();
  const [page, setPage] = useState(first);
  const [side, setSide] = useState(false);
  const [problem, setProblem] = useState(null);
  const wanted = useStore(overlay);
  const space = useWorkspace();
  // The old page stays while the next one loads and must not read its filters.
  const own = useRef(search);
  if (page.path === path) own.current = search;
  const start = () => {
    setProblem(null);
    loadViewer();
    loadWorkspace().catch(setProblem);
  };
  useEffect(start, []);
  useEffect(() => (space ? follow(space.id) : undefined), [space && space.id]);
  useEffect(() => setSide(false), [path, search, wanted]);
  useEffect(() => {
    if (path === '/') { go(`/team/${boot.team}/board`, true); return undefined; }
    if (page.path === path) return undefined;
    let live = true;
    find(path).then((next) => live && setPage(next));
    return () => { live = false; };
  }, [path, search]);
  useKeys({
    c: () => newIssue(),
    '?': () => overlay.set({ name: 'keys' }),
    '/': () => { const field = document.getElementById('find'); return field ? field.focus() : false; },
  });
  useEffect(() => {
    const press = (event) => {
      if (event.key.toLowerCase() !== 'k' || !(event.metaKey || event.ctrlKey)) return;
      event.preventDefault();
      const now = overlay.get() ? overlay.get().name : '';
      // A window with something typed into it stays open.
      if (now === 'compose' || (!now && document.querySelector('[role="dialog"]'))) return;
      overlay.set(now === 'palette' ? null : { name: 'palette' });
    };
    addEventListener('keydown', press);
    return () => removeEventListener('keydown', press);
  }, []);
  if (problem) {
    return problem.code === 'WORKSPACE_DELETED'
      ? <main class="page whole"><Empty title="This workspace was deleted"><p>All of its issues and comments are gone. The owner got a mail with the details.</p></Empty></main>
      : <main class="page whole"><Failure error={problem} again={start} /></main>;
  }
  return (
    <div class={side ? 'shell open' : 'shell'}>
      <Side path={path} search={search} />
      <button type="button" class="square opener" aria-label="Menu" aria-expanded={side} onClick={() => setSide(!side)}><Icon name={side ? 'close' : 'menu'} /></button>
      <page.View key={page.path} name={page.name} params={new URLSearchParams(own.current)} />
      <Overlay wanted={wanted} />
      <SignInHost />
      <MenuHost />
      <Toast />
    </div>
  );
}

const root = document.getElementById('root');
const start = location.pathname === '/' ? `/team/${boot.team}/board` : location.pathname;
if (start !== location.pathname) go(start, true);
find(start).then((first) => render(<App first={first} />, root));
