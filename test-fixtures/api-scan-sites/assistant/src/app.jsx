import { render } from 'preact';
import { useEffect, useLayoutEffect, useState } from 'preact/hooks';
import { draft, focusMessage } from './lib/draft.js';
import { closeOverlay, inFront, overlay } from './lib/overlay.js';
import { go, usePlace } from './lib/router.js';
import { theme } from './lib/theme.js';
import { Dialog } from './parts/dialog.jsx';
import { Help } from './parts/help.jsx';
import { Icon } from './parts/icons.jsx';
import { Sidebar } from './parts/sidebar.jsx';

const chat = () => import('./pages/chat.jsx');
const routes = [
  [/^\/$/, chat],
  [/^\/c\/(\w+)$/, chat],
  [/^\/settings$/, () => import('./pages/settings.jsx')],
  [/^\/share\/(\w+)$/, () => import('./pages/shared.jsx'), true],
  [/^\/login$/, () => import('./pages/login.jsx'), true],
];

const Lost = () => (
  <main class="blank"><h1>There is nothing here</h1><p>The address may be wrong.</p><div class="buttons"><a class="main" href="/">Start a new chat</a></div></main>
);

const Broken = () => (
  <main class="blank"><h1>This page did not load</h1><p>Check your connection and try again.</p><div class="buttons"><button type="button" class="main" onClick={() => location.reload()}>Try again</button></div></main>
);

/** The pages that were open before. They come back at once. */
const known = new Map();

const find = (path) => routes.map(([pattern, ...rest]) => [path.match(pattern), ...rest]).find(([found]) => found) || [];

function App() {
  const place = usePlace();
  const [page, setPage] = useState(null);
  const [library, setLibrary] = useState(false);
  const look = theme.use();
  const above = overlay.use();
  useEffect(() => { document.documentElement.dataset.theme = look; }, [look]);
  useEffect(() => {
    const key = (event) => event.key === 'Escape' && !inFront() && document.body.classList.remove('drawer');
    addEventListener('keydown', key);
    return () => removeEventListener('keydown', key);
  }, []);
  // What is typed right after a click on New chat belongs to the new one.
  useLayoutEffect(() => {
    let live = true;
    document.body.classList.remove('drawer');
    closeOverlay();
    const [match, load, bare] = find(place.path);
    if (!match) setPage({ View: Lost, turn: place.turn });
    else {
      const show = (View) => live && setPage({ View, id: match[1], turn: place.turn, bare });
      if (known.has(load)) show(known.get(load));
      else load().then((module) => { known.set(load, module.default); return module.default; }, () => Broken).then(show);
    }
    return () => { live = false; };
  }, [place]);

  const openLibrary = async () => {
    document.body.classList.remove('drawer');
    try {
      await import('./parts/library.js');
      setLibrary(true);
    } catch {
      overlay.set(
        <Dialog title="The library did not load" onClose={closeOverlay}>
          <p>Check your connection and try again.</p>
          <div class="buttons"><button type="button" class="main" onClick={() => { closeOverlay(); openLibrary(); }}>Try again</button></div>
        </Dialog>,
      );
    }
  };
  const pick = ({ detail }) => {
    setLibrary(false);
    draft.set(detail);
    if (document.getElementById('message')) setTimeout(focusMessage);
    else go('/');
  };
  const bare = page ? page.bare : find(place.path)[2];
  const view = page && <page.View key={page.turn} id={page.id} />;
  return (
    <>
      {bare ? view : (
        <div class="frame">
          <Sidebar path={place.path} onLibrary={openLibrary} />
          <button type="button" class="round burger" aria-label="Open the side bar" onClick={() => document.body.classList.add('drawer')}><Icon name="menu" /></button>
          <button type="button" class="shade" aria-label="Close the side bar" tabIndex={-1} onClick={() => document.body.classList.remove('drawer')} />
          {view || <main aria-busy="true" />}
        </div>
      )}
      {library && <prompt-library onpick={pick} onleave={() => setLibrary(false)} />}
      <Help />
      {above}
    </>
  );
}

render(<App />, document.getElementById('root'));
