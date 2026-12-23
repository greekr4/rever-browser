import { useEffect, useLayoutEffect, useState } from 'preact/hooks';
import { Footer, Header } from '../components/header.jsx';
import { Session } from '../lib/session.js';

export default function App({ Component, props, id, route, notice, busy, y }) {
  const [viewer, setViewer] = useState(props.viewer);
  // A page without props of its own keeps the reader of the page before it.
  useLayoutEffect(() => { if (props.viewer !== undefined) setViewer(props.viewer); }, [props]);
  useLayoutEffect(() => {
    if (!id) return;
    scrollTo(0, y);
    document.getElementById('main').focus({ preventScroll: true });
  }, [id]);
  const [title, setTitle] = useState('');
  useEffect(() => setTitle(document.title), [id]);
  return (
    <Session.Provider value={{ viewer, setViewer }}>
      <Header route={route} />
      {busy && <div class="busy" />}
      {notice && <p class="notice" role="status">{notice}</p>}
      <Component key={id} {...props} />
      <Footer />
      <p class="unseen" aria-live="polite">{title}</p>
    </Session.Provider>
  );
}
