import { render } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import { first, router } from './router.js';

function Root({ App, start }) {
  const [view, setView] = useState(start);
  useEffect(() => router.listen(setView), []);
  return <App {...view} />;
}

first().then(({ App, view }) => render(<Root App={App} start={view} />, document.getElementById('__next')));
