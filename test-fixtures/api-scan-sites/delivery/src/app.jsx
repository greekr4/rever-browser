import { useEffect } from 'preact/hooks';
import { lazy } from './lib/lazy.jsx';
import { useAddress } from './lib/router.js';
import { useTitle } from './lib/hooks.js';
import { panel } from './state/basket.js';
import { Drawer } from './components/drawer.jsx';
import { Header } from './components/header.jsx';
import Home from './pages/home.jsx';

const routes = [
  [/^\/$/, Home],
  [/^\/area\/([\w-]+)$/, lazy(() => import('./pages/area.jsx'))],
  [/^\/place\/([\w-]+)$/, lazy(() => import('./pages/place.jsx'))],
  [/^\/checkout$/, lazy(() => import('./pages/checkout.jsx'))],
  [/^\/login$/, lazy(() => import('./pages/login.jsx'))],
  [/^\/orders$/, lazy(() => import('./pages/orders.jsx'))],
  [/^\/account$/, lazy(() => import('./pages/account.jsx'))],
  [/^\/track\/(\w+)$/, lazy(() => import('./pages/track.jsx'))],
  [/^\/t\/(\w+)$/, lazy(() => import('./pages/shared.jsx'))],
];

function Lost() {
  useTitle('Page not found');
  return <main class="page lost"><h1>Nothing on this plate</h1><p>There is no page at this address.</p><a class="main" href="/">Back to the start</a></main>;
}

export function App() {
  const { path, query } = useAddress();
  const [match, View] = routes.map(([pattern, view]) => [path.match(pattern), view]).find(([found]) => found) || [[], Lost];
  useEffect(() => panel.set(null), [path]);
  return (
    <>
      <Header path={path} />
      <View key={path} name={match[1]} query={query} />
      <Drawer path={path} />
      <footer class="foot">
        <div>
          <b>Delivery</b>
          <p>We bring dinner from the kitchens of the town. Every order rides on a bike.</p>
          <p>Allergies? Write a note with the dish and the kitchen will call you.</p>
        </div>
      </footer>
    </>
  );
}
