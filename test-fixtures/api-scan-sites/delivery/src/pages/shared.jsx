import { getShared } from '../services/tracking.js';
import { usePolling, useTitle } from '../lib/hooks.js';
import { Trip } from '../components/trip.jsx';

export default function Shared({ name: token }) {
  useTitle('Follow a bike');
  const { data, error } = usePolling(() => getShared(token), (trip) => trip.status === 'delivered', [token]);
  if (!data) return <main class="page trip-page">{error ? <div class="lost"><h1>This link is cold</h1><p>{error.message}</p><a class="main" href="/">Order something yourself</a></div> : <div class="trip" aria-busy="true"><div class="ghost map" /><div class="ghost" /></div>}</main>;
  return (
    <main class="page trip-page">
      <Trip trip={data} title="A friend shares dinner with you"><a class="second" href="/">Get hungry too</a></Trip>
    </main>
  );
}
