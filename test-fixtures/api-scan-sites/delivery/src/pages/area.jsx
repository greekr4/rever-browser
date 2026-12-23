import { getKitchens, getPlaces } from '../services/catalog.js';
import { useNear, usePages, useRequest, useTitle } from '../lib/hooks.js';
import { many } from '../lib/format.js';
import { go } from '../lib/router.js';
import { address } from '../state/session.js';
import { Ghosts, Trouble } from '../components/bits.jsx';
import { Food } from '../components/food.jsx';
import { PlaceCard } from '../components/place-card.jsx';

const sorts = [['', 'Recommended'], ['rating', 'Best rating'], ['time', 'Fastest first'], ['fee', 'Lowest delivery fee']];

export default function Area({ name: area, query }) {
  const kitchen = query.get('kitchen') || '';
  const sort = query.get('sort') || '';
  const open = query.get('open') || '';
  const to = address.use();
  const kitchens = useRequest(getKitchens, []);
  const list = usePages((cursor) => getPlaces({ area, kitchen, sort, open, cursor }), 'places', [area, kitchen, sort, open]);
  // A page that failed waits for a person and not for the next scroll.
  const end = useNear(() => !list.error && list.more());
  const known = list.first && list.first.area;
  useTitle(known && `Food in ${known.name}`);

  const filter = (name, value) => {
    const next = new URLSearchParams(query);
    if (value) next.set(name, value);
    else next.delete(name);
    const text = next.toString();
    go(`/area/${area}${text && `?${text}`}`, { replace: true, stay: true });
  };
  if (list.error && list.error.status === 404) {
    return <main class="page lost"><h1>We are not there yet</h1><p>{list.error.message} Try another address.</p><a class="main" href="/">Change the address</a></main>;
  }
  return (
    <main class="page">
      <h1>{to && to.area === area ? `Who rides to ${to.line}` : known ? `Kitchens for ${known.name}` : 'Kitchens near you'}</h1>
      <div class="chips" role="group" aria-label="Kitchen">
        <button type="button" aria-pressed={!kitchen} onClick={() => filter('kitchen', '')}>All kitchens</button>
        {kitchens.data && kitchens.data.kitchens.map((one, n) => (
          <button type="button" key={one.id} aria-pressed={kitchen === one.id} onClick={() => filter('kitchen', kitchen === one.id ? '' : one.id)}>
            <span><Food art={one.art} tone={n} /></span>{one.name}
          </button>
        ))}
      </div>
      <div class="bar">
        <p role="status">{list.first ? `${many(list.first.total, 'place')} for you` : 'Looking for places'}</p>
        <label class="tick"><input type="checkbox" checked={open === 'true'} onChange={(event) => filter('open', event.target.checked && 'true')} />Open now</label>
        <label class="sort">Sort by<select value={sort} onChange={(event) => filter('sort', event.target.value)}>{sorts.map(([id, name]) => <option key={id} value={id}>{name}</option>)}</select></label>
      </div>
      <div class={list.busy && list.rows.length && !list.next ? 'places dim' : 'places'}>
        {list.rows.map((place) => <PlaceCard key={place.slug} place={place} />)}
        {list.busy && !list.rows.length && <Ghosts count={6} kind="card" />}
      </div>
      {list.error && <Trouble error={list.error} retry={list.retry} />}
      {list.first && !list.rows.length && <p class="nothing">No open kitchen of this kind rides here tonight. Try another one.</p>}
      {list.next && <button type="button" class="second more" ref={end} disabled={list.busy} onClick={list.more}>Show more places</button>}
    </main>
  );
}
