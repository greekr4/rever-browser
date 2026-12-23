import { useState } from 'preact/hooks';
import { getMenu } from '../services/catalog.js';
import { useRequest, useTitle } from '../lib/hooks.js';
import { fee, minutes, money } from '../lib/format.js';
import { lazy } from '../lib/lazy.jsx';
import { address } from '../state/session.js';
import { Basket } from '../components/basket.jsx';
import { Ghosts, Rating, Trouble } from '../components/bits.jsx';
import { Food } from '../components/food.jsx';
import { Back, Bike, Clock, Flame, Leaf, Plus } from '../components/icons.jsx';

const DishDialog = lazy(() => import('../components/dish-dialog.jsx'));
const Reviews = lazy(() => import('../components/reviews.jsx'));

function Dish({ dish, closed, onOpen }) {
  return (
    <button type="button" class="dish" disabled={closed} onClick={() => onOpen(dish)}>
      <span class="text">
        <b>{dish.name}</b>
        <span>{dish.text}</span>
        <span class="price">{money(dish.price)}{dish.vegetarian && <i title="Vegetarian"><Leaf size={16} /></i>}{dish.hot && <i class="hot" title="Hot"><Flame size={16} /></i>}{dish.popular && <em>Popular</em>}</span>
      </span>
      <span class="picture"><Food art={dish.art} tone={dish.tone} />{!closed && <span class="plus"><Plus size={18} /></span>}</span>
    </button>
  );
}

/** The picture of the place and two dishes that look different. */
function covers({ place, sections }) {
  const all = [place, ...sections.flatMap((section) => section.dishes)];
  return all.filter((one, n) => all.findIndex((other) => other.art === one.art) === n).slice(0, 3);
}

export default function Place({ name: slug }) {
  const { data, error, retry } = useRequest(() => getMenu(slug), [slug]);
  const [tab, setTab] = useState('menu');
  const [dish, setDish] = useState(null);
  const to = address.use();
  const place = data && data.place;
  useTitle(place && place.name);
  const jump = (event, id) => {
    event.preventDefault();
    document.getElementById(id).scrollIntoView({ behavior: 'smooth' });
  };
  if (error) {
    return <main class="page lost"><h1>This table is empty</h1><Trouble error={error} retry={error.status === 404 ? undefined : retry} /><a class="main" href="/">Find another place</a></main>;
  }
  return (
    <main class="page with-basket">
      <div>
        <a class="back" href={to ? `/area/${to.area}` : '/'}><Back size={18} />{to ? `All places for ${to.line}` : 'All places'}</a>
        <section class="place-head">
          <div class="banner">
            {place && covers(data).map((one) => <Food key={one.art} art={one.art} tone={one.tone} />)}
          </div>
          <h1>{place ? place.name : ' '}</h1>
          {place && (
            <>
              <p class="facts">
                <Rating value={place.rating} from={place.reviews} />
                <span><Clock size={17} />{minutes(place.minutes)}</span>
                <span><Bike size={19} />{fee(place.fee)}</span>
                <span>Orders from {money(place.minimum)}</span>
              </p>
              <p>{place.about}</p>
              {!place.open && <p class="note">This kitchen opens at {place.opens}. You can look at the menu until then.</p>}
            </>
          )}
        </section>
        <div class="tabs" role="tablist">
          <button type="button" role="tab" aria-selected={tab === 'menu'} onClick={() => setTab('menu')}>Menu</button>
          <button type="button" role="tab" aria-selected={tab === 'reviews'} onClick={() => setTab('reviews')}>Reviews</button>
        </div>
        {tab === 'reviews' && <Reviews slug={slug} />}
        {tab === 'menu' && !data && <div class="dishes"><Ghosts count={6} kind="dish" /></div>}
        {tab === 'menu' && data && (
          <>
            <nav class="jumps" aria-label="Menu">{data.sections.map((section) => <a key={section.id} href={`#${section.id}`} onClick={(event) => jump(event, section.id)}>{section.name}</a>)}</nav>
            {data.sections.map((section) => (
              <section key={section.id} id={section.id} class="section">
                <h2>{section.name}</h2>
                <div class="dishes">{section.dishes.map((one) => <Dish key={one.id} dish={one} closed={!place.open} onOpen={setDish} />)}</div>
              </section>
            ))}
          </>
        )}
      </div>
      <aside class="basket-column"><Basket /></aside>
      {dish && <DishDialog dish={dish} place={place} onClose={() => setDish(null)} />}
    </main>
  );
}
