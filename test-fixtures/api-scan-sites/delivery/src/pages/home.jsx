import { useRef, useState } from 'preact/hooks';
import { getKitchens } from '../services/catalog.js';
import { runtime } from '../lib/runtime.js';
import { useRequest, useTitle } from '../lib/hooks.js';
import { money } from '../lib/format.js';
import { go } from '../lib/router.js';
import { address } from '../state/session.js';
import { AddressBox } from '../components/address-box.jsx';
import { Food } from '../components/food.jsx';
import { Ghosts, Trouble } from '../components/bits.jsx';

export default function Home() {
  useTitle();
  const { data, error, retry } = useRequest(getKitchens, []);
  const to = address.use();
  const box = useRef(null);
  const [craving, setCraving] = useState('');
  const { city, promo, freeDeliveryFrom } = runtime();
  const ride = (area, kitchen) => go(`/area/${area}${kitchen && `?kitchen=${kitchen}`}`);
  const pick = (row) => { address.set(row); ride(row.area, craving); };
  const crave = (kitchen) => {
    if (to) return ride(to.area, kitchen.id);
    setCraving(kitchen.id);
    return box.current.querySelector('input').focus();
  };
  return (
    <main class="home">
      <section class="hero">
        <div class="table" aria-hidden="true">
          <div><Food art="ramen" bare /></div>
          <div><Food art="pizza" bare /></div>
          <div><Food art="poke" bare /></div>
        </div>
        <div class="row">
          <div class="say" ref={box}>
            <h1>Dinner is just around the corner</h1>
            <p>36 kitchens in {city} cook for you tonight. Tell us where you live and we show who rides to your door.</p>
            <AddressBox onPick={pick} ask={craving && 'Good choice. Tell us your street first.'} />
            {to && <a class="last" href={`/area/${to.area}`}>Deliver to {to.line} again</a>}
          </div>
        </div>
      </section>
      <section class="page">
        <h2>What are you in the mood for?</h2>
        {error && <Trouble error={error} retry={retry} />}
        <div class="kitchens">
          {!data && !error && <Ghosts count={9} kind="kitchen" />}
          {data && data.kitchens.map((kitchen, n) => (
            <button type="button" key={kitchen.id} onClick={() => crave(kitchen)}><Food art={kitchen.art} tone={n} /><b>{kitchen.name}</b></button>
          ))}
        </div>
        <div class="offers">
          <article class="offer plum">
            <div><h3>{promo.text}</h3><p>Add the code <b>{promo.code}</b> to your basket.</p></div>
            <Food art="double" bare />
          </article>
          <article class="offer mint">
            <div><h3>Free delivery from {money(freeDeliveryFrom)}</h3><p>It counts for every kitchen. We take the fee off for you.</p></div>
            <Food art="pancakes" bare />
          </article>
        </div>
      </section>
    </main>
  );
}
