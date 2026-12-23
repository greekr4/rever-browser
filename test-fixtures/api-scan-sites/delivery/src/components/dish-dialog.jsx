import { useEffect, useState } from 'preact/hooks';
import { getOptions } from '../services/catalog.js';
import { useRequest } from '../lib/hooks.js';
import { money } from '../lib/format.js';
import { add, basket } from '../state/basket.js';
import { Dialog } from './dialog.jsx';
import { Stepper, Trouble } from './bits.jsx';
import { Food } from './food.jsx';

export default function DishDialog({ dish, place, onClose }) {
  const { data, error, retry } = useRequest(() => getOptions(dish.id), [dish.id]);
  const [picked, setPicked] = useState([]);
  const [note, setNote] = useState('');
  const [quantity, setQuantity] = useState(1);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState(null);
  const [asking, setAsking] = useState(false);
  const now = basket.use();
  useEffect(() => {
    if (data) setPicked(data.groups.filter((group) => group.pick === 'one').map((group) => group.items[0].id));
  }, [data]);

  const items = data ? data.groups.flatMap((group) => group.items) : [];
  const extra = items.filter((item) => picked.includes(item.id)).reduce((sum, item) => sum + item.price, 0);
  const choose = (group, item) => {
    if (group.pick === 'one') setPicked([...picked.filter((id) => !group.items.some((other) => other.id === id)), item.id]);
    else setPicked(picked.includes(item.id) ? picked.filter((id) => id !== item.id) : [...picked, item.id]);
  };
  const send = async () => {
    setBusy(true);
    setProblem(null);
    try {
      await add(place.slug, { dish: dish.id, quantity, choices: picked, note: note.trim() || undefined });
      onClose();
    } catch (refusal) {
      setProblem(refusal);
      setBusy(false);
      setAsking(false);
    }
  };
  const submit = (event) => {
    event.preventDefault();
    if (now && now.lines.length && now.place.slug !== place.slug) setAsking(true);
    else send();
  };
  if (asking) {
    return (
      <Dialog title="Start a new basket?" onClose={() => setAsking(false)}>
        <h2>Start a new basket?</h2>
        <p>Your basket has dishes from {now.place.name}. One ride can only bring food from one place.</p>
        <div class="pair"><button type="button" class="second" onClick={onClose}>Keep my basket</button><button type="button" class="main" disabled={busy} onClick={send}>Start a new one</button></div>
      </Dialog>
    );
  }
  return (
    <Dialog title={dish.name} onClose={onClose} wide>
      <form class="dish-dialog" onSubmit={submit}>
        <div class="picture"><Food art={dish.art} tone={dish.tone} /></div>
        <div class="scroll">
          <h2>{dish.name}</h2>
          <p>{dish.text}</p>
          {error && <Trouble error={error} retry={retry} />}
          {!data && !error && <div class="ghost lines" aria-hidden="true" />}
          {data && data.groups.map((group) => (
            <fieldset key={group.id}>
              <legend>{group.name}{group.pick === 'many' && <small>As many as you like</small>}</legend>
              {group.items.map((item) => (
                <label key={item.id} class="choice">
                  <input type={group.pick === 'one' ? 'radio' : 'checkbox'} name={group.id} checked={picked.includes(item.id)} onChange={() => choose(group, item)} />
                  <span>{item.name}</span>{item.price > 0 && <small>+{money(item.price)}</small>}
                </label>
              ))}
            </fieldset>
          ))}
          <label class="stacked">Note for the kitchen<textarea rows={2} maxLength={200} placeholder="No onions please" value={note} onInput={(event) => setNote(event.target.value)} /></label>
          {problem && <Trouble error={problem} />}
        </div>
        <div class="end">
          <Stepper name={dish.name} least={1} value={quantity} onChange={setQuantity} />
          <button class="main" disabled={busy || !data}>Add for {money((dish.price + extra) * quantity)}</button>
        </div>
      </form>
    </Dialog>
  );
}
