import { useState } from 'preact/hooks';
import { createServerReference, useAction } from '../../client/action.js';
import { config } from '../../client/router.js';
import { getJson } from '../../lib/api.js';
import { dollars, length, many } from '../../lib/format.js';
import { useTitle } from '../../lib/session.js';

export const __N_SSP = true;

const buy = createServerReference('40b86d1f7e2a90c43c5512e8d0f94ba7635e0c81f9');

function Gift({ onGift }) {
  const [code, setCode] = useState('');
  const [problem, setProblem] = useState('');
  const check = () => {
    setProblem('');
    getJson(`/gifts/${encodeURIComponent(code.trim())}.json`).then(onGift, (error) => setProblem(error.message));
  };
  return (
    <div class="gift">
      <label>Gift code<input value={code} autocomplete="off" onInput={(event) => setCode(event.target.value)} /></label>
      <button type="button" class="button light" disabled={!code.trim()} onClick={check}>Use the code</button>
      {problem && <p class="problem" role="alert">{problem}</p>}
    </div>
  );
}

export default function Checkout({ course, cards }) {
  useTitle('Checkout');
  const { busy, result, run } = useAction(buy);
  const [gift, setGift] = useState(null);
  const total = gift ? Math.max(0, course.price - gift.amount) : course.price;
  const pay = (event) => {
    event.preventDefault();
    run(new FormData(event.target));
  };
  return (
    <main id="main" tabIndex={-1} class="page">
      <h1>Checkout</h1>
      <div class="split">
        <form class="stack" onSubmit={pay}>
          <fieldset class="ways">
            <legend>Pay with</legend>
            {cards.map((card, i) => (
              <label key={card.id}><input type="radio" name="card" value={card.id} defaultChecked={i === 0} /><b>{card.name}</b><span>Expires {card.expires}</span></label>
            ))}
          </fieldset>
          {config.gifts && <Gift onGift={setGift} />}
          {gift && <input type="hidden" name="gift" value={gift.code} />}
          <label class="tick"><input type="checkbox" name="terms" required /> I have read the terms and I may return the course within 14 days.</label>
          {result && !result.ok && <p class="problem" role="alert">{result.message}</p>}
          <button class="button" disabled={busy}>Pay {dollars(total)}</button>
        </form>
        <aside class="offer">
          <img src={`/covers/${course.slug}.svg`} alt="" width="480" height="360" />
          <div>
            <h2>{course.title}</h2>
            <p>{many(course.count, 'lesson')} in {length(course.minutes)} with {course.teacher.name}</p>
            <dl>
              <div><dt>Course</dt><dd>{dollars(course.price)}</dd></div>
              {gift && <div><dt>Gift code</dt><dd>{dollars(gift.amount)} off</dd></div>}
              <div class="total"><dt>Total</dt><dd>{dollars(total)}</dd></div>
            </dl>
          </div>
        </aside>
      </div>
    </main>
  );
}
