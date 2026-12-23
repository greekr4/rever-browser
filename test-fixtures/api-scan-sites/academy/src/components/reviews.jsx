import { useState } from 'preact/hooks';
import { getJson } from '../lib/api.js';
import { many } from '../lib/format.js';

export function Reviews({ course, reviews }) {
  const [rows, setRows] = useState(reviews.rows);
  const [next, setNext] = useState(reviews.next);
  const [sort, setSort] = useState('');
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState('');
  const load = async (order, cursor) => {
    setBusy(true);
    setProblem('');
    try {
      const page = await getJson(`/courses/${course.slug}/reviews.json`, { sort: order, cursor });
      setRows(cursor ? [...rows, ...page.rows] : page.rows);
      setNext(page.next);
    } catch (error) {
      setProblem(error.message);
    }
    setBusy(false);
  };
  return (
    <section class="reviews">
      <div class="bar">
        <h2>{many(course.reviews, 'review')}</h2>
        <label>Sort by
          <select value={sort} onChange={(event) => { setSort(event.target.value); load(event.target.value); }}>
            <option value="">Newest</option>
            <option value="best">Best first</option>
            <option value="worst">Worst first</option>
          </select>
        </label>
      </div>
      <ul aria-busy={busy}>
        {rows.map((review) => (
          <li key={review.id}>
            <p class="stars">{review.stars} out of 5</p>
            <p>{review.text}</p>
            <p class="who"><b>{review.name}</b> <span>{review.at}</span></p>
          </li>
        ))}
      </ul>
      {problem && <p class="problem" role="alert">{problem}</p>}
      {next && <button type="button" class="button light" disabled={busy} onClick={() => load(sort, next)}>Show more reviews</button>}
    </section>
  );
}
