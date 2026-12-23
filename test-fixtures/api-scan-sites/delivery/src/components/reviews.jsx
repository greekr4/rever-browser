import { getReviews } from '../services/catalog.js';
import { usePages } from '../lib/hooks.js';
import { count, day } from '../lib/format.js';
import { Trouble } from './bits.jsx';
import { Star } from './icons.jsx';

const Stars = ({ value }) => <span class="stars" role="img" aria-label={`${value} of 5 stars`}>{[1, 2, 3, 4, 5].map((n) => <i key={n} class={n <= value ? 'on' : ''}><Star size={16} /></i>)}</span>;

export default function Reviews({ slug }) {
  const { rows, first, next, busy, error, more, retry } = usePages((cursor) => getReviews(slug, cursor), 'reviews', [slug]);
  return (
    <section class="reviews">
      {first && (
        <div class="score">
          <p><strong>{first.rating.toFixed(1)}</strong><Stars value={Math.round(first.rating)} /><span>{count(first.count)} ratings</span></p>
          <ul>{first.shares.map((share, n) => <li key={n}><span>{5 - n}</span><i><b style={{ width: `${share}%` }} /></i><span>{share}%</span></li>)}</ul>
        </div>
      )}
      <ul class="voices">
        {rows.map((row) => (
          <li key={row.id}>
            <span class="face" aria-hidden="true">{row.name[0]}</span>
            <div><p class="who"><b>{row.name}</b><Stars value={row.stars} /><time>{day(row.at)}</time></p><p>{row.text}</p><small>Ordered {row.dish}</small></div>
          </li>
        ))}
      </ul>
      {error && <Trouble error={error} retry={retry} />}
      {next && <button type="button" class="second" disabled={busy} onClick={more}>Show more reviews</button>}
    </section>
  );
}
