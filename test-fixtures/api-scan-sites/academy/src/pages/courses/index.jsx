import { useRef, useState } from 'preact/hooks';
import { router } from '../../client/router.js';
import { Cards } from '../../components/card.jsx';
import { getJson } from '../../lib/api.js';
import { many } from '../../lib/format.js';
import { useTitle } from '../../lib/session.js';

export const __N_SSP = true;

const NONE = { topic: '', level: '', price: '', sort: '', page: '' };

function Choice({ label, value, options, onChange }) {
  return (
    <label>{label}
      <select value={value} onChange={(event) => onChange(event.target.value)}>
        {options.map(([key, name]) => <option key={key} value={key}>{name}</option>)}
      </select>
    </label>
  );
}

export default function Courses({ topics, filters: asked, list: first }) {
  useTitle('All courses');
  const [filters, setFilters] = useState(asked);
  const [list, setList] = useState(first);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState('');
  const turn = useRef(0);
  const top = useRef(null);
  const show = async (change) => {
    const next = { ...filters, page: '', ...change };
    const mine = (turn.current += 1);
    setFilters(next);
    setBusy(true);
    setProblem('');
    const query = new URLSearchParams(Object.entries(next).filter(([, value]) => value));
    router.shallow(query.size ? `/courses?${query}` : '/courses');
    try {
      const found = await getJson('/courses.json', next);
      if (mine === turn.current) setList(found);
    } catch (error) {
      if (mine === turn.current) setProblem(error.message);
    }
    if (mine === turn.current) setBusy(false);
  };
  const turnTo = (page) => {
    show({ page: page > 1 ? String(page) : '' });
    top.current.scrollIntoView({ block: 'start' });
  };
  return (
    <main id="main" tabIndex={-1} class="page">
      <h1>All courses</h1>
      <p class="lead">A course is yours to keep. Take it as slowly as you like.</p>
      <div class="filters" ref={top}>
        <div class="chips" role="group" aria-label="Subject">
          {[{ slug: '', name: 'All' }, ...topics].map((topic) => (
            <button type="button" key={topic.slug} aria-pressed={filters.topic === topic.slug} onClick={() => show({ topic: topic.slug })}>{topic.name}</button>
          ))}
        </div>
        <Choice label="Level" value={filters.level} onChange={(level) => show({ level })} options={[['', 'Any level'], ['beginner', 'Beginner'], ['intermediate', 'Intermediate'], ['advanced', 'Advanced']]} />
        <Choice label="Price" value={filters.price} onChange={(price) => show({ price })} options={[['', 'Any price'], ['free', 'Free'], ['paid', 'Paid']]} />
        <Choice label="Sort by" value={filters.sort} onChange={(sort) => show({ sort })} options={[['', 'Most readers'], ['newest', 'Newest'], ['shortest', 'Shortest']]} />
      </div>
      <p class="count" role="status">{many(list.total, 'course')}</p>
      {problem && <p class="problem" role="alert">{problem} <button type="button" class="link" onClick={() => show({ page: filters.page })}>Try again</button></p>}
      <div aria-busy={busy}>
        {list.courses.length ? <Cards courses={list.courses} /> : (
          <div class="empty"><h2>No course fits all of this</h2><p>Try another level or <button type="button" class="link" onClick={() => show(NONE)}>clear the filters</button>.</p></div>
        )}
      </div>
      {list.pages > 1 && (
        <nav class="pager" aria-label="Pages">
          <button type="button" disabled={list.page === 1} onClick={() => turnTo(list.page - 1)}>Previous</button>
          {Array.from({ length: list.pages }, (_, i) => i + 1).map((page) => (
            <button type="button" key={page} aria-label={`Page ${page}`} aria-current={page === list.page ? 'page' : undefined} onClick={() => turnTo(page)}>{page}</button>
          ))}
          <button type="button" disabled={list.page === list.pages} onClick={() => turnTo(list.page + 1)}>Next</button>
        </nav>
      )}
    </main>
  );
}
