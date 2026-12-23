import { useEffect, useRef, useState } from 'preact/hooks';
import { Link } from '../client/link.jsx';
import { router } from '../client/router.js';
import { getJson } from '../lib/api.js';
import { Dialog } from './dialog.jsx';

const rows = (found) => [
  ...found.courses.map((one) => ({ kind: 'Course', href: `/courses/${one.slug}`, title: one.title, line: one.line })),
  ...found.lessons.map((one) => ({ kind: 'Lesson', href: one.open ? `/courses/${one.course}/lessons/${one.slug}` : `/courses/${one.course}`, title: one.title, line: one.courseTitle })),
  ...found.teachers.map((one) => ({ kind: 'Teacher', href: `/teachers/${one.slug}`, title: one.name, line: one.craft })),
];

export default function Search({ onClose }) {
  const [text, setText] = useState('');
  const [found, setFound] = useState(null);
  const [problem, setProblem] = useState('');
  const [at, setAt] = useState(0);
  const list = useRef(null);
  const wanted = text.trim();
  useEffect(() => {
    setProblem('');
    if (wanted.length < 2) { setFound(null); return undefined; }
    const stop = new AbortController();
    const timer = setTimeout(() => {
      getJson('/search.json', { q: wanted }, { signal: stop.signal }).then(
        (answer) => { setFound(rows(answer)); setAt(0); },
        (error) => error.name !== 'AbortError' && setProblem(error.message),
      );
    }, 280);
    return () => { clearTimeout(timer); stop.abort(); };
  }, [wanted]);
  const move = (event) => {
    if (!found || !found.length) return;
    if (event.key === 'Enter') { event.preventDefault(); onClose(); router.push(found[at].href); return; }
    const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
    if (!step) return;
    event.preventDefault();
    const next = (at + step + found.length) % found.length;
    setAt(next);
    list.current.children[next].scrollIntoView({ block: 'nearest' });
  };
  return (
    <Dialog title="Search" onClose={onClose}>
      <input class="ask" type="search" aria-label="Search courses and lessons and teachers" placeholder="Bread or maps or a name" autocomplete="off" value={text} onInput={(event) => setText(event.target.value)} onKeyDown={move} />
      {problem && <p class="problem" role="alert">{problem}</p>}
      {!found && !problem && <p class="hint">Type two letters or more. The arrow keys move through the list.</p>}
      {found && !found.length && <p class="hint" role="status">Nothing found for {wanted}.</p>}
      {found && found.length > 0 && (
        <ul class="found" ref={list}>
          {found.map((row, i) => (
            <li key={row.kind + row.href + row.title} class={i === at ? 'at' : ''}>
              <Link href={row.href} onClick={onClose}><b>{row.title}</b><span>{row.line}</span><small>{row.kind}</small></Link>
            </li>
          ))}
        </ul>
      )}
    </Dialog>
  );
}
