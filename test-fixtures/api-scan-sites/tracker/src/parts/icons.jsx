const shapes = {
  inbox: 'M2.5 9.5 4.4 3h7.2l1.9 6.5v3.5h-11zM2.5 9.5h3.2l1 1.8h2.6l1-1.8h3.2',
  chart: 'M3 13V8.5M6.5 13V3.5M10 13V6.5M13.5 13v-3',
  cog: 'M2.5 5h6M11.5 5h2M2.5 11h2M7.5 11h6M10 3.2v3.6M6 9.2v3.6',
  board: 'M2.8 3h2.9v10H2.8zM6.9 3h2.9v6.5H6.9zM11 3h2.2v8.5H11z',
  list: 'M2.5 4h1M6 4h7.5M2.5 8h1M6 8h7.5M2.5 12h1M6 12h7.5',
  cycle: 'M13.2 8a5.2 5.2 0 1 1-1.6-3.8M13.4 2.4v2.8h-2.8',
  search: 'M7 11.5a4.5 4.5 0 1 0 0-9 4.5 4.5 0 0 0 0 9zM10.4 10.4l3.1 3.1',
  plus: 'M8 3v10M3 8h10',
  close: 'M4 4l8 8M12 4l-8 8',
  down: 'M4.5 6.5 8 10l3.5-3.5',
  check: 'M3.5 8.5l3 3 6-7',
  tag: 'M2.8 7.4V2.8h4.6l5.9 5.9-4.6 4.6zM5.4 5.4h.01',
  people: 'M8 8a2.6 2.6 0 1 0 0-5.2A2.6 2.6 0 0 0 8 8zM3 13.4c.5-2.4 2.4-3.6 5-3.6s4.5 1.2 5 3.6',
  layers: 'M8 2.5l5.5 3L8 8.5l-5.5-3zM2.5 8.5l5.5 3 5.5-3',
  link: 'M6.7 9.3a2.4 2.4 0 0 0 3.4 0l2.3-2.3A2.4 2.4 0 0 0 9 3.6l-.9.9M9.3 6.7a2.4 2.4 0 0 0-3.4 0L3.6 9A2.4 2.4 0 0 0 7 12.4l.9-.9',
  menu: 'M2.5 4.5h11M2.5 8h11M2.5 11.5h11',
  text: 'M2.5 4h11M2.5 8h7.5M2.5 12h9.5',
  keys: 'M2 4.5h12v7H2zM4.5 7h.01M7 7h.01M9.5 7h.01M5 9.3h6',
  leave: 'M9.5 3H3v10h6.5M7 8h6.8M11.3 5.5 13.8 8l-2.5 2.5',
};

export const Icon = ({ name, size = 16 }) => (
  <svg class="icon" viewBox="0 0 16 16" width={size} height={size} aria-hidden="true">
    <path d={shapes[name]} fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" />
  </svg>
);

/** A ring that fills up on the way from the backlog to done. */
export function StateIcon({ state }) {
  const share = { progress: 0.45, review: 0.78 }[state];
  return (
    <svg class={`state ${state}`} viewBox="0 0 16 16" width="15" height="15" aria-hidden="true">
      {state === 'done' || state === 'canceled' ? (
        <>
          <circle cx="8" cy="8" r="6.5" fill="currentColor" />
          <path d={state === 'done' ? 'M5.2 8.2l2 2 3.7-4.2' : 'M5.8 5.8l4.4 4.4M10.2 5.8l-4.4 4.4'} fill="none" stroke="#fff" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" />
        </>
      ) : (
        <circle cx="8" cy="8" r="5.8" fill="none" stroke="currentColor" stroke-width="1.5" stroke-dasharray={state === 'backlog' ? '2 1.9' : undefined} />
      )}
      {share && <circle cx="8" cy="8" r="1.8" fill="none" stroke="currentColor" stroke-width="3.6" stroke-dasharray={`${share * 11.31} 11.31`} transform="rotate(-90 8 8)" />}
    </svg>
  );
}

export const priorities = ['No priority', 'Urgent', 'High', 'Medium', 'Low'];
export function PriorityIcon({ level }) {
  if (level === 1) {
    return (
      <svg class="urgent" viewBox="0 0 16 16" width="15" height="15" aria-hidden="true">
        <rect x="1.5" y="1.5" width="13" height="13" rx="3.5" fill="currentColor" />
        <path d="M8 4.6v4.2M8 11.2v.1" stroke="#fff" stroke-width="1.7" stroke-linecap="round" />
      </svg>
    );
  }
  const bars = level ? 5 - level : 0;
  return (
    <svg class="level" viewBox="0 0 16 16" width="15" height="15" aria-hidden="true">
      {[0, 1, 2].map((n) => (level
        ? <rect key={n} x={2 + n * 4.3} y={9.5 - n * 3} width="3" height={4 + n * 3} rx="1" fill="currentColor" opacity={n < bars ? 1 : 0.28} />
        : <rect key={n} x={2 + n * 4.3} y="7.3" width="3" height="1.6" rx=".8" fill="currentColor" opacity=".55" />))}
    </svg>
  );
}

export function Avatar({ person, size = 20 }) {
  if (!person) {
    return (
      <svg class="nobody" viewBox="0 0 20 20" width={size} height={size} aria-hidden="true">
        <circle cx="10" cy="10" r="8.7" fill="none" stroke="currentColor" stroke-width="1.2" stroke-dasharray="2.6 2.3" />
        <path d="M10 10.2a2.4 2.4 0 1 0 0-4.8 2.4 2.4 0 0 0 0 4.8zM5.7 14.6c.6-1.9 2.2-2.8 4.3-2.8s3.7.9 4.3 2.8" fill="none" stroke="currentColor" stroke-width="1.2" />
      </svg>
    );
  }
  const letters = person.name.split(' ').map((word) => word[0]).join('');
  return <span class="avatar" title={person.name} style={{ background: person.color, width: `${size}px`, height: `${size}px`, fontSize: `${(size * 0.42).toFixed(1)}px` }} aria-hidden="true">{letters}</span>;
}
