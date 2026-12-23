import { useState } from 'preact/hooks';
import { day } from '../lib/format.js';

const DAY = 86_400_000;
/** A top value for an axis that four even steps divide well. */
const ceiling = (most) => Math.ceil(Math.max(most, 4) / 4) * 4;

const Tip = ({ left, title, rows }) => (
  <div class="tip" style={{ left: `${left}%` }} role="status">
    <b>{title}</b>
    {rows.map(([name, value, kind]) => <span key={name}><i class={kind} />{name}<em>{value}</em></span>)}
  </div>
);

const Legend = ({ names }) => <p class="legend">{names.map(([name, kind]) => <span key={name}><i class={kind} />{name}</span>)}</p>;

function Grid({ top, width, height, left }) {
  return [0, 1, 2, 3, 4].map((step) => {
    const y = height - (step / 4) * height + 8;
    return (
      <g key={step}>
        <line x1={left} x2={width} y1={y} y2={y} class={step ? 'grid' : 'base'} />
        <text x={left - 8} y={y + 3.5} text-anchor="end">{(top / 4) * step}</text>
      </g>
    );
  });
}

/** How much of a cycle was done on each day. */
export function Burn({ days, rows, from }) {
  const [at, setAt] = useState(null);
  const [width, height, left] = [620, 200, 30];
  const top = ceiling(Math.max(...rows.map((row) => row.scope)));
  const x = (n) => left + 6 + (n / days) * (width - left - 12);
  const y = (value) => height - (value / top) * height + 8;
  const line = (field) => rows.map((row, n) => `${n ? 'L' : 'M'}${x(row.day).toFixed(1)} ${y(row[field]).toFixed(1)}`).join('');
  const last = rows[rows.length - 1];
  const hover = (event) => {
    const box = event.currentTarget.getBoundingClientRect();
    const near = Math.round(((((event.clientX - box.left) / box.width) * width - left - 6) / (width - left - 12)) * days);
    setAt(Math.max(0, Math.min(rows.length - 1, near)));
  };
  return (
    <figure class="chart">
      <Legend names={[['In the cycle', 'two'], ['Done', 'one']]} />
      <div class="plot">
        <svg viewBox={`0 0 ${width} ${height + 32}`} role="img" aria-label={`${last.completed} of ${last.scope} issues are done`} onPointerMove={hover} onPointerLeave={() => setAt(null)}>
          <Grid {...{ top, width, height, left }} />
          {[0, 3, 7, 10, 13].map((n) => <text key={n} x={x(n)} y={height + 27} text-anchor="middle">{day(from + n * DAY)}</text>)}
          <path d={`${line('completed')}L${x(last.day)} ${y(0)}L${x(0)} ${y(0)}Z`} class="area one" />
          <path d={line('scope')} class="line two" />
          <path d={line('completed')} class="line one" />
          {at !== null && <line x1={x(at)} x2={x(at)} y1="8" y2={height + 8} class="cross" />}
          {[['scope', 'two'], ['completed', 'one']].map(([field, kind]) => <circle key={field} cx={x((at === null ? last : rows[at]).day)} cy={y((at === null ? last : rows[at])[field])} r="4.5" class={`mark ${kind}`} />)}
        </svg>
        {at !== null && <Tip left={(x(at) / width) * 100} title={day(from + at * DAY)} rows={[['In the cycle', rows[at].scope, 'two'], ['Done', rows[at].completed, 'one']]} />}
      </div>
    </figure>
  );
}

/** New and finished issues side by side for each week. */
export function Weeks({ rows }) {
  const [at, setAt] = useState(null);
  const [width, height, left] = [900, 210, 34];
  const top = ceiling(Math.max(...rows.flatMap((row) => [row.created, row.completed])));
  const slot = (width - left) / rows.length;
  const bar = Math.min(18, slot / 2 - 4);
  const every = Math.ceil(rows.length / 7);
  const column = (x, value, kind) => {
    const tall = (value / top) * height;
    const round = Math.min(4, tall);
    return <path class={kind} d={`M${x} ${height + 8}v${-(tall - round)}q0 ${-round} ${round} ${-round}h${bar - round * 2}q${round} 0 ${round} ${round}v${tall - round}z`} />;
  };
  return (
    <figure class="chart">
      <Legend names={[['Created', 'two'], ['Done', 'one']]} />
      <div class="plot">
        <svg viewBox={`0 0 ${width} ${height + 32}`} role="img" aria-label="New and finished issues for each week" onPointerLeave={() => setAt(null)}>
          <Grid {...{ top, width, height, left }} />
          {rows.map((row, n) => {
            const middle = left + slot * (n + 0.5);
            return (
              <g key={row.start} onPointerEnter={() => setAt(n)}>
                <rect x={left + slot * n} y="8" width={slot} height={height} class={at === n ? 'band on' : 'band'} />
                {column(middle - bar - 1, row.created, 'two')}
                {column(middle + 1, row.completed, 'one')}
                {n % every === 0 && <text x={middle} y={height + 27} text-anchor="middle">{day(row.start)}</text>}
              </g>
            );
          })}
        </svg>
        {at !== null && <Tip left={((left + slot * (at + 0.5)) / width) * 100} title={`Week of ${day(rows[at].start)}`} rows={[['Created', rows[at].created, 'two'], ['Done', rows[at].completed, 'one']]} />}
      </div>
    </figure>
  );
}

/** One bar for each name. A row is `{ id, icon, name, value, href }`. */
export function Bars({ rows }) {
  const most = Math.max(...rows.map((row) => row.value), 1);
  return (
    <ul class="bars">
      {rows.map((row) => (
        <li key={row.id}>
          <a href={row.href}>{row.icon}<span>{row.name}</span></a>
          <span class="track"><i style={{ width: `${(row.value / most) * 100}%` }} /><em>{row.value}</em></span>
        </li>
      ))}
    </ul>
  );
}
