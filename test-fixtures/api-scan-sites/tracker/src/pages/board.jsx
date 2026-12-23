import { useState } from 'preact/hooks';
import { request } from '../lib/graphql.js';
import { useKeys, useLoad, useTitle } from '../lib/hooks.js';
import { change, filterOf, newIssue, useChanges } from '../lib/issues.js';
import { plural } from '../lib/format.js';
import { useWorkspace } from '../lib/session.js';
import { Failure } from '../parts/dialog.jsx';
import { Field, Labels, issueKeys, stateName } from '../parts/fields.jsx';
import { Filters } from '../parts/filters.jsx';
import { Head } from '../parts/head.jsx';
import { Avatar, Icon, PriorityIcon, StateIcon, priorities } from '../parts/icons.jsx';
import { BOARD } from '../queries/issues.js';

const COLUMNS = ['backlog', 'todo', 'progress', 'review', 'done'];

/** Where a card would land: its column and the cards around it. */
function spot(x, y, id) {
  const column = document.elementsFromPoint(x, y).map((node) => node.closest('[data-column]')).find(Boolean);
  if (!column) return { state: null };
  const cards = [...column.querySelectorAll('[data-issue]')].filter((card) => card.dataset.issue !== id);
  const under = cards.find((card) => {
    const box = card.getBoundingClientRect();
    return y < box.top + box.height / 2;
  });
  const last = cards[cards.length - 1];
  return {
    state: column.dataset.column,
    before: under && under.dataset.issue,
    after: under || !last ? undefined : last.dataset.issue,
  };
}

function useDrag(onDrop) {
  const [drag, setDrag] = useState(null);
  const begin = (event, issue) => {
    if (event.button || event.pointerType === 'touch' || event.target.closest('button')) return;
    const box = event.currentTarget.getBoundingClientRect();
    const from = { x: event.clientX, y: event.clientY };
    let now = null;
    const move = (next) => {
      if (!now && Math.hypot(next.clientX - from.x, next.clientY - from.y) < 6) return;
      now = { issue, width: box.width, left: box.left + next.clientX - from.x, top: box.top + next.clientY - from.y, ...spot(next.clientX, next.clientY, issue.id) };
      setDrag(now);
    };
    const end = (last) => {
      if (last.type === 'keydown' && last.key !== 'Escape') return;
      removeEventListener('pointermove', move);
      removeEventListener('pointerup', end);
      removeEventListener('pointercancel', end);
      removeEventListener('keydown', end);
      setDrag(null);
      if (!now) return;
      // The click that follows a drop does not open the issue.
      const stop = (click) => { click.preventDefault(); click.stopPropagation(); };
      addEventListener('click', stop, { capture: true, once: true });
      setTimeout(() => removeEventListener('click', stop, { capture: true }), 0);
      if (last.type === 'pointerup' && now.state) onDrop(now);
    };
    addEventListener('pointermove', move);
    addEventListener('pointerup', end);
    addEventListener('pointercancel', end);
    addEventListener('keydown', end);
  };
  return [drag, begin];
}

const Card = ({ issue, fresh, held, onPointerDown }) => (
  <article class={`card${fresh ? ' fresh' : ''}${held ? ' held' : ''}`} data-issue={issue.id} onPointerDown={onPointerDown}>
    <div class="line">
      <small>{issue.id}</small>
      {issue.commentCount > 0 && <span class="talk" title={plural(issue.commentCount, 'comment')}><Icon name="text" size={12} />{issue.commentCount}</span>}
      <Field field="assignee" issue={issue} label={issue.assignee ? `Assigned to ${issue.assignee.name}` : 'Assign'}><Avatar person={issue.assignee} size={20} /></Field>
    </div>
    <div class="line top">
      <Field field="state" issue={issue} label={`Status: ${stateName(issue.state)}`}><StateIcon state={issue.state} /></Field>
      <a class="title" href={`/issue/${issue.id}`} draggable={false}>{issue.title}</a>
    </div>
    <div class="line foot">
      <Field field="priority" issue={issue} label={`Priority: ${priorities[issue.priority]}`}><PriorityIcon level={issue.priority} /></Field>
      <Labels ids={issue.labels} />
    </div>
  </article>
);

export default function Board({ name: team, params }) {
  const space = useWorkspace();
  const filter = filterOf(params);
  const { data, error, busy, patch, again } = useLoad(
    () => request(BOARD, { team, filter }).then(({ board }) => board.columns.flatMap((column) => column.issues)),
    [team, JSON.stringify(filter)],
  );
  const [fresh, setFresh] = useState(null);
  const title = space ? (space.teams.find((one) => one.id === team) || { name: team }).name : '';
  useTitle(title && `${title} board`);
  useChanges(({ created, issue, live }) => {
    if (created) { again(); return; }
    if (live) setFresh(issue.id);
    patch((rows) => {
      const old = rows.find((row) => row.id === issue.id);
      if (!old) return rows;
      if (old.state === issue.state) return rows.map((row) => (row === old ? issue : row));
      return [issue, ...rows.filter((row) => row !== old)];
    });
  });
  const drop = async ({ issue, state, before, after }) => {
    const rows = data.filter((row) => row !== issue);
    const at = before ? rows.findIndex((row) => row.id === before) : rows.findIndex((row) => row.id === after) + 1;
    const moved = [...rows.slice(0, at), { ...issue, state }, ...rows.slice(at)];
    if (moved.every((row, n) => row.id === data[n].id) && state === issue.state) return;
    patch(() => moved);
    if (!(await change(issue, { state, before, after }))) patch(() => data);
  };
  const [drag, begin] = useDrag(drop);
  useKeys({
    ...issueKeys((id) => data.find((row) => row.id === id)),
    ArrowRight: () => across(1),
    ArrowLeft: () => across(-1),
  });
  return (
    <main class="page board">
      <Head title={title} tabs={team} here="board" />
      <Filters params={params} />
      {error && <Failure error={error} again={again} />}
      {!error && <div class="columns" aria-busy={busy}>
        {COLUMNS.map((state) => {
          const rows = data ? data.filter((row) => row.state === state) : [];
          const over = drag && drag.state === state;
          return (
            <section class={over ? 'column over' : 'column'} key={state} data-column={state} aria-label={stateName(state)}>
              <header>
                <StateIcon state={state} />
                <h2>{stateName(state)}</h2>
                {data && <span>{rows.length}</span>}
                <button type="button" class="square" aria-label={`New issue in ${stateName(state)}`} onClick={() => newIssue(state)}><Icon name="plus" size={14} /></button>
              </header>
              <div class="cards">
                {!data && [0, 1, 2].map((n) => <div class="card ghost" key={n}><i /><i /></div>)}
                {rows.map((issue) => (
                  <div key={issue.id}>
                    {over && drag.before === issue.id && <hr />}
                    <Card issue={issue} fresh={fresh === issue.id} held={drag && drag.issue.id === issue.id} onPointerDown={(event) => begin(event, issue)} />
                  </div>
                ))}
                {over && !drag.before && <hr />}
                {data && !rows.length && !over && <p class="none">Nothing here</p>}
              </div>
            </section>
          );
        })}
      </div>}
      {drag && (
        <div class="card ghosted" style={{ width: `${drag.width}px`, left: `${drag.left}px`, top: `${drag.top}px` }}>
          <div class="line"><small>{drag.issue.id}</small><Avatar person={drag.issue.assignee} size={20} /></div>
          <div class="line top"><StateIcon state={drag.state || drag.issue.state} /><span class="title">{drag.issue.title}</span></div>
        </div>
      )}
    </main>
  );
}

/** Moves the focus to the card beside the one that has it. */
function across(by) {
  const card = document.activeElement.closest('[data-issue]');
  if (!card) return false;
  let column = card.closest('[data-column]');
  const top = card.getBoundingClientRect().top;
  for (;;) {
    column = by > 0 ? column.nextElementSibling : column.previousElementSibling;
    if (!column) return undefined;
    const cards = [...column.querySelectorAll('[data-issue]')];
    const gap = (one) => Math.abs(one.getBoundingClientRect().top - top);
    if (cards.length) return cards.reduce((best, one) => (gap(one) < gap(best) ? one : best)).querySelector('a.title').focus();
  }
}
