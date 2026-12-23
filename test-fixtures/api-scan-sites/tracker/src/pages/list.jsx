import { Fragment } from 'preact';
import { useEffect, useRef, useState } from 'preact/hooks';
import { request } from '../lib/graphql.js';
import { useKeys, useLoad, useTitle } from '../lib/hooks.js';
import { filterOf, useChanges } from '../lib/issues.js';
import { ago, plural } from '../lib/format.js';
import { useWorkspace } from '../lib/session.js';
import { notify } from '../lib/store.js';
import { Empty, Failure } from '../parts/dialog.jsx';
import { Field, Labels, issueKeys, stateName } from '../parts/fields.jsx';
import { Filters } from '../parts/filters.jsx';
import { Head } from '../parts/head.jsx';
import { Avatar, Icon, PriorityIcon, StateIcon, priorities } from '../parts/icons.jsx';
import { ISSUE_LIST } from '../queries/issues.js';

const ORDER = ['progress', 'review', 'todo', 'backlog', 'done', 'canceled'];
const sorted = (rows) => [...rows].sort((a, b) => ORDER.indexOf(a.state) - ORDER.indexOf(b.state));

const Row = ({ issue }) => (
  <li class="row" data-issue={issue.id}>
    <Field field="priority" issue={issue} label={`Priority: ${priorities[issue.priority]}`}><PriorityIcon level={issue.priority} /></Field>
    <small>{issue.id}</small>
    <Field field="state" issue={issue} label={`Status: ${stateName(issue.state)}`}><StateIcon state={issue.state} /></Field>
    <a class="title" href={`/issue/${issue.id}`}>{issue.title}</a>
    <span class="tags"><Labels ids={issue.labels} /></span>
    <span class="cycle">{issue.cycle && <><Icon name="cycle" size={12} />{issue.cycle}</>}</span>
    <Field field="assignee" issue={issue} label={issue.assignee ? `Assigned to ${issue.assignee.name}` : 'Assign'}><Avatar person={issue.assignee} size={20} /></Field>
    <time>{ago(issue.updatedAt)}</time>
  </li>
);

export default function List({ name: team, params }) {
  const space = useWorkspace();
  const filter = filterOf(params);
  const ask = (after) => request(ISSUE_LIST, { team, filter, first: 40, after }).then((data) => data.issues);
  const { data, error, busy, patch, again } = useLoad(() => ask(), [team, JSON.stringify(filter)]);
  const [more, setMore] = useState(false);
  const end = useRef(null);
  const cursor = data && data.pageInfo.endCursor;
  const title = !space ? '' : team ? (space.teams.find((one) => one.id === team) || { name: team }).name : 'All teams';
  useTitle(title && `${title} issues`);

  // The next page comes when the end of the list is near.
  useEffect(() => {
    if (!cursor || !end.current) return undefined;
    let live = true;
    const watch = new IntersectionObserver(([entry]) => {
      if (!entry.isIntersecting) return;
      watch.disconnect();
      setMore(true);
      ask(cursor).then((page) => {
        if (live) patch((old) => ({ ...page, nodes: [...old.nodes, ...page.nodes] }));
      }, (failure) => notify(failure.message)).then(() => setMore(false));
    }, { rootMargin: '300px' });
    watch.observe(end.current);
    return () => { live = false; watch.disconnect(); };
  }, [cursor]);

  useChanges(({ created, issue }) => {
    if (created) { again(); return; }
    patch((old) => {
      const before = old.nodes.find((row) => row.id === issue.id);
      if (!before) return old;
      const groups = old.groups.map((group) => ({ ...group, count: group.count + (group.state === issue.state) - (group.state === before.state) }));
      return { ...old, groups, nodes: sorted(old.nodes.map((row) => (row === before ? issue : row))) };
    });
  });
  const rows = data ? data.nodes : [];
  useKeys(issueKeys((id) => rows.find((row) => row.id === id)));
  return (
    <main class="page list">
      <Head title={title} tabs={team} here="list" note={data && plural(data.totalCount, 'issue')} />
      <Filters params={params} />
      <div class="scroll" aria-busy={busy}>
        {error && <Failure error={error} again={again} />}
        {!data && !error && <ul>{Array.from({ length: 14 }, (_, n) => <li class="row ghost" key={n}><i /></li>)}</ul>}
        {data && !rows.length && <Empty title="No issue matches"><p>Clear a filter to see more.</p></Empty>}
        <ul>
          {rows.map((issue, n) => (
            <Fragment key={issue.id}>
              {(!n || rows[n - 1].state !== issue.state) && (
                <li class="group"><StateIcon state={issue.state} /><h2>{stateName(issue.state)}</h2><span>{data.groups.find((group) => group.state === issue.state).count}</span></li>
              )}
              <Row issue={issue} />
            </Fragment>
          ))}
        </ul>
        {more && <p class="none" role="status">Loading more issues</p>}
        <div ref={end} />
      </div>
    </main>
  );
}
