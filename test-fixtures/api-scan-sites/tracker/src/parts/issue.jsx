import { useLayoutEffect, useRef, useState } from 'preact/hooks';
import { request } from '../lib/graphql.js';
import { useKeys, useLoad } from '../lib/hooks.js';
import { change, publish, useChanges } from '../lib/issues.js';
import { ago, day, plural } from '../lib/format.js';
import { asUser, has, useWorkspace } from '../lib/session.js';
import { notify } from '../lib/store.js';
import { ADD_COMMENT, ISSUE, MERGE_ISSUES } from '../queries/issues.js';
import { Dialog, Failure } from './dialog.jsx';
import { Labels, edit, stateName } from './fields.jsx';
import { Avatar, Icon, PriorityIcon, StateIcon, priorities } from './icons.jsx';

/** Bold and code inside a line. */
const inline = (text) => text.split(/(\*\*[^*]+\*\*|`[^`]+`)/).map((part) => {
  if (part.startsWith('**')) return <b>{part.slice(2, -2)}</b>;
  return part.startsWith('`') ? <code>{part.slice(1, -1)}</code> : part;
});

/** The small part of markdown that people use here: paragraphs, lists, bold and code. */
function Prose({ text }) {
  const blocks = [];
  for (const line of text.split('\n')) {
    const last = blocks[blocks.length - 1];
    if (/^[-*] /.test(line)) {
      if (last && last.items) last.items.push(line.slice(2));
      else blocks.push({ items: [line.slice(2)] });
    } else if (line.trim()) blocks.push({ line });
  }
  return (
    <div class="prose">
      {blocks.map((block, n) => (block.items
        ? <ul key={n}>{block.items.map((item, at) => <li key={at}>{inline(item)}</li>)}</ul>
        : <p key={n}>{inline(block.line)}</p>))}
    </div>
  );
}

const deeds = {
  created: () => 'created the issue',
  state: (to) => <>moved it to <b>{to}</b></>,
  assignee: (to, who) => {
    if (to === who) return 'took it';
    return to ? <>gave it to <b>{to}</b></> : 'took the person off';
  },
  priority: (to) => <>set the priority to <b>{to}</b></>,
  labels: () => 'changed the labels',
  estimate: (to) => (to ? <>set the estimate to <b>{to}</b></> : 'removed the estimate'),
  cycle: (to) => (to ? <>moved it to <b>cycle {to}</b></> : 'took it out of the cycle'),
  title: () => 'changed the title',
  description: () => 'changed the description',
};

function Timeline({ issue }) {
  const [quiet, setQuiet] = useState(false);
  const rows = [
    ...(quiet ? [] : issue.activity.map((row) => ({ ...row, person: row.actor }))),
    ...issue.comments.map((row) => ({ ...row, at: row.createdAt, person: row.author })),
  ].sort((a, b) => a.at - b.at);
  return (
    <section class="timeline" aria-label="Activity">
      <header>
        <h3>Activity</h3>
        <button type="button" class="link" onClick={() => setQuiet(!quiet)}>{quiet ? 'Show everything' : 'Show comments only'}</button>
      </header>
      <ol>
        {rows.map((row) => (row.body ? (
          <li class="comment" key={row.id}>
            <Avatar person={row.person} size={22} />
            <div><p><b>{row.person.name}</b> <time>{ago(row.at)}</time></p><Prose text={row.body} /></div>
          </li>
        ) : (
          <li key={row.id}><Avatar person={row.person} size={16} /><p><b>{row.person.name}</b> {deeds[row.kind](row.to, row.person.name)} <time>{ago(row.at)}</time></p></li>
        )))}
        {!rows.length && <li class="none">No comments yet</li>}
      </ol>
    </section>
  );
}

function Reply({ issue }) {
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  async function send(event) {
    event.preventDefault();
    if (!text.trim() || busy) return;
    setBusy(true);
    try {
      const data = await asUser('Sign in to write a comment.', () => request(ADD_COMMENT, { issue: issue.id, body: text.trim() }));
      if (data) {
        publish({ issue, comment: data.addComment.comment });
        setText('');
      }
    } catch (error) {
      notify(error.message);
    }
    setBusy(false);
  }
  return (
    <form class="reply" onSubmit={send}>
      <textarea aria-label="Comment" placeholder="Write a comment" rows={3} value={text} onInput={(event) => setText(event.target.value)} onKeyDown={(event) => event.key === 'Enter' && (event.metaKey || event.ctrlKey) && send(event)} />
      <button class="main" disabled={busy || !text.trim()}>Comment</button>
    </form>
  );
}

function Edit({ issue, onDone }) {
  const [title, setTitle] = useState(issue.title);
  const [description, setDescription] = useState(issue.description);
  const first = useRef(null);
  useLayoutEffect(() => first.current.focus(), []);
  async function save(event) {
    event.preventDefault();
    const input = {};
    if (title.trim() !== issue.title) input.title = title;
    if (description.trim() !== issue.description) input.description = description;
    if (!Object.keys(input).length || (await change(issue, input))) onDone(description.trim());
  }
  return (
    <form class="edit" onSubmit={save} onKeyDown={(event) => event.key === 'Escape' && onDone(issue.description)}>
      <input class="big" ref={first} aria-label="Title" required value={title} onInput={(event) => setTitle(event.target.value)} />
      <textarea aria-label="Description" rows={10} value={description} onInput={(event) => setDescription(event.target.value)} />
      <div class="actions"><button type="button" class="plain" onClick={() => onDone(issue.description)}>Cancel</button><button class="main">Save</button></div>
    </form>
  );
}

function Merge({ issue, onClose }) {
  const [ids, setIds] = useState('');
  async function send(event) {
    event.preventDefault();
    try {
      const data = await request(MERGE_ISSUES, { into: issue.id, ids: ids.toUpperCase().split(/[\s,]+/).filter(Boolean) });
      publish({ issue: data.mergeIssues.issue });
      onClose();
    } catch (error) {
      notify(error.message);
    }
  }
  return (
    <Dialog title={`Merge into ${issue.id}`} kind="narrow" onClose={onClose}>
      <form class="stack" onSubmit={send}>
        <label>Duplicates<input required value={ids} placeholder="PLT-120 PLT-131" onInput={(event) => setIds(event.target.value)} /></label>
        <button class="main">Merge issues</button>
      </form>
    </Dialog>
  );
}

export function IssueView({ id }) {
  const space = useWorkspace();
  const { data: issue, error, patch, again } = useLoad(() => request(ISSUE, { id }).then((data) => data.issue), [id]);
  const [editing, setEditing] = useState(false);
  const [merging, setMerging] = useState(false);
  useChanges(({ issue: next, comment }) => {
    if (!next || next.id !== id) return;
    patch((old) => {
      const known = !comment || old.comments.some((one) => one.id === comment.id);
      return { ...old, ...next, comments: known ? old.comments : [...old.comments, comment] };
    });
    // The change left a line in the activity.
    if (!comment) again();
  });
  const open = (field) => () => {
    const row = document.querySelector(`.facts [data-field="${field}"]`);
    if (issue && row) edit(field, issue, row);
  };
  useKeys({ s: open('state'), a: open('assignee'), p: open('priority'), l: open('labels') });
  if (error) return <div class="scroll"><Failure error={error} again={again} /></div>;
  if (!issue || !space) return <div class="scroll issue ghost" aria-busy="true"><article><i /><i /><i /></article></div>;

  const copy = () => navigator.clipboard.writeText(`${location.origin}/issue/${id}`).then(
    () => notify('The link is in your clipboard.'),
    () => notify('The browser did not allow it.'),
  );
  const fact = (field, name, value) => (
    <div>
      <dt>{name}</dt>
      <dd><button type="button" class="fact" data-field={field} aria-label={name} onClick={(event) => edit(field, issue, event.currentTarget)}>{value}</button></dd>
    </div>
  );
  return (
    <div class="scroll issue">
      <article>
        {editing ? (
          <Edit issue={issue} onDone={(description) => { patch((old) => ({ ...old, description })); setEditing(false); }} />
        ) : (
          <>
            <h2 class="subject">{issue.title}</h2>
            {issue.description ? <Prose text={issue.description} /> : <p class="none">No description yet</p>}
            <div class="tools">
              <button type="button" class="plain" onClick={() => asUser('Sign in to change issues.', () => setEditing(true))}>Edit</button>
              <button type="button" class="plain" onClick={copy}><Icon name="link" size={14} />Copy link</button>
              {has('merge') && <button type="button" class="plain" onClick={() => setMerging(true)}>Merge duplicates</button>}
            </div>
          </>
        )}
        <Timeline issue={issue} />
        <Reply issue={issue} />
      </article>
      <aside class="facts" aria-label="Fields">
        <dl>
          {fact('state', 'Status', <><StateIcon state={issue.state} />{stateName(issue.state)}</>)}
          {fact('priority', 'Priority', <><PriorityIcon level={issue.priority} />{priorities[issue.priority]}</>)}
          {fact('assignee', 'Assignee', <><Avatar person={issue.assignee} size={18} />{issue.assignee ? issue.assignee.name : 'Nobody'}</>)}
          {fact('labels', 'Labels', issue.labels.length ? <span class="tags"><Labels ids={issue.labels} /></span> : 'Add a label')}
          {fact('cycle', 'Cycle', <><Icon name="cycle" size={15} />{issue.cycle ? `Cycle ${issue.cycle}` : 'No cycle'}</>)}
          {fact('estimate', 'Estimate', <><Icon name="chart" size={15} />{issue.estimate ? plural(issue.estimate, 'point') : 'No estimate'}</>)}
        </dl>
        <p>{issue.creator.name} created it on {day(issue.createdAt)}.</p>
      </aside>
      {merging && <Merge issue={issue} onClose={() => setMerging(false)} />}
    </div>
  );
}
