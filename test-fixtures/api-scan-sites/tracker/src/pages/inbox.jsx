import { useState } from 'preact/hooks';
import { gql, request } from '../lib/graphql.js';
import { useLoad, useTitle } from '../lib/hooks.js';
import { useChanges } from '../lib/issues.js';
import { ago } from '../lib/format.js';
import { go } from '../lib/router.js';
import { useViewer, viewer as me } from '../lib/session.js';
import { notify } from '../lib/store.js';
import { Empty, Failure } from '../parts/dialog.jsx';
import { Head } from '../parts/head.jsx';
import { Avatar, StateIcon } from '../parts/icons.jsx';
import { IssueView } from '../parts/issue.jsx';
import { Gate } from '../parts/signin.jsx';
import { issueCard } from '../queries/issues.js';

const INBOX = gql`
  query Inbox {
    inbox {
      id
      kind
      text
      at
      read
      actor { ...Person }
      issue { ...IssueCard }
    }
  }
  ${issueCard}
`;
const MARK_READ = gql`
  mutation MarkRead($ids: [ID!]!) {
    markRead(ids: $ids) { unread }
  }
`;

const reason = (row) => ({
  assigned: 'gave this to you',
  mentioned: row.text,
  commented: row.text,
  moved: `moved it to ${row.text}`,
})[row.kind];

const Ghosts = () => <ul>{[0, 1, 2, 3, 4, 5].map((n) => <li class="ghost" key={n}><i /><i /></li>)}</ul>;

function Messages() {
  const { data, error, patch, again } = useLoad(() => request(INBOX).then(({ inbox }) => inbox), []);
  const [picked, setPicked] = useState(null);
  const [all, setAll] = useState(true);
  useChanges(({ issue }) => issue && patch((rows) => rows.map((row) => (row.issue.id === issue.id ? { ...row, issue } : row))));
  const read = (ids) => request(MARK_READ, { ids }).then(({ markRead }) => {
    patch((rows) => rows.map((row) => (ids.includes(row.id) ? { ...row, read: true } : row)));
    me.set({ ...me.get(), unread: markRead.unread });
  }, (failure) => notify(failure.message));
  const open = (row) => {
    if (!row.read) read([row.id]);
    // A small screen has no room for both.
    if (innerWidth < 900) go(`/issue/${row.issue.id}`);
    else setPicked(row);
  };
  const fresh = data ? data.filter((row) => !row.read) : [];
  const shown = data ? data.filter((row) => all || !row.read || (picked && picked.id === row.id)) : [];
  return (
    <>
      <Head title="Inbox" note={data && fresh.length > 0 && `${fresh.length} new`}>
        <button type="button" class="plain" aria-pressed={!all} onClick={() => setAll(!all)}>Only new</button>
        <button type="button" class="plain" disabled={!fresh.length} onClick={() => read(fresh.map((row) => row.id))}>Mark all as read</button>
      </Head>
      <div class="split">
        <div class="messages">
          {error && <Failure error={error} again={again} />}
          {!data && !error && <Ghosts />}
          {data && !shown.length && <Empty title="You read everything"><p>New messages show up here.</p></Empty>}
          <ul>
            {shown.map((row) => (
              <li key={row.id}>
                <button type="button" class={row.read ? '' : 'new'} aria-current={picked && picked.id === row.id ? 'true' : undefined} onClick={() => open(row)}>
                  <Avatar person={row.actor} size={28} />
                  <span class="what">
                    <span><small>{row.issue.id}</small> <b>{row.issue.title}</b></span>
                    <span>{row.actor.name.split(' ')[0]}{row.kind === 'commented' || row.kind === 'mentioned' ? ': ' : ' '}{reason(row)}</span>
                  </span>
                  <span class="when"><StateIcon state={row.issue.state} /><time>{ago(row.at)}</time></span>
                </button>
              </li>
            ))}
          </ul>
        </div>
        <div class="preview">
          {picked ? <IssueView key={picked.issue.id} id={picked.issue.id} /> : <Empty title="Pick a message"><p>Its issue opens here.</p></Empty>}
        </div>
      </div>
    </>
  );
}

export default function Inbox() {
  const viewer = useViewer();
  useTitle('Inbox');
  return (
    <main class="page inbox">
      {viewer ? <Messages /> : <Head title="Inbox" />}
      {viewer === undefined && <div class="split" aria-busy="true"><div class="messages"><Ghosts /></div></div>}
      {viewer === null && <Gate title="Sign in to see your inbox">You find everything here that people send your way.</Gate>}
    </main>
  );
}
