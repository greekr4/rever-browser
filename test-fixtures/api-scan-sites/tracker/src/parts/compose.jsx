import { useState } from 'preact/hooks';
import { create } from '../lib/issues.js';
import { boot } from '../lib/graphql.js';
import { useWorkspace } from '../lib/session.js';
import { notify, overlay } from '../lib/store.js';
import { Dialog } from './dialog.jsx';
import { choose, labels as labelItems, stateName } from './fields.jsx';
import { Avatar, Icon, PriorityIcon, StateIcon, priorities } from './icons.jsx';
import { openMenu } from './menu.jsx';

export default function Compose({ state }) {
  const space = useWorkspace();
  const here = location.pathname.match(/^\/team\/([A-Z]+)/) || location.pathname.match(/^\/issue\/([A-Z]+)-/);
  const [draft, setDraft] = useState({ team: here ? here[1] : boot.team, title: '', description: '', state, priority: 0, assignee: null, labels: [] });
  const [problem, setProblem] = useState('');
  const [busy, setBusy] = useState(false);
  const set = (fields) => setDraft((old) => ({ ...old, ...fields }));
  const close = () => overlay.set(null);
  async function send(event) {
    event.preventDefault();
    if (busy) return;
    if (!draft.title.trim()) { setProblem('Give the issue a title.'); return; }
    setBusy(true);
    try {
      const { assignee, ...rest } = draft;
      const issue = await create({ ...rest, assignee: assignee ? assignee.id : null });
      close();
      notify(`${issue.id} was created.`, { href: `/issue/${issue.id}`, name: 'Open it' });
    } catch (error) {
      setProblem(error.message);
      setBusy(false);
    }
  }
  const pick = (field) => (event) => choose(field, draft, event.currentTarget, (input) => {
    if (!('assignee' in input)) set(input);
    else set({ assignee: space.members.find((person) => person.id === input.assignee) || null });
  });
  const team = space.teams.find((one) => one.id === draft.team);
  const picked = labelItems(space).filter((label) => draft.labels.includes(label.id));
  return (
    <Dialog title="New issue" kind="compose" onClose={close}>
      <form onSubmit={send} onKeyDown={(event) => event.key === 'Enter' && (event.metaKey || event.ctrlKey) && send(event)}>
        <input class="big" aria-label="Title" placeholder="Issue title" value={draft.title} autocomplete="off" onInput={(event) => { set({ title: event.target.value }); setProblem(''); }} />
        <textarea aria-label="Description" placeholder="What happens and what should happen?" rows={6} value={draft.description} onInput={(event) => set({ description: event.target.value })} />
        <div class="chips">
          <button type="button" class="chip" aria-label="Team" onClick={(event) => openMenu({ anchor: event.currentTarget, label: 'Pick a team', items: space.teams, picked: [draft.team], onPick: (id) => set({ team: id }) })}><Icon name="layers" size={14} />{team.name}</button>
          <button type="button" class="chip" aria-label="Status" onClick={pick('state')}><StateIcon state={draft.state} />{stateName(draft.state)}</button>
          <button type="button" class="chip" aria-label="Priority" onClick={pick('priority')}><PriorityIcon level={draft.priority} />{draft.priority ? priorities[draft.priority] : 'Priority'}</button>
          <button type="button" class="chip" aria-label="Assignee" onClick={pick('assignee')}><Avatar person={draft.assignee} size={16} />{draft.assignee ? draft.assignee.name : 'Assignee'}</button>
          <button type="button" class="chip" aria-label="Labels" onClick={pick('labels')}>{picked.length ? picked.map((label) => label.icon) : <Icon name="tag" size={14} />}{picked.length ? picked.map((label) => label.name).join(' and ') : 'Labels'}</button>
        </div>
        <footer>
          {problem && <p class="problem" role="alert">{problem}</p>}
          <button type="button" class="plain" onClick={close}>Cancel</button>
          <button class="main" disabled={busy}>Create issue</button>
        </footer>
      </form>
    </Dialog>
  );
}
