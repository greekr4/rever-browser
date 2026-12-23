import { useEffect, useState } from 'preact/hooks';
import { boot, request } from '../lib/graphql.js';
import { filterOf, newIssue } from '../lib/issues.js';
import { go } from '../lib/router.js';
import { asUser, has, signOut, useViewer, useWorkspace } from '../lib/session.js';
import { notify, overlay } from '../lib/store.js';
import { EXPORT_ISSUES, SEARCH_ISSUES } from '../queries/issues.js';
import { Dialog } from './dialog.jsx';
import { Avatar, Icon, StateIcon } from './icons.jsx';

async function exportIssues() {
  const [, team] = location.pathname.match(/^\/team\/([A-Z]+)/) || [];
  const filter = filterOf(new URLSearchParams(location.search));
  const data = await asUser('Sign in to export issues.', () => request(EXPORT_ISSUES, { team, filter }));
  if (!data) return;
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([data.exportIssues.content], { type: 'text/csv' }));
  link.download = data.exportIssues.filename;
  link.click();
  URL.revokeObjectURL(link.href);
}

function commandsFor(viewer, space) {
  const open = (name, icon, href) => ({ name, icon, run: () => go(href) });
  return [
    { name: 'New issue', icon: 'plus', key: 'C', run: () => newIssue() },
    open('Go to inbox', 'inbox', '/inbox'),
    ...(viewer ? [open('Go to my issues', 'people', `/issues?assignee=${viewer.id}`)] : []),
    ...(space ? space.teams : []).flatMap((team) => [
      open(`Go to ${team.name} board`, 'board', `/team/${team.id}/board`),
      open(`Go to ${team.name} list`, 'list', `/team/${team.id}/list`),
      open(`Go to ${team.name} cycles`, 'cycle', `/team/${team.id}/cycles`),
    ]),
    open('Go to all issues', 'layers', '/issues'),
    open('Go to insights', 'chart', '/insights'),
    open('Go to settings', 'cog', '/settings'),
    ...(has('export') ? [{ name: 'Export issues as CSV', icon: 'text', run: exportIssues }] : []),
    { name: 'Keyboard shortcuts', icon: 'keys', key: '?', run: () => overlay.set({ name: 'keys' }) },
    viewer
      ? { name: 'Sign out', icon: 'leave', run: () => signOut().then(() => go(`/team/${boot.team}/board`)) }
      : open('Sign in', 'leave', '/login'),
  ];
}

const NONE = 'Nothing matches this. Try another word.';

export default function Palette() {
  const viewer = useViewer();
  const space = useWorkspace();
  const [text, setText] = useState('');
  const [found, setFound] = useState([]);
  const [at, setAt] = useState(0);
  const [note, setNote] = useState('');
  const wanted = text.trim();
  useEffect(() => {
    if (wanted.length < 2) { setFound([]); setNote(NONE); return undefined; }
    let live = true;
    setNote('Searching');
    const timer = setTimeout(() => {
      request(SEARCH_ISSUES, { text: wanted, first: 8 }).then(
        (data) => { if (live) { setFound(data.searchIssues); setAt(0); setNote(NONE); } },
        (error) => { if (live) { setFound([]); setNote('The search did not work.'); } notify(error.message); },
      );
    }, 220);
    return () => { live = false; clearTimeout(timer); };
  }, [wanted]);
  const words = wanted.toLowerCase().split(/\s+/);
  const commands = commandsFor(viewer, space).filter((command) => words.every((word) => command.name.toLowerCase().includes(word)));
  const rows = [
    ...found.map((issue) => ({ issue, name: issue.title, run: () => go(`/issue/${issue.id}`) })),
    ...commands,
  ];
  const run = (row) => {
    overlay.set(null);
    Promise.resolve(row.run()).catch((error) => notify(error.message));
  };
  const press = (event) => {
    if (event.key === 'ArrowDown') setAt(Math.min(at + 1, rows.length - 1));
    else if (event.key === 'ArrowUp') setAt(Math.max(at - 1, 0));
    else if (event.key === 'Enter' && rows[at]) run(rows[at]);
    else return;
    event.preventDefault();
  };
  useEffect(() => {
    const row = document.querySelector('.palette .at');
    if (row) row.scrollIntoView({ block: 'nearest' });
  }, [at]);
  return (
    <Dialog title="Search and commands" kind="palette" onClose={() => overlay.set(null)}>
      <input class="big" aria-label="Search issues or run a command" placeholder="Search issues or run a command" value={text} autocomplete="off" onInput={(event) => { setText(event.target.value); setAt(0); }} onKeyDown={press} />
      <div role="listbox" aria-label="Results">
        {rows.map((row, n) => (
          <div key={row.issue ? row.issue.id : row.name}>
            {n === 0 && row.issue && <h3>Issues</h3>}
            {n === found.length && <h3>Commands</h3>}
            <button type="button" role="option" tabIndex={-1} aria-selected={n === at} class={n === at ? 'at' : ''} onPointerMove={() => n !== at && setAt(n)} onClick={() => run(row)}>
              {row.issue ? <StateIcon state={row.issue.state} /> : <Icon name={row.icon} />}
              {row.issue && <small>{row.issue.id}</small>}
              <span>{row.name}</span>
              {row.issue ? <Avatar person={row.issue.assignee} size={18} /> : row.key && <kbd>{row.key}</kbd>}
            </button>
          </div>
        ))}
        {!rows.length && <p class="none">{note}</p>}
      </div>
    </Dialog>
  );
}
