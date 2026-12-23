import { change } from '../lib/issues.js';
import { useWorkspace, workspace } from '../lib/session.js';
import { Avatar, Icon, PriorityIcon, StateIcon, priorities } from './icons.jsx';
import { openMenu } from './menu.jsx';

export const Dot = ({ color }) => <i class="dot" style={{ background: color }} />;

export const stateName = (id) => {
  const all = workspace.get() ? workspace.get().states : [];
  return (all.find((state) => state.id === id) || { name: '' }).name;
};

export const people = (space) => [
  ...space.members.map((person) => ({ id: person.id, name: person.name, icon: <Avatar person={person} size={18} /> })),
  { id: 'none', name: 'Nobody', icon: <Avatar size={18} /> },
];
export const labels = (space) => space.labels.map((label) => ({ id: label.id, name: label.name, icon: <Dot color={label.color} /> }));
export const levels = () => [1, 2, 3, 4, 0].map((level) => ({ id: level, name: priorities[level], icon: <PriorityIcon level={level} /> }));

const menus = {
  state: {
    label: 'Change status',
    items: (space) => space.states.map((state) => ({ ...state, icon: <StateIcon state={state.id} /> })),
    input: (id) => ({ state: id }),
  },
  priority: { label: 'Set priority', items: levels, input: (id) => ({ priority: id }) },
  assignee: {
    label: 'Assign to',
    items: people,
    now: (issue) => [issue.assignee ? issue.assignee.id : 'none'],
    input: (id) => ({ assignee: id === 'none' ? null : id }),
  },
  labels: { label: 'Change labels', many: true, items: labels, now: (issue) => issue.labels, input: (ids) => ({ labels: ids }) },
  estimate: {
    label: 'Set estimate',
    items: () => [0, 1, 2, 3, 5, 8].map((points) => ({ id: points, name: points ? `${points} ${points === 1 ? 'point' : 'points'}` : 'No estimate' })),
    now: (issue) => [issue.estimate || 0],
    input: (points) => ({ estimate: points || null }),
  },
  cycle: {
    label: 'Move to cycle',
    items: (space) => [
      { id: space.cycle, name: `Cycle ${space.cycle}`, icon: <Icon name="cycle" size={15} /> },
      { id: space.cycle + 1, name: `Cycle ${space.cycle + 1}`, icon: <Icon name="cycle" size={15} /> },
      { id: 0, name: 'No cycle' },
    ],
    now: (issue) => [issue.cycle || 0],
    input: (number) => ({ cycle: number || null }),
  },
};

/** Opens the menu of a field and hands over what to save. */
export function choose(field, issue, anchor, save) {
  const { label, many, items, input, now = (from) => [from[field]] } = menus[field];
  openMenu({ anchor, label, many, items: items(workspace.get()), picked: now(issue), onPick: (value) => save(input(value)) });
}
export const edit = (field, issue, anchor) => choose(field, issue, anchor, async (input) => {
  await change(issue, input);
  // A card that landed in another column lost the focus on its way.
  if (document.activeElement !== document.body) return;
  const title = document.querySelector(`[data-issue="${issue.id}"] a.title`);
  if (title) title.focus();
});

/** A small button that shows a field of an issue and changes it. */
export const Field = ({ field, issue, label, children }) => (
  <button type="button" class="field" aria-label={label} title={label} onClick={(event) => edit(field, issue, event.currentTarget)}>{children}</button>
);

export function Labels({ ids }) {
  const space = useWorkspace();
  if (!space) return null;
  return ids.map((id) => {
    const label = space.labels.find((one) => one.id === id);
    return label && <span class="tag" key={id}><Dot color={label.color} />{label.name}</span>;
  });
}

const shortcuts = { s: 'state', a: 'assignee', p: 'priority', l: 'labels' };
/** The keys that work on the issue in focus. `lookup` finds an issue by its id. */
export function issueKeys(lookup) {
  const rows = () => [...document.querySelectorAll('[data-issue] a.title')];
  const step = (by) => () => {
    const all = rows();
    const next = all[Math.max(0, Math.min(all.length - 1, all.indexOf(document.activeElement) + by))];
    if (next) next.focus();
  };
  const keys = { j: step(1), ArrowDown: step(1), k: step(-1), ArrowUp: step(-1) };
  for (const [key, field] of Object.entries(shortcuts)) {
    keys[key] = () => {
      const row = document.activeElement.closest('[data-issue]');
      if (!row) return false;
      return edit(field, lookup(row.dataset.issue), row.querySelector('a.title'));
    };
  }
  return keys;
}
