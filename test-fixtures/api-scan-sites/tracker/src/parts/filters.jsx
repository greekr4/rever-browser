import { useEffect, useRef, useState } from 'preact/hooks';
import { setParams } from '../lib/router.js';
import { useWorkspace } from '../lib/session.js';
import { labels, levels, people } from './fields.jsx';
import { Icon } from './icons.jsx';
import { openMenu } from './menu.jsx';

const lists = {
  assignee: { name: 'Assignee', icon: 'people', items: people },
  label: { name: 'Label', icon: 'tag', items: labels },
  priority: { name: 'Priority', icon: 'chart', items: levels },
};

function Pick({ field, params }) {
  const space = useWorkspace();
  const { name, icon, items } = lists[field];
  const all = space ? items(space) : [];
  const picked = all.find((item) => String(item.id) === params.get(field));
  const pick = (event) => openMenu({
    anchor: event.currentTarget,
    label: `Filter by ${name.toLowerCase()}`,
    items: all,
    picked: picked ? [picked.id] : [],
    onPick: (id) => setParams({ [field]: id }),
  });
  return (
    <span class={picked ? 'pick on' : 'pick'}>
      <button type="button" disabled={!space} onClick={pick}>{picked ? picked.icon : <Icon name={icon} size={14} />}{picked ? picked.name : name}</button>
      {picked && <button type="button" aria-label={`Clear ${name.toLowerCase()}`} onClick={() => setParams({ [field]: null })}><Icon name="close" size={12} /></button>}
    </span>
  );
}

/** The filters of the board and the list. They live in the address. */
export function Filters({ params }) {
  const [text, setText] = useState(params.get('q') || '');
  const sent = useRef(text);
  useEffect(() => {
    if (text === sent.current) return undefined;
    const timer = setTimeout(() => { sent.current = text; setParams({ q: text.trim() }); }, 300);
    return () => clearTimeout(timer);
  }, [text]);
  // The address may change under the field: a view of the side bar or the back button.
  const outside = params.get('q') || '';
  useEffect(() => {
    if (outside !== sent.current.trim()) { sent.current = outside; setText(outside); }
  }, [outside]);
  const any = ['q', 'assignee', 'label', 'priority', 'cycle'].some((name) => params.has(name));
  return (
    <div class="filters">
      <label class="find"><Icon name="search" size={14} /><input type="search" id="find" aria-label="Filter by title" placeholder="Filter by title" value={text} autocomplete="off" onInput={(event) => setText(event.target.value)} onKeyDown={(event) => event.key === 'Escape' && event.target.blur()} /></label>
      <Pick field="assignee" params={params} />
      <Pick field="label" params={params} />
      <Pick field="priority" params={params} />
      {params.has('cycle') && (
        <span class="pick on"><button type="button" onClick={() => setParams({ cycle: null })}><Icon name="cycle" size={14} />Cycle {params.get('cycle')}<Icon name="close" size={12} /></button></span>
      )}
      {any && <button type="button" class="link" onClick={() => setParams({ q: null, assignee: null, label: null, priority: null, cycle: null })}>Clear all</button>}
    </div>
  );
}
