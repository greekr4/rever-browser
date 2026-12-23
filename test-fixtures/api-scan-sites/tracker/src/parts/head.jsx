import { newIssue } from '../lib/issues.js';
import { Icon } from './icons.jsx';

/** The bar on top of a page. A team page links to the other pages of the team. */
export const Head = ({ title, tabs, here, note, children }) => (
  <header class="head">
    <h1>{title || <i class="blank" />}</h1>
    {tabs && (
      <nav aria-label="Pages of the team">
        {[['board', 'Board'], ['list', 'List'], ['cycles', 'Cycles']].map(([id, name]) => (
          <a key={id} href={`/team/${tabs}/${id}`} aria-current={here === id ? 'page' : undefined}>{name}</a>
        ))}
      </nav>
    )}
    {note && <span class="note">{note}</span>}
    <span class="room" />
    {children}
    {tabs && <button type="button" class="plain" aria-label="New issue" onClick={() => newIssue()}><Icon name="plus" size={14} /><span>New issue</span></button>}
  </header>
);
