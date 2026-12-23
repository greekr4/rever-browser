import { overlay } from '../lib/store.js';
import { Dialog } from './dialog.jsx';

const groups = [
  ['Anywhere', [['Search and commands', ['Ctrl', 'K']], ['New issue', ['C']], ['Filter by title', ['/']], ['This list', ['?']]]],
  ['On an issue in a list', [['Next issue', ['J']], ['Previous issue', ['K']], ['Open it', ['Enter']], ['Change status', ['S']], ['Assign to', ['A']], ['Set priority', ['P']], ['Change labels', ['L']]]],
];

export default function Keys() {
  return (
    <Dialog title="Keyboard shortcuts" kind="narrow" onClose={() => overlay.set(null)}>
      {groups.map(([name, rows]) => (
        <section class="keys" key={name}>
          <h3>{name}</h3>
          <dl>{rows.map(([what, keys]) => <div key={what}><dt>{what}</dt><dd>{keys.map((key) => <kbd key={key}>{key}</kbd>)}</dd></div>)}</dl>
        </section>
      ))}
    </Dialog>
  );
}
