import { useLayoutEffect, useRef, useState } from 'preact/hooks';
import { put } from '../lib/client.js';
import { reveal, useCopy } from '../lib/hooks.js';
import { Markdown } from '../lib/markdown.jsx';
import { nameOf } from '../lib/models.js';
import { FileChip } from './composer.jsx';
import { Icon } from './icons.jsx';

const Tool = ({ icon, label, ...rest }) => <button type="button" class="round" aria-label={label} title={label} {...rest}><Icon name={icon} size={17} /></button>;

function EditBox({ start, onSave, onClose }) {
  const [text, setText] = useState(start);
  const box = useRef(null);
  useLayoutEffect(() => { box.current.focus(); box.current.setSelectionRange(start.length, start.length); }, []);
  const submit = (event) => {
    event.preventDefault();
    if (text.trim()) onSave(text.trim());
  };
  const key = (event) => {
    if (event.key === 'Escape') onClose();
    if (event.key === 'Enter' && event.target === box.current && !event.shiftKey && !event.isComposing) submit(event);
  };
  return (
    <form class="question editing" onSubmit={submit} onKeyDown={key}>
      <textarea ref={box} aria-label="Edit your question" rows={Math.min(8, text.split('\n').length + 1)} value={text} onInput={(event) => setText(event.target.value)} />
      <div class="buttons">
        <button type="button" class="quiet" onClick={onClose}>Cancel</button>
        <button class="main" disabled={!text.trim()}>Ask again</button>
      </div>
    </form>
  );
}

export function Question({ message, onEdit }) {
  const [editing, setEditing] = useState(false);
  // While an answer is written nothing else can be asked.
  if (editing && onEdit) return <EditBox start={message.text} onClose={() => setEditing(false)} onSave={(text) => { setEditing(false); onEdit(text); }} />;
  return (
    <div class="question">
      {message.files?.length > 0 && <ul class="chips">{message.files.map((file) => <FileChip key={file.id} file={file} />)}</ul>}
      <p>{message.text}</p>
      {onEdit && <Tool icon="edit" label="Edit" onClick={() => setEditing(true)} />}
    </div>
  );
}

const REASONS = [['wrong', 'Not correct'], ['long', 'Too long'], ['other_question', 'Not what I asked']];

export function AnswerBlock({ message, last, onRetry }) {
  const [said, copy] = useCopy();
  const [rated, setRated] = useState(message.rated || 'none');
  const [asking, setAsking] = useState(false);
  const [thanks, setThanks] = useState(false);
  const rate = (value) => {
    const next = value === rated ? 'none' : value;
    setRated(next);
    setAsking(next === 'down');
    setThanks(false);
    put(`/messages/${message.id}/feedback`, { value: next }).catch(() => setRated(rated));
  };
  const explain = (reason) => put(`/messages/${message.id}/feedback`, { value: 'down', reason }).then(() => { setAsking(false); setThanks(true); }, () => setAsking(false));
  return (
    <div class="answer" aria-busy={message.writing}>
      {!message.text && message.writing ? <p class="thinking" role="status">Thinking<i /><i /><i /></p> : <Markdown text={message.text} writing={message.writing} />}
      {message.failed && <p class="problem" role="alert">{message.failed} <button type="button" class="link" onClick={onRetry}>Try again</button></p>}
      {message.stopped && <p class="note">You stopped this answer.</p>}
      {!message.writing && !message.failed && (
        <div class="acts">
          <Tool icon={said === 'Copied' ? 'check' : 'copy'} label={said || 'Copy'} onClick={() => copy(message.text)} />
          <Tool icon="good" label="Good answer" aria-pressed={rated === 'up'} onClick={() => rate('up')} />
          <Tool icon="bad" label="Bad answer" aria-pressed={rated === 'down'} onClick={() => rate('down')} />
          {last && <Tool icon="again" label="Try again" onClick={onRetry} />}
          <small>{nameOf(message.model)}</small>
        </div>
      )}
      {asking && (
        <div class="reasons" role="group" aria-label="What went wrong" ref={reveal}>
          <span>What went wrong?</span>
          {REASONS.map(([id, label]) => <button key={id} type="button" onClick={() => explain(id)}>{label}</button>)}
        </div>
      )}
      {thanks && <p class="note" role="status">Thank you. That helps.</p>}
    </div>
  );
}
