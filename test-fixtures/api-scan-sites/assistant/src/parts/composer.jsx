import { useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';
import { config, post } from '../lib/client.js';
import { draft, focusMessage } from '../lib/draft.js';
import { Icon } from './icons.jsx';
import { ModelPicker } from './models.jsx';

const LIMIT = 400000;
let count = 0;
const sizeOf = (size) => (size < 1000 ? `${size} bytes` : `${Math.round(size / 1000)} KB`);

export function FileChip({ file, onRemove }) {
  return (
    <li class={`chip${file.problem ? ' bad' : ''}`} aria-busy={file.busy}>
      <Icon name="file" />
      <span><strong>{file.name}</strong><small>{file.problem || (file.busy ? 'Adding' : sizeOf(file.size))}</small></span>
      {onRemove && <button type="button" aria-label={`Remove ${file.name}`} onClick={onRemove}><Icon name="close" size={14} /></button>}
    </li>
  );
}

export function Composer({ writing, onSend, onStop }) {
  const text = draft.use();
  const [files, setFiles] = useState([]);
  const [Voice, setVoice] = useState(null);
  const box = useRef(null);
  const picker = useRef(null);
  useLayoutEffect(focusMessage, []);
  useEffect(() => {
    if (config.flags.voice) import('./voice.jsx').then((module) => setVoice(() => module.default));
  }, []);
  useLayoutEffect(() => {
    box.current.style.height = 'auto';
    box.current.style.height = `${Math.min(box.current.scrollHeight, 220)}px`;
  }, [text]);

  const ready = files.filter((file) => file.id);
  const waiting = files.some((file) => file.busy);
  const send = () => {
    if (!text.trim() || writing || waiting) return;
    onSend(text.trim(), ready);
    draft.set('');
    setFiles([]);
    focusMessage();
  };
  const add = (event) => {
    const chosen = [...event.target.files].slice(0, 3 - files.length);
    event.target.value = '';
    for (const file of chosen) {
      const row = { key: (count += 1), name: file.name, size: file.size };
      const settle = (change) => setFiles((all) => all.map((one) => (one.key === row.key ? { ...one, busy: false, ...change } : one)));
      const problem = file.size > LIMIT ? 'Larger than 400 KB' : !file.size && 'This file is empty';
      setFiles((all) => [...all, { ...row, busy: !problem, problem }]);
      if (problem) continue;
      const form = new FormData();
      form.append('file', file);
      post('/files', form).then(settle, (error) => settle({ problem: error.message }));
    }
  };
  const key = (event) => {
    if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      send();
    }
  };
  return (
    <form class="composer" onSubmit={(event) => { event.preventDefault(); send(); }}>
      {files.length > 0 && <ul class="chips">{files.map((file) => <FileChip key={file.key} file={file} onRemove={() => setFiles((all) => all.filter((one) => one.key !== file.key))} />)}</ul>}
      <textarea id="message" ref={box} rows="1" aria-label="Message" placeholder="Ask anything" maxLength={12000} value={text}
        onInput={(event) => draft.set(event.target.value)} onKeyDown={key} />
      <div class="tools">
        <input ref={picker} type="file" multiple hidden accept=".txt,.md,.csv,.json,.pdf,.png,.jpg" onChange={add} />
        <button type="button" class="round" aria-label="Add a file" title="Add a file" disabled={files.length > 2} onClick={() => picker.current.click()}><Icon name="clip" /></button>
        {Voice && <Voice onText={(said) => draft.set((old) => (old ? `${old} ${said}` : said))} />}
        <ModelPicker />
        {writing
          ? <button type="button" class="go" aria-label="Stop" title="Stop" onClick={onStop}><svg viewBox="0 0 20 20" width="18" height="18" aria-hidden="true"><rect x="5.5" y="5.5" width="9" height="9" rx="2" fill="currentColor" /></svg></button>
          : <button class="go" aria-label="Send" title="Send" disabled={!text.trim() || waiting}><Icon name="send" /></button>}
      </div>
    </form>
  );
}
