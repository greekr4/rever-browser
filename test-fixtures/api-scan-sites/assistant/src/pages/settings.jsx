import { useEffect, useState } from 'preact/hooks';
import { config, get, patch, post, remove, session } from '../lib/client.js';
import { start } from '../lib/history.js';
import { useLoad } from '../lib/hooks.js';
import { closeOverlay, overlay } from '../lib/overlay.js';
import { go, redirect } from '../lib/router.js';
import { Confirm } from '../parts/dialog.jsx';

const TONES = [['plain', 'Plain'], ['warm', 'Warm'], ['brief', 'Brief']];

function Personal({ data, onChange }) {
  const [text, setText] = useState(data.instructions);
  const [tone, setTone] = useState(data.tone);
  const [state, setState] = useState('');
  const save = (event) => {
    event.preventDefault();
    setState('Saving');
    patch('/settings', { instructions: text, tone }).then((next) => { onChange(next); setState('Saved'); }, (error) => setState(error.message));
  };
  return (
    <form onSubmit={save} onInput={() => setState('')}>
      <h2>How answers should be</h2>
      <label class="field">What should every answer know about you?
        <textarea rows="4" maxLength={1500} value={text} onInput={(event) => setText(event.target.value)} />
      </label>
      <fieldset>
        <legend>Tone</legend>
        {TONES.map(([id, label]) => <label key={id}><input type="radio" name="tone" checked={tone === id} onChange={() => setTone(id)} />{label}</label>)}
      </fieldset>
      <div class="buttons"><span role="status">{state}</span><button class="main" disabled={text === data.instructions && tone === data.tone}>Save</button></div>
    </form>
  );
}

function Memory({ data, onChange }) {
  const [problem, setProblem] = useState('');
  const fail = (error) => setProblem(error.message);
  const flip = () => patch('/settings', { remember: !data.remember }).then(onChange, fail);
  const forget = (memory) => remove(`/memories/${memory.id}`)
    .then(() => onChange({ ...data, memories: data.memories.filter((one) => one !== memory) }), fail);
  return (
    <section>
      <div class="split">
        <h2>Memory</h2>
        <label class="switch"><input type="checkbox" role="switch" checked={data.remember} onChange={flip} />Remember details from my chats</label>
      </div>
      {problem && <p class="problem" role="alert">{problem}</p>}
      <ul class="facts">
        {data.memories.map((memory) => (
          <li key={memory.id}>
            <span>{memory.text}<small>From {memory.from}</small></span>
            <button type="button" class="quiet" aria-label={`Forget: ${memory.text}`} onClick={() => forget(memory)}>Forget</button>
          </li>
        ))}
      </ul>
      {!data.memories.length && <p class="note">Nothing is remembered.</p>}
    </section>
  );
}

function Data() {
  const [said, setSaid] = useState('');
  const wipe = () => remove('/chats').then(() => { setSaid('All chats are gone.'); start(); });
  const close = (form) => remove('/account', { password: form.get('password') }).then(() => { session.set(null); go('/'); });
  const askWipe = () => overlay.set(<Confirm title="Delete all chats?" text="Your whole history will be gone. This cannot be undone." label="Delete all" action={wipe} onClose={closeOverlay} />);
  const askClose = () => overlay.set(
    <Confirm title="Delete your account?" text="Your chats, your settings and the memory will be gone. This cannot be undone." label="Delete for good" action={close} onClose={closeOverlay}>
      <label class="field">Password<input name="password" type="password" autocomplete="current-password" required /></label>
    </Confirm>,
  );
  const save = () => post('/account/export', { format: 'markdown' }).then((job) => setSaid(`We will send you ${job.chats} chats by mail.`));
  return (
    <section>
      <h2>Your data</h2>
      {config.flags.export && (
        <div class="split"><p>Get a copy of all chats by mail.</p><button type="button" class="quiet" onClick={save}>Export chats</button></div>
      )}
      <div class="split"><p>Delete every chat and every shared link.</p><button type="button" class="quiet red" onClick={askWipe}>Delete all chats</button></div>
      <div class="split"><p>Close the account and delete all that belongs to it.</p><button type="button" class="quiet red" onClick={askClose}>Delete account</button></div>
      {said && <p class="note" role="status">{said}</p>}
    </section>
  );
}

export default function Settings() {
  const who = session.use();
  const { data, error, set, again } = useLoad(() => (who ? get('/settings') : new Promise(() => {})));
  useEffect(() => {
    document.title = 'Settings - Assistant';
    if (!who) redirect('/login?next=/settings');
  }, []);
  if (!who) {
    return <main class="blank"><h1>Log in to see your settings</h1><p>They belong to an account.</p><div class="buttons"><a class="main" href="/login?next=/settings">Log in</a></div></main>;
  }
  return (
    <main class="settings">
      <div class="column">
        <h1>Settings</h1>
        <p class="note">You are logged in as {who.email}</p>
        {error && <p class="problem" role="alert">{error.message} <button type="button" class="link" onClick={again}>Try again</button></p>}
        {!data && !error && <div class="ghosts" aria-busy="true">{[40, 90, 70].map((width) => <i key={width} style={{ width: `${width}%` }} />)}</div>}
        {data && <><Personal data={data} onChange={set} /><Memory data={data} onChange={set} /><Data /></>}
      </div>
    </main>
  );
}
