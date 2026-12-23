import { useState } from 'preact/hooks';
import { post } from '../lib/client.js';
import { useCopy } from '../lib/hooks.js';
import { Dialog } from './dialog.jsx';

export function Share({ chat, onClose, onShared }) {
  const [share, setShare] = useState(chat.share);
  const [problem, setProblem] = useState('');
  const [said, copy] = useCopy();
  const link = `${location.origin}/share/${share}`;
  const create = () => post(`/chats/${chat.id}/share`).then((made) => { setShare(made.share); onShared?.(made.share); }, (error) => setProblem(error.message));
  return (
    <Dialog title="Share this chat" onClose={onClose}>
      <p>Everybody with the link can read <strong>{chat.title}</strong>. Your name and your files stay private.</p>
      {problem && <p class="problem" role="alert">{problem}</p>}
      {share ? (
        <>
          <label class="field">Link<input readOnly value={link} onFocus={(event) => event.target.select()} /></label>
          <div class="buttons">
            <a class="quiet" href={`/share/${share}`} target="_blank" rel="noreferrer">Open the page</a>
            <button type="button" class="main" onClick={() => copy(link)}>{said || 'Copy link'}</button>
          </div>
        </>
      ) : (
        <div class="buttons">
          <button type="button" class="quiet" onClick={onClose}>Cancel</button>
          <button type="button" class="main" onClick={create}>Create link</button>
        </div>
      )}
    </Dialog>
  );
}
