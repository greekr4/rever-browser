import { useState } from 'preact/hooks';
import { createServerReference, useAction } from '../../client/action.js';
import { Cards } from '../../components/card.jsx';
import { Dialog } from '../../components/dialog.jsx';
import { Face } from '../../components/face.jsx';
import { firstName } from '../../lib/format.js';
import { useSession, useTitle } from '../../lib/session.js';

export const __N_SSP = true;

const writeToTeacher = createServerReference('40e97a04c5b8f21d3360dfae7218bb9c054f6612ad');

function Message({ teacher, onClose }) {
  const { viewer } = useSession();
  const { busy, result, run } = useAction(writeToTeacher);
  const send = (event) => {
    event.preventDefault();
    run(new FormData(event.target));
  };
  return (
    <Dialog title={`Write to ${firstName(teacher.name)}`} onClose={onClose}>
      {result && result.ok ? (
        <div class="sent"><p role="status">{result.message}</p><button type="button" class="button" onClick={onClose}>Done</button></div>
      ) : (
        <form class="stack" onSubmit={send}>
          <label>Your name<input name="name" required autocomplete="name" defaultValue={viewer ? viewer.name : ''} /></label>
          <label>Email<input type="email" name="email" required autocomplete="email" defaultValue={viewer ? viewer.email : ''} /></label>
          <label>Message<textarea name="message" rows="5" required maxLength={1000} /></label>
          {result && <p class="problem" role="alert">{result.message}</p>}
          <button class="button" disabled={busy}>Send message</button>
        </form>
      )}
    </Dialog>
  );
}

export default function Teacher({ teacher, courses }) {
  useTitle(teacher.name);
  const [writing, setWriting] = useState(false);
  return (
    <main id="main" tabIndex={-1} class="page">
      <div class="person">
        <Face teacher={teacher} large />
        <div>
          <p class="kicker">{teacher.craft}</p>
          <h1>{teacher.name}</h1>
          <div class="prose">{teacher.bio.map((text) => <p key={text}>{text}</p>)}</div>
          <button type="button" class="button light" onClick={() => setWriting(true)}>Write to {firstName(teacher.name)}</button>
        </div>
      </div>
      <section>
        <h2>Courses by {firstName(teacher.name)}</h2>
        <Cards courses={courses} />
      </section>
      {writing && <Message teacher={teacher} onClose={() => setWriting(false)} />}
    </main>
  );
}
