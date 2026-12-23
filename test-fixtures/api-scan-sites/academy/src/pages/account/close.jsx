import { useState } from 'preact/hooks';
import { createServerReference, useAction } from '../../client/action.js';
import { Link } from '../../client/link.jsx';
import { useSession, useTitle } from '../../lib/session.js';

const closeAccount = createServerReference('40f5d20ab98c4e7163a9cf0be4d87251c30b6a9f18');

export default function Close() {
  useTitle('Close account');
  const { viewer } = useSession();
  const { busy, result, run } = useAction(closeAccount);
  const [typed, setTyped] = useState('');
  const close = (event) => {
    event.preventDefault();
    run(new FormData(event.target));
  };
  return (
    <main id="main" tabIndex={-1} class="page narrow">
      <h1>Close your account</h1>
      <p class="lead">Your courses and your place in them are deleted at once. Nobody can bring them back.</p>
      <form class="stack" onSubmit={close}>
        <label>Type your email to confirm<input type="email" name="email" required autocomplete="off" value={typed} onInput={(event) => setTyped(event.target.value)} /></label>
        {result && !result.ok && <p class="problem" role="alert">{result.message}</p>}
        <p class="ways">
          <button class="button danger" disabled={busy || !viewer || typed.trim() !== viewer.email}>Close my account for good</button>
          <Link class="quiet" href="/account">Keep it</Link>
        </p>
      </form>
    </main>
  );
}
