import { useEffect } from 'preact/hooks';
import { createServerReference, useAction } from '../client/action.js';
import { router } from '../client/router.js';
import { useSession, useTitle } from '../lib/session.js';

const logIn = createServerReference('40a3bc7e0f41d92865d7e13c90fa2be8475d06c91e');

export default function Login() {
  useTitle('Log in');
  const { viewer, setViewer } = useSession();
  const { busy, result, run } = useAction(logIn);
  // The way back can lead here after the login.
  useEffect(() => { if (viewer) router.replace('/learn'); }, []);
  const enter = async (event) => {
    event.preventDefault();
    const answer = await run(new FormData(event.target));
    if (answer.ok) setViewer(answer.viewer);
  };
  return (
    <main id="main" tabIndex={-1} class="page gate">
      <form class="stack" onSubmit={enter}>
        <h1>Log in</h1>
        <label>Email<input type="email" name="email" required autocomplete="username" /></label>
        <label>Password<input type="password" name="password" required autocomplete="current-password" /></label>
        {result && !result.ok && <p class="problem" role="alert">{result.message}</p>}
        <button class="button wide" disabled={busy}>Log in</button>
        <p class="demo">Demo account<b>demo@example.test</b>Password<b>demo-pass</b></p>
      </form>
    </main>
  );
}
