import { useState } from 'preact/hooks';
import { askSignIn, prompt, signIn } from '../lib/session.js';
import { useStore } from '../lib/store.js';
import { Dialog } from './dialog.jsx';

export function SignInForm({ onDone }) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [problem, setProblem] = useState('');
  const [busy, setBusy] = useState(false);
  async function send(event) {
    event.preventDefault();
    setBusy(true);
    setProblem('');
    try {
      await signIn(email.trim(), password);
      onDone();
    } catch (error) {
      setProblem(error.message);
      setBusy(false);
    }
  }
  return (
    <form class="stack" onSubmit={send}>
      <label>Email<input type="email" required autocomplete="username" value={email} onInput={(event) => setEmail(event.target.value)} /></label>
      <label>Password<input type="password" required autocomplete="current-password" value={password} onInput={(event) => setPassword(event.target.value)} /></label>
      {problem && <p class="problem" role="alert">{problem}</p>}
      <button class="main" disabled={busy}>Sign in</button>
      <dl class="demo">
        <div><dt>Demo account</dt><dd>demo@example.test</dd></div>
        <div><dt>Password</dt><dd>demo-pass</dd></div>
      </dl>
    </form>
  );
}

/** The sign in that a page asks for in the middle of something. */
export function SignInHost() {
  const ask = useStore(prompt);
  return ask && (
    <Dialog title="Sign in" kind="narrow" onClose={() => ask.done(false)}>
      <p class="reason">{ask.reason}</p>
      <SignInForm onDone={() => ask.done(true)} />
    </Dialog>
  );
}

/** What a page shows when it needs an account. */
export const Gate = ({ title, children }) => (
  <div class="gate">
    <h2>{title}</h2>
    <p>{children}</p>
    <button type="button" class="main" onClick={() => askSignIn(title)}>Sign in</button>
  </div>
);
