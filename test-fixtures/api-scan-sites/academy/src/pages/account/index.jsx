import { createServerReference, useAction } from '../../client/action.js';
import { Link } from '../../client/link.jsx';
import { useSession, useTitle } from '../../lib/session.js';

export const __N_SSP = true;

const updateProfile = createServerReference('402ce8f5a1973bd06e8f4d21b75c0a96de13478b5e');

export default function Account({ profile }) {
  useTitle('Account');
  const { viewer, setViewer } = useSession();
  const { busy, result, run } = useAction(updateProfile);
  const save = async (event) => {
    event.preventDefault();
    const form = new FormData(event.target);
    const answer = await run(form);
    if (answer.ok) setViewer({ ...viewer, name: answer.name });
  };
  return (
    <main id="main" tabIndex={-1} class="page narrow">
      <h1>Account</h1>
      <form class="stack" onSubmit={save}>
        <label>Name<input name="name" required maxLength={60} autocomplete="name" defaultValue={profile.name} /></label>
        <label>About you<textarea name="about" rows="3" maxLength={300} defaultValue={profile.about} /></label>
        <label>Time you want to give each week
          <select name="goal">
            {[['30', 'Half an hour'], ['60', 'One hour'], ['120', 'Two hours'], ['240', 'Four hours']].map(([key, name]) => <option key={key} value={key} selected={key === profile.goal}>{name}</option>)}
          </select>
        </label>
        <label class="tick"><input type="checkbox" name="reminders" defaultChecked={profile.reminders} /> Remind me by email when I have not read for a week</label>
        {result && <p class={result.ok ? 'done' : 'problem'} role="status">{result.message}</p>}
        <button class="button" disabled={busy}>Save changes</button>
      </form>
      <section class="leaving">
        <h2>Close account</h2>
        <p>You lose your courses and your place in them. This cannot be undone.</p>
        <Link class="button light" href="/account/close">Close my account</Link>
      </section>
    </main>
  );
}
