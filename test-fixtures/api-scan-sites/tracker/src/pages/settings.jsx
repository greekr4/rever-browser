import { useState } from 'preact/hooks';
import { gql, request } from '../lib/graphql.js';
import { useLoad, useTitle } from '../lib/hooks.js';
import { ago } from '../lib/format.js';
import { asUser, has, useViewer, useWorkspace, viewer as me } from '../lib/session.js';
import { notify } from '../lib/store.js';
import { Dialog, Failure } from '../parts/dialog.jsx';
import { Head } from '../parts/head.jsx';
import { Avatar } from '../parts/icons.jsx';
import { Gate } from '../parts/signin.jsx';

const SETTINGS = gql`
  query Settings {
    settings {
      notifications { assigned commented moved digest }
      members { id name color email role seenAt }
    }
  }
`;
const UPDATE_SETTINGS = gql`
  mutation UpdateSettings($input: SettingsInput!) {
    updateSettings(input: $input) {
      notifications { assigned commented moved digest }
    }
  }
`;
const DELETE_WORKSPACE = gql`
  mutation DeleteWorkspace($name: String!) {
    deleteWorkspace(name: $name) { ok }
  }
`;
const WEBHOOKS = gql`
  query Webhooks {
    webhooks { id url events active }
  }
`;

const choices = [
  ['assigned', 'Somebody gives me an issue'],
  ['commented', 'Somebody comments on my issues'],
  ['moved', 'One of my issues moves'],
];

function Webhooks() {
  const { data, error } = useLoad(() => request(WEBHOOKS).then(({ webhooks }) => webhooks), []);
  return (
    <section class="panel">
      <h2>Webhooks</h2>
      {error && <Failure error={error} />}
      <table><tbody>{data && data.map((hook) => <tr key={hook.id}><td>{hook.url}</td><td>{hook.events.join(' ')}</td><td>{hook.active ? 'On' : 'Off'}</td></tr>)}</tbody></table>
    </section>
  );
}

function Remove({ name, onClose }) {
  const [typed, setTyped] = useState('');
  const [problem, setProblem] = useState('');
  const send = (event) => {
    event.preventDefault();
    request(DELETE_WORKSPACE, { name: typed }).then(() => { me.set(null); location.assign('/'); }, (error) => setProblem(error.message));
  };
  return (
    <Dialog title={`Delete ${name}`} kind="narrow" onClose={onClose}>
      <form class="stack" onSubmit={send}>
        <p>This removes every issue and comment for everybody. Nobody can bring them back.</p>
        <label>Type {name} to go on<input value={typed} autocomplete="off" onInput={(event) => setTyped(event.target.value)} /></label>
        {problem && <p class="problem" role="alert">{problem}</p>}
        <button class="main danger" disabled={typed !== name}>Delete this workspace</button>
      </form>
    </Dialog>
  );
}

const Ghost = () => <section class="panel ghost"><i /><i /><i /></section>;

function Panels() {
  const space = useWorkspace();
  const { data, error, patch, again } = useLoad(() => request(SETTINGS).then(({ settings }) => settings), []);
  const [removing, setRemoving] = useState(false);
  const save = (input) => asUser('Sign in to change your settings.', () => request(UPDATE_SETTINGS, { input })).then(
    (saved) => {
      if (!saved) return;
      patch((old) => ({ ...old, ...saved.updateSettings }));
      notify('Your change is saved.');
    },
    (failure) => { notify(failure.message); again(); },
  );
  if (error) return <Failure error={error} again={again} />;
  if (!data || !space) return <Ghost />;
  const { notifications, members } = data;
  return (
    <>
      <section class="panel">
        <h2>Mail</h2>
        <p class="soft">Send me a mail when</p>
        {choices.map(([id, name]) => (
          <label class="toggle" key={id}><span>{name}</span><input type="checkbox" role="switch" checked={notifications[id]} onChange={(event) => save({ [id]: event.target.checked })} /></label>
        ))}
        <label class="toggle"><span>Summary of my teams</span>
          <select value={notifications.digest} onChange={(event) => save({ digest: event.target.value })}>
            <option value="off">Never</option><option value="daily">Every morning</option><option value="weekly">Every Monday</option>
          </select>
        </label>
      </section>
      <section class="panel">
        <h2>Members</h2>
        <table class="members">
          <thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Last seen</th></tr></thead>
          <tbody>{members.map((person) => <tr key={person.id}><td><span class="cell"><Avatar person={person} size={22} />{person.name}</span></td><td>{person.email}</td><td>{person.role}</td><td>{ago(person.seenAt)}</td></tr>)}</tbody>
        </table>
      </section>
      {has('webhooks') && <Webhooks />}
      <section class="panel risky">
        <div><h2>Delete the workspace</h2><p class="soft">Every issue and comment of {space.name} goes away.</p></div>
        <button type="button" class="plain" onClick={() => setRemoving(true)}>Delete {space.name}</button>
      </section>
      {removing && <Remove name={space.name} onClose={() => setRemoving(false)} />}
    </>
  );
}

export default function Settings() {
  const viewer = useViewer();
  useTitle('Settings');
  return (
    <main class="page settings">
      <Head title="Settings" />
      {viewer === null && <Gate title="Sign in to see the settings">Mail and members and the workspace itself are set up here.</Gate>}
      {viewer !== null && <div class="scroll padded">{viewer ? <Panels /> : <Ghost />}</div>}
    </main>
  );
}
