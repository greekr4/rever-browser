import { gql, onExpired, request } from './graphql.js';
import { store, useStore } from './store.js';

const me = gql`
  fragment Me on Viewer {
    id
    name
    color
    email
    role
    unread
  }
`;
const VIEWER = gql`
  query Viewer {
    viewer { ...Me }
  }
  ${me}
`;
const WORKSPACE = gql`
  query Workspace {
    workspace {
      id
      name
      now
      cycle
      features
      teams { id name }
      states { id name }
      labels { id name color }
      members { id name color }
    }
  }
`;
const SIGN_IN = gql`
  mutation SignIn($email: String!, $password: String!) {
    signIn(email: $email, password: $password) {
      viewer { ...Me }
    }
  }
  ${me}
`;
const SIGN_OUT = gql`
  mutation SignOut {
    signOut { ok }
  }
`;

/** Undefined until the server answered. Null when nobody is signed in. */
export const viewer = store(undefined);
export const workspace = store(null);
onExpired(() => viewer.set(null));
export const useViewer = () => useStore(viewer);
export const useWorkspace = () => useStore(workspace);
export const has = (feature) => Boolean(workspace.get() && workspace.get().features.includes(feature));

export const loadViewer = () => request(VIEWER).then((data) => viewer.set(data.viewer), () => viewer.set(null));
export const loadWorkspace = () => request(WORKSPACE).then((data) => workspace.set(data.workspace));

export async function signIn(email, password) {
  const data = await request(SIGN_IN, { email, password });
  viewer.set(data.signIn.viewer);
}
export async function signOut() {
  // Another tab may have ended the session already.
  await request(SIGN_OUT).catch((error) => { if (error.code !== 'UNAUTHENTICATED') throw error; });
  viewer.set(null);
}

/** The sign in window with the reason it opened for. */
export const prompt = store(null);
export function askSignIn(reason) {
  return new Promise((resolve) => {
    prompt.set({ reason, done(signedIn) { prompt.set(null); resolve(signedIn); } });
  });
}

/** Sends a call that needs an account. Null when the person does not want to sign in. */
export async function asUser(reason, send) {
  if (!viewer.get() && !(await askSignIn(reason))) return null;
  try {
    return await send();
  } catch (error) {
    if (error.code !== 'UNAUTHENTICATED') throw error;
    return (await askSignIn(reason)) ? send() : null;
  }
}
