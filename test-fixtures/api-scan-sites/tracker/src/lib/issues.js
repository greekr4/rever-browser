import { useEffect, useRef } from 'preact/hooks';
import { gql, request } from './graphql.js';
import { issueCard } from '../queries/issues.js';
import { asUser } from './session.js';
import { notify, overlay } from './store.js';

const UPDATE_ISSUE = gql`
  mutation UpdateIssue($id: ID!, $input: IssueInput!) {
    updateIssue(id: $id, input: $input) {
      issue { ...IssueCard }
    }
  }
  ${issueCard}
`;
const CREATE_ISSUE = gql`
  mutation CreateIssue($input: IssueInput!) {
    createIssue(input: $input) {
      issue { ...IssueCard }
    }
  }
  ${issueCard}
`;

const readers = new Set();
/** Tells every open view what changed: `{ issue }`, `{ created }` or `{ issue, comment }`. */
export const publish = (change) => readers.forEach((read) => read(change));
export function useChanges(tell) {
  const last = useRef(tell);
  last.current = tell;
  useEffect(() => {
    const read = (change) => last.current(change);
    readers.add(read);
    return () => readers.delete(read);
  }, []);
}

/** Saves some fields of an issue. False when nothing was saved. */
export async function change(issue, input) {
  try {
    const data = await asUser('Sign in to change issues.', () => request(UPDATE_ISSUE, { id: issue.id, input }));
    if (!data) return false;
    publish({ issue: data.updateIssue.issue });
    return true;
  } catch (error) {
    notify(error.message);
    return false;
  }
}

/** Opens the window for a new issue. */
export const newIssue = (state = 'todo') => asUser('Sign in to write an issue.', () => overlay.set({ name: 'compose', state }));

export async function create(input) {
  const data = await request(CREATE_ISSUE, { input });
  publish({ created: data.createIssue.issue });
  return data.createIssue.issue;
}

/** The filter of the address in the words of the server. */
export function filterOf(params) {
  const number = (name) => (params.has(name) ? Number(params.get(name)) : undefined);
  return {
    text: params.get('q') || undefined,
    assignee: params.get('assignee') || undefined,
    label: params.get('label') || undefined,
    priority: number('priority'),
    cycle: number('cycle'),
  };
}
