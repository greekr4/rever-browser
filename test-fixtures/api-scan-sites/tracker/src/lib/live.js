import { boot, gql, nameOf } from './graphql.js';
import { issueCard } from '../queries/issues.js';
import { publish } from './issues.js';
import { store } from './store.js';

const WORKSPACE_EVENTS = gql`
  subscription WorkspaceEvents($workspace: ID!) {
    workspaceEvents(workspace: $workspace) {
      id
      kind
      at
      actor { ...Person }
      issue { ...IssueCard }
      comment { id body createdAt author { ...Person } }
    }
  }
  ${issueCard}
`;

/** The last thing somebody else did. */
export const latest = store(null);

export function follow(workspace) {
  let source;
  let timer;
  const open = () => {
    const query = new URLSearchParams({
      operationName: nameOf(WORKSPACE_EVENTS),
      query: WORKSPACE_EVENTS,
      variables: JSON.stringify({ workspace }),
    });
    source = new EventSource(`${boot.endpoint}?${query}`);
    source.addEventListener('next', (message) => {
      const event = JSON.parse(message.data).data.workspaceEvents;
      latest.set(event);
      publish({ issue: event.issue, comment: event.comment, live: true });
    });
    // The server closes a stream after a while. A new one can wait a minute.
    source.addEventListener('complete', () => {
      source.close();
      timer = setTimeout(open, 60_000);
    });
  };
  open();
  return () => {
    clearTimeout(timer);
    source.close();
  };
}
