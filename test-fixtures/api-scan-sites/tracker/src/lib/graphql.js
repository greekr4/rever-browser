export const boot = JSON.parse(document.getElementById('boot').textContent);

/** Joins a document with the fragments it uses. */
export const gql = (text, ...fragments) => text.reduce((all, piece, i) => all + fragments[i - 1] + piece).trim();
export const nameOf = (document) => document.match(/(?:query|mutation|subscription) (\w+)/)[1];

const sentences = {
  NETWORK: 'The server does not answer. Check your connection.',
  UNAUTHENTICATED: 'Sign in first.',
  BAD_CREDENTIALS: 'Email or password is wrong.',
  NOT_FOUND: 'This does not exist or was removed.',
  WORKSPACE_DELETED: 'This workspace was deleted.',
  WRONG_NAME: 'This is not the name of the workspace.',
  EMPTY_TITLE: 'Give the issue a title.',
  EMPTY_COMMENT: 'Write something first.',
};

export class RequestError extends Error {
  constructor(code) {
    super(sentences[code] || 'Something went wrong. Try again.');
    this.code = code;
  }
}

let waiting = [];
let expired = () => {};
/** Runs when the server no longer knows the session. */
export const onExpired = (run) => { expired = run; };

function enqueue(body) {
  return new Promise((resolve, reject) => {
    // What starts in the same tick travels together.
    if (!waiting.length) setTimeout(flush, 0);
    waiting.push({ body, resolve, reject });
  });
}

async function flush() {
  const calls = waiting;
  waiting = [];
  const bodies = calls.map((call) => call.body);
  try {
    const answer = await fetch(boot.endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(bodies.length > 1 ? bodies : bodies[0]),
    });
    const replies = [].concat(await answer.json());
    calls.forEach((call, i) => {
      const { data, errors } = replies[i];
      if (!errors) { call.resolve(data); return; }
      const { code } = errors[0].extensions;
      if (code === 'UNAUTHENTICATED') expired();
      call.reject(new RequestError(code));
    });
  } catch {
    calls.forEach((call) => call.reject(new RequestError('NETWORK')));
  }
}

export const request = (query, variables = {}) => enqueue({ operationName: nameOf(query), query, variables });

/** The server knows these queries by the hash of their text. */
export const persisted = (operationName, sha256Hash, variables) =>
  enqueue({ operationName, variables, extensions: { persistedQuery: { version: 1, sha256Hash } } });
