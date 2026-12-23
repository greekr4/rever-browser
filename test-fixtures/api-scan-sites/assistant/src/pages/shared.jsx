import { useEffect } from 'preact/hooks';
import { get } from '../lib/client.js';
import { useLoad } from '../lib/hooks.js';
import { Markdown } from '../lib/markdown.jsx';
import { Mark } from '../parts/icons.jsx';

const day = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });

export default function Shared({ id }) {
  const { data, error, again } = useLoad(() => get(`/shares/${id}`));
  useEffect(() => { document.title = data ? `${data.title} - Assistant` : 'Assistant'; }, [data]);
  return (
    <div class="shared">
      <header>
        <a class="brand" href="/"><Mark />Assistant</a>
        <a class="main" href="/">Start your own chat</a>
      </header>
      <main class="column">
        {error && (
          <div class="blank">
            <h1>{error.status === 404 ? 'This chat is no longer shared' : 'We cannot load this chat'}</h1>
            <p>{error.status === 404 ? 'The person who shared it may have deleted it.' : error.message}</p>
            <div class="buttons">{error.status === 404 ? <a class="quiet" href="/">Go to the start</a> : <button type="button" class="quiet" onClick={again}>Try again</button>}</div>
          </div>
        )}
        {!data && !error && <div class="ghosts" aria-busy="true">{[60, 92, 84, 88, 40].map((width) => <i key={width} style={{ width: `${width}%` }} />)}</div>}
        {data && (
          <>
            <h1>{data.title}</h1>
            <p class="note">A shared chat from {day.format(data.at)}</p>
            {data.messages.map((message, i) => (message.role === 'user'
              ? <div key={i} class="question"><p>{message.text}</p></div>
              : <div key={i} class="answer"><Markdown text={message.text} /></div>))}
          </>
        )}
      </main>
    </div>
  );
}
