import { useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';
import { get, post, session, stream } from '../lib/client.js';
import { lift, retitle, useHistory } from '../lib/history.js';
import { useModels } from '../lib/models.js';
import { closeOverlay, inFront, overlay } from '../lib/overlay.js';
import { rename } from '../lib/router.js';
import { Composer } from '../parts/composer.jsx';
import { Icon } from '../parts/icons.jsx';
import { AnswerBlock, Question } from '../parts/message.jsx';
import { Share } from '../parts/share.jsx';

const STARTERS = [
  ['Cook something tonight', 'What can I cook tonight with a lemon and some pasta?'],
  ['Pack for three days outside', 'What should I pack for three days of hiking?'],
  ['Watch savings grow', 'How does compound interest work?'],
  ['Clean up a spreadsheet', 'Write a Python script that adds up a CSV file by category.'],
];

export default function Chat({ id }) {
  const who = session.use();
  const using = useModels().model?.id || 'balanced';
  const [chat, setChat] = useState({ id, title: '', share: null, messages: [] });
  const [state, setState] = useState(id ? 'loading' : 'ready');
  const [problem, setProblem] = useState(null);
  const live = useRef(null);
  const page = useRef(null);
  const follow = useRef(true);
  const writing = chat.messages.at(-1)?.writing;
  const listed = useHistory().rows?.find((row) => row.id === chat.id)?.title;

  const open = () => {
    setState('loading');
    get(`/chats/${id}`).then((found) => { setChat(found); setState('ready'); }, (error) => { setProblem(error); setState('lost'); });
  };
  useEffect(() => {
    if (id) open();
    // Another page is open now. The server keeps the whole answer.
    return () => live.current?.control.abort();
  }, []);
  // The side bar can rename the chat that is open.
  useEffect(() => { if (listed) setChat((old) => ({ ...old, title: listed })); }, [listed]);
  useEffect(() => { document.title = chat.title ? `${chat.title} - Assistant` : 'Assistant'; }, [chat.title]);
  const toEnd = () => { if (follow.current && page.current) page.current.scrollTop = page.current.scrollHeight; };
  useLayoutEffect(toEnd, [chat.messages]);
  const empty = !chat.messages.length;
  useEffect(() => {
    if (!page.current) return undefined;
    // The message box grows with its text and its files and takes room from the thread.
    const watch = new ResizeObserver(toEnd);
    watch.observe(page.current);
    return () => watch.disconnect();
  }, [empty]);

  useEffect(() => {
    if (!writing) return undefined;
    const key = (event) => event.key === 'Escape' && !inFront() && stop();
    addEventListener('keydown', key);
    return () => removeEventListener('keydown', key);
  }, [writing]);

  const correct = (change) => setChat((old) => ({ ...old, messages: [...old.messages.slice(0, -1), { ...old.messages.at(-1), ...change }] }));

  async function name(chatId) {
    try {
      const { title } = await post(`/chats/${chatId}/title`);
      setChat((old) => ({ ...old, title }));
      retitle(chatId, title);
    } catch { /* the chat keeps the name it has */ }
  }

  function stop() {
    const run = live.current;
    if (!run) return;
    // The first event names the answer. Until then there is nothing to stop.
    if (!run.answer) { run.early = true; return; }
    run.control.abort();
    correct({ writing: false, stopped: true });
    post(`/messages/${run.answer}/stop`, { length: run.said.length }).catch(() => {});
  }

  /** Writes the last answer of the page while it comes. */
  async function write(path, data) {
    const run = { control: new AbortController(), said: '', answer: null, chat: null, first: false, done: false };
    live.current = run;
    follow.current = true;
    try {
      for await (const event of stream(path, data, run.control.signal)) {
        if (event.name === 'start') {
          const { chat: chatId, question, answer, first } = event.data;
          Object.assign(run, { answer, chat: chatId, first });
          setChat((old) => ({
            ...old,
            id: chatId,
            messages: [...old.messages.slice(0, -2), { ...old.messages.at(-2), id: question }, { ...old.messages.at(-1), id: answer }],
          }));
          if (session.get()) {
            lift(chatId);
            if (first) rename(`/c/${chatId}`);
          }
          if (run.early) stop();
        } else if (event.name === 'text') {
          run.said += event.data.text;
          correct({ text: run.said });
        } else if (event.name === 'done') {
          run.done = true;
          correct({ writing: false });
        }
      }
      if (!run.done) throw new Error('The connection was lost.');
    } catch (error) {
      if (!run.control.signal.aborted) correct({ writing: false, failed: error.message });
    }
    if (live.current === run) live.current = null;
    if (run.first) name(run.chat);
  }

  /** Asks after the messages in `before`. An edited question `replaces` an old one. */
  function ask(text, files = [], replaces, before = chat.messages) {
    setChat({ ...chat, messages: [...before, { role: 'user', text, files, replaces }, { role: 'assistant', text: '', model: using, writing: true }] });
    write('/messages', { text, model: using, chat: chat.id, replaces, files: files.map((file) => file.id) });
  }

  function again() {
    const [question, answer] = chat.messages.slice(-2);
    if (!answer.id) {
      // The question never arrived.
      ask(question.text, question.files, question.replaces, chat.messages.slice(0, -2));
      return;
    }
    correct({ text: '', model: using, writing: true, stopped: false, failed: null, rated: 'none', turn: (answer.turn || 0) + 1 });
    write(`/messages/${answer.id}/retry`, { model: using });
  }

  const share = () => overlay.set(<Share chat={chat} onClose={closeOverlay} onShared={(id) => setChat((old) => ({ ...old, share: id }))} />);
  const composer = <Composer writing={writing} onSend={ask} onStop={stop} />;
  if (state === 'lost') {
    return (
      <main class="blank">
        <h1>{who ? 'We cannot open this chat' : 'Log in to read this chat'}</h1>
        <p>{who ? problem.message : 'It belongs to an account.'}</p>
        <div class="buttons">
          {who && problem.status !== 404 && <button type="button" class="quiet" onClick={open}>Try again</button>}
          {who ? <a class="main" href="/">Start a new chat</a> : <a class="main" href={`/login?next=${location.pathname}`}>Log in</a>}
        </div>
      </main>
    );
  }
  if (state === 'ready' && empty) {
    return (
      <main class="home">
        <h1>{who ? `What is on your mind, ${who.name.split(' ')[0]}?` : 'What is on your mind?'}</h1>
        {composer}
        <ul class="starters">
          {STARTERS.map(([label, text]) => <li key={label}><button type="button" onClick={() => ask(text)}><strong>{label}</strong><span>{text}</span></button></li>)}
        </ul>
      </main>
    );
  }
  return (
    <main class="chat">
      <header>
        <h1>{chat.title || (state === 'loading' ? '' : 'New chat')}</h1>
        {who && chat.id && state === 'ready' && <button type="button" class="quiet" onClick={share}><Icon name="share" size={16} />Share</button>}
      </header>
      <div class="thread" ref={page}
        onScroll={({ currentTarget: box }) => { follow.current = box.scrollHeight - box.scrollTop - box.clientHeight < 40; }}>
        <div class="column">
          {state === 'loading' && <div class="ghosts" aria-busy="true">{[38, 92, 84, 88, 40].map((width) => <i key={width} style={{ width: `${width}%` }} />)}</div>}
          {chat.messages.map((message, i) => (message.role === 'user'
            ? <Question key={i} message={message} onEdit={message.id && !writing ? (text) => ask(text, message.files, message.id, chat.messages.slice(0, i)) : undefined} />
            : <AnswerBlock key={`${message.id || i}-${message.turn}`} message={message} last={i === chat.messages.length - 1} onRetry={again} />))}
        </div>
      </div>
      <div class="foot">
        {composer}
        <p>Answers can be wrong. Check what matters to you.</p>
      </div>
    </main>
  );
}
