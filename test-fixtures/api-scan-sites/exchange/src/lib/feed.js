import { boot } from './client.js';

// One socket for the whole page. A topic is asked for while somebody listens to it.
const topics = new Map();
let socket = null;
let wait = 500;
let state = 'idle';
const watchers = new Set();

function report(next) {
  state = next;
  watchers.forEach((tell) => tell(state));
}
const say = (op, args) => socket && socket.readyState === 1 && socket.send(JSON.stringify({ op, args }));

function open() {
  if (socket) return;
  socket = new WebSocket(boot.feed);
  report('connecting');
  socket.onopen = () => {
    wait = 500;
    report('live');
    if (topics.size) say('subscribe', [...topics.keys()]);
  };
  socket.onmessage = ({ data }) => {
    const message = JSON.parse(data);
    const tells = message.topic && topics.get(message.topic);
    if (tells) tells.forEach((tell) => tell(message));
  };
  socket.onclose = () => {
    socket = null;
    report('offline');
    if (!topics.size) return;
    setTimeout(open, wait);
    wait = Math.min(wait * 2, 15000);
  };
}

export function listen(topic, tell) {
  if (!topics.has(topic)) {
    topics.set(topic, new Set());
    say('subscribe', [topic]);
  }
  topics.get(topic).add(tell);
  open();
  return () => {
    const tells = topics.get(topic);
    tells.delete(tell);
    if (tells.size) return;
    topics.delete(topic);
    say('unsubscribe', [topic]);
  };
}

export function onState(tell) {
  watchers.add(tell);
  tell(state);
  return () => watchers.delete(tell);
}

setInterval(() => say('ping', []), 20000);
