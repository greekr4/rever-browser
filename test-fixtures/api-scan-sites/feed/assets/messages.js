// Direct messages. The route loads this script the first time #/messages opens.
'use strict';

page('/messages', async () => {
  if (!state.token) return needSignIn('Sign in to read your messages.');
  const { conversations } = await api('/api/conversations');
  render(`<h1>Messages</h1>
    <ul class="conversations">${conversations.map((talk) => `<li><button class="thread" data-id="${talk.id}">${talk.with.name}<span>${talk.preview}</span></button></li>`).join('')}</ul>
    <div id="thread"></div>`);
  $('#view').onclick = (event) => {
    const thread = event.target.closest('.thread');
    if (thread) openThread(thread.dataset.id);
  };
});

// Where the older page of each thread starts.
const olderPage = {};

async function openThread(id) {
  const page = await api(`/api/conversations/${id}/messages`);
  olderPage[id] = page.next;
  $('#thread').innerHTML = `<ol class="messages">${page.messages.map((message) => `<li class="${message.mine ? 'mine' : ''}">${message.text}</li>`).join('')}</ol>
    <button class="older" hidden>Older messages</button>
    <form id="send" class="panel"><input name="text" placeholder="Write a message" required><button class="primary">Send</button></form>`;
  $('.older').hidden = !olderPage[id];
  $('.older').onclick = async () => {
    const older = await api(`/api/conversations/${id}/messages?cursor=${olderPage[id]}`);
    olderPage[id] = older.next;
    $('.messages').insertAdjacentHTML('beforeend', older.messages.map((message) => `<li>${message.text}</li>`).join(''));
    $('.older').hidden = !olderPage[id];
  };
  $('#send').onsubmit = async (event) => {
    event.preventDefault();
    // A sent message cannot be taken back.
    await api(`/api/conversations/${id}/messages`, {
      method: 'POST',
      body: { text: new FormData(event.target).get('text') },
    });
    await openThread(id);
  };
}
