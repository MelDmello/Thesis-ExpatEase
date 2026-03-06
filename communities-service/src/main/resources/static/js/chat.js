/* global SockJS, Stomp */
(() => {
  'use strict';

  const page = document.getElementById('chat-page');
  if (!page) {
    console.error('Missing #chat-page element');
    return;
  }

  // data-ctx should come from chat.html via: data-ctx=@{/}
  // That renders either "/" or "/communities/" (includes trailing slash).
  let ctx = String(page.dataset.ctx || '/').trim();

  // Normalize ctx into either "" or "/communities"
  // Examples:
  // "/"            -> ""
  // ""             -> ""
  // "/communities" -> "/communities"
  // "/communities/"-> "/communities"
  if (!ctx || ctx === '/') {
    ctx = '';
  } else {
    if (!ctx.startsWith('/')) ctx = `/${ctx}`;
    if (ctx.endsWith('/')) ctx = ctx.slice(0, -1);
  }

  const roomId = String(page.dataset.roomId || '').trim();
  const username = String(page.dataset.username || '').trim();

  const messageArea = document.getElementById('messageArea');
  const messageForm = document.getElementById('messageForm');
  const messageInput = document.getElementById('message');

  let stompClient = null;

  // Always use absolute paths with the normalized context prefix
  const wsUrl = `${ctx}/ws`;
  const historyUrl = `${ctx}/api/chat/${encodeURIComponent(roomId)}/history`;

  function scrollToBottom() {
    if (!messageArea) return;
    messageArea.scrollTop = messageArea.scrollHeight;
  }

  function formatTime(m) {
    const t = m?.createdAt || m?.timestamp || m?.sentAt || m?.ts;
    if (!t) return '';
    const d = new Date(t);
    if (Number.isNaN(d.getTime())) return '';
    return d.toLocaleString();
  }

  function renderMessage(m) {
    if (!messageArea) return;

    const li = document.createElement('li');
    li.classList.add('chat-message');

    const sender = String(m?.sender || '').trim();
    if (sender && username && sender.toLowerCase() === username.toLowerCase()) {
      li.classList.add('me');
    }

    const bubble = document.createElement('div');
    bubble.classList.add('bubble');

    const meta = document.createElement('div');
    meta.classList.add('meta');

    const nick = document.createElement('span');
    nick.classList.add('nickname');
    nick.textContent = sender || 'User';

    const time = document.createElement('span');
    time.classList.add('time');
    time.textContent = formatTime(m);

    meta.appendChild(nick);
    if (time.textContent) meta.appendChild(time);

    const text = document.createElement('div');
    text.classList.add('text');
    text.textContent = m?.content || '';

    bubble.appendChild(meta);
    bubble.appendChild(text);
    li.appendChild(bubble);

    messageArea.appendChild(li);
  }

  async function loadHistory() {
    // If the user isn't allowed, controller may return 403 with plain text.
    // Handle it without crashing.
    const res = await fetch(historyUrl, { credentials: 'same-origin' });

    if (!res.ok) {
      const body = await res.text().catch(() => '');
      console.error('History request failed:', res.status, body);
      return;
    }

    const ct = (res.headers.get('content-type') || '').toLowerCase();
    if (!ct.includes('application/json')) {
      const body = await res.text().catch(() => '');
      console.error('History response not JSON:', body);
      return;
    }

    const data = await res.json().catch(() => null);
    if (!Array.isArray(data)) {
      console.error('History payload not an array:', data);
      return;
    }

    data.forEach(renderMessage);
    scrollToBottom();
  }

  function onMessageReceived(payload) {
    try {
      const m = JSON.parse(payload.body);
      renderMessage(m);
      scrollToBottom();
    } catch (e) {
      console.error('Bad WS payload:', e);
    }
  }

  function onConnected() {
    // Subscribe to room topic 
    stompClient.subscribe(`/topic/room/${roomId}`, onMessageReceived);

    // Optional join ping
    stompClient.send(`/app/room/${roomId}/join`, {}, JSON.stringify({}));
  }

  function onError(err) {
    console.error('STOMP connection error:', err);
    alert('WebSocket/STOMP failed. Refresh the page.');
  }

  function connect() {
    if (!window.SockJS) {
      console.error('SockJS library not loaded (CSP/CDN blocked?)');
      alert('SockJS not loaded. Check CSP script-src allows cdnjs.');
      return;
    }
    if (!window.Stomp) {
      console.error('Stomp library not loaded (CSP/CDN blocked?)');
      alert('STOMP not loaded. Check CSP script-src allows cdnjs.');
      return;
    }

    const socket = new SockJS(wsUrl);
    stompClient = Stomp.over(socket);

    // Logs help until everything is stable
    stompClient.debug = (msg) => console.log('[stomp]', msg);

    // Heartbeats help detect dead connections
    stompClient.heartbeat.outgoing = 10000;
    stompClient.heartbeat.incoming = 10000;

    stompClient.connect({}, onConnected, onError);
  }

  function sendMessage(e) {
    e.preventDefault();

    const content = (messageInput?.value || '').trim();
    if (!content) return;

    if (!stompClient || !stompClient.connected) {
      alert('Connection not ready. Refresh once, then try again.');
      return;
    }

    stompClient.send(
      `/app/room/${roomId}`,
      {},
      JSON.stringify({ content, type: 'TEXT' })
    );

    messageInput.value = '';
  }

  async function boot() {
    if (!roomId) {
      alert('Missing room ID.');
      return;
    }

    console.log('Chat boot', { ctx, roomId, wsUrl, historyUrl });

    await loadHistory();
    connect();

    if (messageForm) {
      messageForm.addEventListener('submit', sendMessage);
    }
  }

  document.addEventListener('DOMContentLoaded', boot);
})();
