const session = await fetch('/api/session').then((r) => r.json());
const config = { apiBase: session.apiBase, release: 'web-1.0.0' };
const parsed = JSON.parse(session.payload);
element.textContent = parsed.message;
otherWindow.postMessage({ type: 'ready' }, 'https://app.example.com');
window.addEventListener('message', (event) => {
  if (event.origin !== 'https://trusted.example.com') return;
  handle(event.data);
});
fetch('/api/status');
const route = { path: '/dashboard' };
