// Opens the encrypted files in d/ for the address v/. Without the password there is no key, and nothing is shown.
const base = new URL('./', self.location).pathname, text = new TextEncoder(); let keys = null, list = null;
addEventListener('install', () => skipWaiting());
addEventListener('activate', e => e.waitUntil(clients.claim()));
addEventListener('message', e => { if (e.data === 'fresh') keys = list = null; });
const load = () => new Promise((ok, no) => { const r = indexedDB.open('lock', 1); r.onupgradeneeded = () => r.result.createObjectStore('k'); r.onerror = () => no(r.error);
  r.onsuccess = () => { const q = r.result.transaction('k').objectStore('k').get('keys'); q.onsuccess = () => { r.result.close(); ok(q.result); }; q.onerror = () => no(q.error); }; });
// file = 32 bytes seal, 16 bytes start block, then the encrypted content
async function open(file, name, cache) {
  const r = await fetch(base + file, {cache}); if (!r.ok) throw Error(file + ' ' + r.status);
  const b = new Uint8Array(await r.arrayBuffer()), n = text.encode(name), m = new Uint8Array(n.length + b.length - 32); m.set(n); m.set(b.subarray(32), n.length);
  if (!await crypto.subtle.verify('HMAC', keys.mac, b.subarray(0, 32), m)) throw Error('locked');
  return crypto.subtle.decrypt({name: 'AES-CBC', iv: b.subarray(32, 48)}, keys.enc, b.subarray(48));
}
async function answer(path, page) {
  try {
    keys ||= await load(); if (!keys) throw Error('locked');
    if (!list || page) list = JSON.parse(new TextDecoder().decode(await open('m.bin', 'm', 'no-cache')));
    const f = list[path]; if (!f) return new Response('Not found', {status: 404});
    return new Response(await open('d/' + f.f, path, 'default'), {headers: {'Content-Type': f.t, 'Cache-Control': 'no-store'}});
  } catch (e) { if (page && e.message === 'locked') return Response.redirect(base, 302); return new Response(String(e.message), {status: 503}); }
}
addEventListener('fetch', e => {
  const u = new URL(e.request.url); if (u.origin !== location.origin || !u.pathname.startsWith(base + 'v/')) return;
  const p = decodeURIComponent(u.pathname.slice(base.length + 2)) || 'index.html'; e.respondWith(answer(p, p === 'index.html'));
});
