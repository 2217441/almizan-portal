// Serves the portal out of the encrypted files under d/. Without a reader's
// key every request falls through to the host, which answers with the login
// page.
importScripts('keys.js');

const BASE = new URL(self.registration.scope).pathname;
const PLAIN = new Set(['sw.js', 'keys.js', 'gate.json']);
const TYPES = {
  html: 'text/html; charset=utf-8', css: 'text/css; charset=utf-8', js: 'text/javascript; charset=utf-8',
  mjs: 'text/javascript; charset=utf-8', json: 'application/json', xml: 'application/xml',
  txt: 'text/plain; charset=utf-8', csv: 'text/csv; charset=utf-8', svg: 'image/svg+xml',
  png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp',
  ico: 'image/x-icon', woff: 'font/woff', woff2: 'font/woff2', ttf: 'font/ttf', pdf: 'application/pdf',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  wasm: 'application/wasm', map: 'application/json',
};
// The host cannot send headers of its own choosing, so the worker sets them on
// what it decrypts. Scripts, styles and requests are held to the portal's own
// origin: a script from anywhere else would run with the reader's keys. Inline
// script stays allowed because both generators rely on it, and evaluated
// script because the vault's graph view and the plan's reports do.
const HEADERS = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' blob:; style-src 'self' 'unsafe-inline'; "
    + "img-src 'self' data: blob:; font-src 'self' data:; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; form-action 'self'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
};
// An SVG opened as a page of its own is a document and would run a script
// drawn into it. As an image inside a page it never does, and needs none of this.
const SVG = { ...HEADERS, 'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:" };
// The reader's keys, opened from their slot of gate.json, and that file's text,
// to see when a publish has changed it.
let keys, slots;
const FORBIDDEN = Symbol('forbidden');

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()));

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET' || url.origin !== self.location.origin || !url.pathname.startsWith(BASE)) return;
  const path = decodeURIComponent(url.pathname.slice(BASE.length));
  if (PLAIN.has(path) || path.startsWith('d/')) return;
  event.respondWith(serve(path, url, event.request));
});

async function fetchSealed(path) {
  // Revalidate via ETag on every request so a new publish (which reuses the
  // same HMAC filenames while the reader set is unchanged) is visible at once
  // instead of sitting behind GitHub Pages's 10-minute max-age cache.
  return fetch(`${BASE}d/${await gate.nameFor(keys.mac, path)}`, { cache: 'no-cache' });
}

// Opens the reader's slot from the gate.json now published. Undefined when no
// slot opens: the reader was removed.
async function unlock(pass) {
  slots = await (await fetch(`${BASE}gate.json`, { cache: 'no-store' })).text();
  return (await gate.openSlot(pass, JSON.parse(slots))) ?? undefined;
}

async function open(path) {
  const sealed = await fetchSealed(path);
  if (!sealed.ok) return null;
  const bytes = new Uint8Array(await sealed.arrayBuffer());
  // A paper the reader may open is sealed with its own key; a paper they may
  // not, with a key they do not hold, and does not open.
  const key = keys.papers.find(([prefix]) => path.startsWith(prefix))?.[1] ?? keys.aes;
  let body;
  try {
    body = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.subarray(0, 12), additionalData: gate.bytes(path) }, key, bytes.subarray(12)));
  } catch {
    return FORBIDDEN;
  }
  // The first byte says whether encrypt.mjs gzipped the file.
  const file = new Blob([body.subarray(1)]);
  return body[0] ? file.stream().pipeThrough(new DecompressionStream('gzip')) : file;
}

const page = (status, title, text) => new Response(
  `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${title}</title><p>${text} <a href="${BASE}">Portal home</a>`,
  { status, headers: { ...HEADERS, 'Content-Type': TYPES.html } });

async function find(path, url) {
  const isDir = path === '' || path.endsWith('/');
  for (const candidate of isDir ? [`${path}index.html`] : [path, `${path}.html`]) {
    const body = await open(candidate);
    if (body === FORBIDDEN) return body;
    if (body) {
      const type = TYPES[candidate.split('.').pop().toLowerCase()] ?? 'application/octet-stream';
      return new Response(body, { headers: { ...(type === TYPES.svg ? SVG : HEADERS), 'Content-Type': type } });
    }
  }
  if (!isDir && (await fetchSealed(`${path}/index.html`)).ok) return Response.redirect(`${url.pathname}/${url.search}`);
  return null;
}

async function serve(path, url, request) {
  const pass = await gate.loadKey();
  if (!pass) return fetch(request);
  if (path === '__logout') {
    await gate.clearKeys();
    keys = undefined;
    return Response.redirect(BASE);
  }
  keys ??= await unlock(pass);
  if (!keys) {
    await gate.clearKeys();
    return fetch(request);
  }
  if (path === '__whoami') {
    return Response.json({ name: keys.name, papers: keys.papers.map(([prefix]) => prefix) }, { headers: HEADERS });
  }
  let found = await find(path, url);
  // A miss may be a publish that changed the keys or this reader's papers
  // since the worker opened the slot. Asked only on a miss, so a page that
  // exists costs one request, not two.
  if (!(found instanceof Response)) {
    const before = slots;
    const fresh = await unlock(pass);
    if (!fresh) {
      await gate.clearKeys();
      keys = undefined;
      return fetch(request);
    }
    if (slots !== before) {
      keys = fresh;
      found = await find(path, url);
    }
  }
  if (found === FORBIDDEN) {
    return page(403, 'For named readers only', 'This page is for named readers only. If it should open for you, ask the portal\'s owner.');
  }
  return found ?? page(404, 'Not found', 'Nothing at this address. A vault note links here to a note that is not published (people, journals, sources) or was never written.');
}
