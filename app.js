'use strict';
/* =========================================================
   Tresor – lokaler Passwort-Manager (PWA)
   Verschlüsselung: AES-256-GCM, Schlüssel aus Master-Passwort
   via PBKDF2-SHA256 (600.000 Runden). Face ID über WebAuthn-PRF.
   Alles bleibt auf dem Gerät (IndexedDB), nichts geht in eine Cloud.
   ========================================================= */

const $ = (s, r = document) => r.querySelector(s);
const enc = new TextEncoder(), dec = new TextDecoder();
const rand = n => crypto.getRandomValues(new Uint8Array(n));
const b64 = buf => { const u = new Uint8Array(buf); let s = ''; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const uid = () => b64(rand(12)).replace(/[+/=]/g, '');
const ITER = 600000;

/* ---------- Speicher (IndexedDB) ---------- */
const DB = {
  db: null,
  open() {
    if (this.db) return Promise.resolve(this.db);
    return new Promise((res, rej) => {
      const r = indexedDB.open('tresor', 1);
      r.onupgradeneeded = () => r.result.createObjectStore('kv');
      r.onsuccess = () => { this.db = r.result; res(this.db); };
      r.onerror = () => rej(r.error);
    });
  },
  async get(k) { const db = await this.open(); return new Promise((res, rej) => { const r = db.transaction('kv').objectStore('kv').get(k); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); }); },
  async set(k, v) { const db = await this.open(); return new Promise((res, rej) => { const t = db.transaction('kv', 'readwrite'); t.objectStore('kv').put(v, k); t.oncomplete = () => res(); t.onerror = () => rej(t.error); }); },
  async del(k) { const db = await this.open(); return new Promise((res, rej) => { const t = db.transaction('kv', 'readwrite'); t.objectStore('kv').delete(k); t.oncomplete = () => res(); t.onerror = () => rej(t.error); }); },
};

/* ---------- Krypto ---------- */
async function pwKey(pw, salt, iter = ITER) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
}
async function wrap(vk, kek) { const iv = rand(12); const data = await crypto.subtle.wrapKey('raw', vk, kek, { name: 'AES-GCM', iv }); return { iv: b64(iv), data: b64(data) }; }
async function unwrap(w, kek) { return crypto.subtle.unwrapKey('raw', unb64(w.data), kek, { name: 'AES-GCM', iv: unb64(w.iv) }, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']); }
async function encJSON(obj, vk) { const iv = rand(12); const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, vk, enc.encode(JSON.stringify(obj))); return { iv: b64(iv), data: b64(data) }; }
async function decJSON(e, vk) { const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(e.iv) }, vk, unb64(e.data)); return JSON.parse(dec.decode(pt)); }

/* ---------- Face ID / Touch ID / Windows Hello (WebAuthn PRF) ---------- */
async function bioAvailable() {
  try { return !!(window.PublicKeyCredential && await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()); } catch { return false; }
}
async function prfKey(out) {
  const base = await crypto.subtle.importKey('raw', out, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode('tresor-bio-v1') }, base, { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
}
async function bioGet(credId, prfSalt) {
  const a = await navigator.credentials.get({ publicKey: {
    challenge: rand(32), timeout: 60000, userVerification: 'required',
    allowCredentials: [{ type: 'public-key', id: unb64(credId) }],
    extensions: { prf: { eval: { first: unb64(prfSalt) } } },
  } });
  const r = a.getClientExtensionResults().prf?.results?.first;
  if (!r) throw new Error('noprf');
  return r;
}
let pendingBio = null; // falls Registrierung ok, aber zweiter Schritt noch fehlt
async function enableBio() {
  let credId, prfSalt, out;
  if (pendingBio) ({ credId, prfSalt } = pendingBio);
  else {
    const salt = rand(32);
    const cred = await navigator.credentials.create({ publicKey: {
      challenge: rand(32), timeout: 60000,
      rp: { name: 'Tresor' },
      user: { id: rand(16), name: 'Tresor', displayName: 'Tresor' },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'preferred', userVerification: 'required' },
      extensions: { prf: { eval: { first: salt } } },
    } });
    const ext = cred.getClientExtensionResults();
    if (ext.prf && ext.prf.enabled === false) throw new Error('noprf');
    credId = b64(cred.rawId); prfSalt = b64(salt);
    out = ext.prf?.results?.first;
    pendingBio = { credId, prfSalt };
  }
  if (!out) out = await bioGet(credId, prfSalt);
  const w = await wrap(S.vk, await prfKey(out));
  S.rec.bio = { credId, prfSalt, ...w };
  pendingBio = null;
  await DB.set('tresor', S.rec);
}

/* ---------- Zustand ---------- */
const S = { rec: null, vk: null, vault: null, view: 'lock', filter: 'all', q: '', cur: null, draft: null, reveal: {} };
const emptyVault = () => ({ items: [], settings: { autolock: 5 } });

async function persist() { S.rec.vault = await encJSON(S.vault, S.vk); await DB.set('tresor', S.rec); }

async function createVault(pw) {
  const salt = rand(16);
  const vk = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  S.vk = vk; S.vault = emptyVault();
  S.rec = { v: 1, salt: b64(salt), iter: ITER, pw: await wrap(vk, await pwKey(pw, salt)), bio: null, vault: null };
  await persist();
}
async function unlockPw(pw, rec = S.rec) {
  const vk = await unwrap(rec.pw, await pwKey(pw, unb64(rec.salt), rec.iter));
  return { vk, vault: await decJSON(rec.vault, vk) };
}
function lock() {
  S.vk = null; S.vault = null; S.cur = null; S.draft = null; S.reveal = {};
  closeSheet(); go('lock');
}

/* ---------- Vorlagen ---------- */
const TYPES = {
  login: { name: 'Login', plural: 'Logins', icon: 'key', color: '#007AFF', fields: [['Benutzername / E-Mail', 'text'], ['Passwort', 'password'], ['Webseite', 'url']] },
  card: { name: 'Kreditkarte', plural: 'Karten', icon: 'card', color: '#34C759', fields: [['Karteninhaber', 'text'], ['Kartennummer', 'text'], ['Gültig bis', 'text'], ['CVC', 'password'], ['PIN', 'password']] },
  bank: { name: 'Bankkonto', plural: 'Banken', icon: 'bank', color: '#5856D6', fields: [['Kontoinhaber', 'text'], ['IBAN', 'text'], ['BIC', 'text'], ['Login-Name', 'text'], ['PIN', 'password']] },
  wifi: { name: 'WLAN', plural: 'WLAN', icon: 'wifi', color: '#32ADE6', fields: [['Netzwerkname', 'text'], ['Passwort', 'password']] },
  id: { name: 'Ausweis', plural: 'Ausweise', icon: 'id', color: '#FF9500', fields: [['Name', 'text'], ['Nummer', 'text'], ['Gültig bis', 'text']] },
  note: { name: 'Notiz', plural: 'Notizen', icon: 'note', color: '#FFCC00', fields: [] },
  other: { name: 'Sonstiges', plural: 'Sonstiges', icon: 'box', color: '#8E8E93', fields: [['Feld', 'text']] },
};

/* ---------- Icons im Stil von SF Symbols ---------- */
const ICONS = {
  chevR: '<path d="M9 5l7 7-7 7"/>', chevL: '<path d="M15 4l-8 8 8 8"/>', plus: '<path d="M12 5v14M5 12h14"/>',
  gear: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
  lock: '<rect x="5" y="11" width="14" height="10" rx="2.5"/><path d="M8 11V7.5a4 4 0 0 1 8 0V11"/>',
  search: '<circle cx="11" cy="11" r="6.5"/><path d="M20 20l-4.2-4.2"/>',
  eye: '<path d="M2 12s3.6-6.5 10-6.5S22 12 22 12s-3.6 6.5-10 6.5S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
  eyeOff: '<path d="M2 12s3.6-6.5 10-6.5S22 12 22 12s-3.6 6.5-10 6.5S2 12 2 12z"/><circle cx="12" cy="12" r="3"/><path d="M4 4l16 16"/>',
  copy: '<rect x="8.5" y="8.5" width="12" height="12" rx="2.5"/><path d="M15.5 8.5V6a2.5 2.5 0 0 0-2.5-2.5H6A2.5 2.5 0 0 0 3.5 6v7A2.5 2.5 0 0 0 6 15.5h2.5"/>',
  star: '<path d="M12 3.5l2.6 5.4 5.9.8-4.3 4.1 1.1 5.8L12 16.8l-5.3 2.8 1.1-5.8-4.3-4.1 5.9-.8z"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l8.5-8.5M16.5 6.5l2.5 2.5M14.5 8.5l2 2"/>',
  card: '<rect x="2.5" y="5" width="19" height="14" rx="2.5"/><path d="M2.5 10h19M6 15h4"/>',
  bank: '<path d="M3 10l9-6 9 6M5 10v8M9.5 10v8M14.5 10v8M19 10v8M3 20.5h18"/>',
  wifi: '<path d="M2.5 9a14 14 0 0 1 19 0M5.5 12.5a9.5 9.5 0 0 1 13 0M8.8 16a5 5 0 0 1 6.4 0"/><circle cx="12" cy="19.3" r=".6"/>',
  id: '<rect x="2.5" y="5" width="19" height="14" rx="2.5"/><circle cx="8.5" cy="11" r="2"/><path d="M5.5 16c.6-1.4 1.7-2 3-2s2.4.6 3 2M14.5 10h4.5M14.5 14h3.5"/>',
  note: '<path d="M6 3.5h8l4.5 4.5v12.5H6z"/><path d="M9.5 12h6M9.5 16h6M14 3.5V8h4.5"/>',
  box: '<path d="M3.5 7.5L12 3.5l8.5 4v9L12 20.5l-8.5-4z"/><path d="M3.5 7.5L12 11.5l8.5-4M12 11.5v9"/>',
  list: '<path d="M9 6.5h11M9 12h11M9 17.5h11"/><circle cx="4.5" cy="6.5" r=".8"/><circle cx="4.5" cy="12" r=".8"/><circle cx="4.5" cy="17.5" r=".8"/>',
  faceid: '<path d="M3.5 8V6a2.5 2.5 0 0 1 2.5-2.5h2M16 3.5h2A2.5 2.5 0 0 1 20.5 6v2M20.5 16v2a2.5 2.5 0 0 1-2.5 2.5h-2M8 20.5H6A2.5 2.5 0 0 1 3.5 18v-2M8.5 9v1.5M15.5 9v1.5M12 9v4.5h-1M9 16.2c1.8 1.3 4.2 1.3 6 0"/>',
  wand: '<path d="M4 20L15 9M13 7l4 4M18 3v3M16.5 4.5h3M20 13v2M19 14h2M8 3v2M7 4h2"/>',
  refresh: '<path d="M20 12a8 8 0 1 1-2.4-5.7M20 4v5h-5"/>',
  photo: '<rect x="3" y="5" width="18" height="14" rx="2.5"/><circle cx="9" cy="10" r="1.8"/><path d="M21 15.5l-4.5-4.5L8 19"/>',
  tag: '<path d="M3.5 12V4.5a1 1 0 0 1 1-1H12l8.5 8.5-8.5 8.5z"/><circle cx="8" cy="8" r="1.4"/>',
  timer: '<circle cx="12" cy="13" r="8"/><path d="M12 9v4l2.5 2M9.5 2.5h5"/>',
  up: '<path d="M12 15V3.5M7.5 8L12 3.5 16.5 8M7 11H6a2 2 0 0 0-2 2v6a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-6a2 2 0 0 0-2-2h-1"/>',
  down: '<path d="M12 3.5V15M7.5 10.5L12 15l4.5-4.5M7 11H6a2 2 0 0 0-2 2v6a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-6a2 2 0 0 0-2-2h-1"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.5 3 14.5 0 18M12 3c-3 3.5-3 14.5 0 18"/>',
  check: '<path d="M5 12.5l4.5 4.5L19 7"/>', trash: '<path d="M4 6.5h16M10 11v6M14 11v6M6 6.5l1 13.5h10l1-13.5M9 6.5V4h6v2.5"/>',
};
const ic = (n, cls = '') => `<svg class="sf ${cls}" viewBox="0 0 24 24" aria-hidden="true">${ICONS[n] || ''}</svg>`;
const icf = (n, cls = '') => `<svg class="sf fill ${cls}" viewBox="0 0 24 24" aria-hidden="true">${ICONS[n] || ''}</svg>`;
const chev = ic('chevR', 'chev');
function newItem(type, extra = {}) {
  return { id: uid(), type, title: '', icon: null, fav: false, labels: [], notes: '',
    fields: TYPES[type].fields.map(([label, kind]) => ({ label, kind, value: '' })),
    created: Date.now(), updated: Date.now(), ...extra };
}

/* ---------- Logos automatisch finden ---------- */
const KNOWN = {
  instagram: 'instagram.com', insta: 'instagram.com', facebook: 'facebook.com', whatsapp: 'whatsapp.com', tiktok: 'tiktok.com', snapchat: 'snapchat.com', snap: 'snapchat.com',
  twitter: 'x.com', x: 'x.com', youtube: 'youtube.com', google: 'google.com', gmail: 'gmail.com', apple: 'apple.com', icloud: 'icloud.com', appleid: 'apple.com',
  microsoft: 'microsoft.com', outlook: 'outlook.com', hotmail: 'outlook.com', onedrive: 'onedrive.live.com', xbox: 'xbox.com', office: 'office.com',
  amazon: 'amazon.de', prime: 'amazon.de', primevideo: 'primevideo.com', netflix: 'netflix.com', spotify: 'spotify.com', disney: 'disneyplus.com', disneyplus: 'disneyplus.com',
  paypal: 'paypal.com', klarna: 'klarna.com', ebay: 'ebay.de', kleinanzeigen: 'kleinanzeigen.de', zalando: 'zalando.de', otto: 'otto.de', temu: 'temu.com', shein: 'shein.com',
  aliexpress: 'aliexpress.com', mediamarkt: 'mediamarkt.de', saturn: 'saturn.de', check24: 'check24.de', lieferando: 'lieferando.de', uber: 'uber.com', ubereats: 'ubereats.com',
  airbnb: 'airbnb.com', booking: 'booking.com', db: 'bahn.de', bahn: 'bahn.de', deutschebahn: 'bahn.de', flixbus: 'flixbus.de', dhl: 'dhl.de', hermes: 'myhermes.de',
  sparkasse: 'sparkasse.de', volksbank: 'vr.de', n26: 'n26.com', ing: 'ing.de', dkb: 'dkb.de', commerzbank: 'commerzbank.de', deutschebank: 'deutsche-bank.de', comdirect: 'comdirect.de',
  traderepublic: 'traderepublic.com', scalable: 'scalable.capital', revolut: 'revolut.com', wise: 'wise.com', postbank: 'postbank.de', c24: 'c24.de',
  telekom: 'telekom.de', vodafone: 'vodafone.de', o2: 'o2online.de', congstar: 'congstar.de', '1und1': '1und1.de', aldi: 'aldi-sued.de', lidl: 'lidl.de',
  gmx: 'gmx.net', webde: 'web.de', tonline: 't-online.de', yahoo: 'yahoo.com', proton: 'proton.me', protonmail: 'proton.me',
  discord: 'discord.com', twitch: 'twitch.tv', steam: 'steampowered.com', epic: 'epicgames.com', epicgames: 'epicgames.com', fortnite: 'fortnite.com', roblox: 'roblox.com',
  playstation: 'playstation.com', psn: 'playstation.com', nintendo: 'nintendo.com', ea: 'ea.com', ubisoft: 'ubisoft.com', minecraft: 'minecraft.net', battlenet: 'battle.net',
  linkedin: 'linkedin.com', github: 'github.com', reddit: 'reddit.com', pinterest: 'pinterest.com', telegram: 'telegram.org', signal: 'signal.org', threads: 'threads.net',
  chatgpt: 'chatgpt.com', openai: 'openai.com', claude: 'claude.ai', anthropic: 'anthropic.com', higgsfield: 'higgsfield.ai', canva: 'canva.com', adobe: 'adobe.com', capcut: 'capcut.com',
  dropbox: 'dropbox.com', notion: 'notion.so', obsidian: 'obsidian.md', zoom: 'zoom.us', teams: 'microsoft.com', slack: 'slack.com', webuntis: 'webuntis.com', untis: 'webuntis.com',
  elster: 'elster.de', aok: 'aok.de', tk: 'tk.de', barmer: 'barmer.de', mcdonalds: 'mcdonalds.de', starbucks: 'starbucks.de', ikea: 'ikea.com', strato: 'strato.de', ionos: 'ionos.de',
  shopify: 'shopify.com', wix: 'wix.com', godaddy: 'godaddy.com', namecheap: 'namecheap.com', cloudflare: 'cloudflare.com', netlify: 'netlify.com', vercel: 'vercel.com',
};
function guessDomain(it) {
  const url = it.fields.find(f => f.kind === 'url' && f.value.trim())?.value.trim();
  if (url) { try { return new URL(url.includes('://') ? url : 'https://' + url).hostname.replace(/^www\./, ''); } catch {} }
  const t = (it.title || '').trim().toLowerCase();
  if (!t) return null;
  if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(t)) return t.replace(/^www\./, '');
  const flat = t.replace(/[^a-z0-9]/g, '');
  if (KNOWN[flat]) return KNOWN[flat];
  for (const w of t.split(/[^a-z0-9]+/)) if (w.length > 1 && KNOWN[w]) return KNOWN[w];
  return flat ? flat + '.com' : null;
}
function loadImg(src) { return new Promise((res, rej) => { const i = new Image(); i.onload = () => res(i); i.onerror = rej; i.src = src; }); }
// Bild auf 160x160 bringen; mode 'contain' für Logos, 'cover' für Fotos
async function normalizeImg(blob, mode = 'contain') {
  const url = URL.createObjectURL(blob);
  try {
    const img = await loadImg(url);
    const N = 160, c = document.createElement('canvas'); c.width = c.height = N;
    const g = c.getContext('2d'); g.imageSmoothingQuality = 'high';
    const s = mode === 'cover' ? Math.max(N / img.naturalWidth, N / img.naturalHeight) : Math.min(N / img.naturalWidth, N / img.naturalHeight);
    const w = img.naturalWidth * s, h = img.naturalHeight * s;
    g.drawImage(img, (N - w) / 2, (N - h) / 2, w, h);
    return { data: mode === 'cover' ? c.toDataURL('image/jpeg', 0.85) : c.toDataURL('image/png'), w: img.naturalWidth };
  } finally { URL.revokeObjectURL(url); }
}
// Zwei Logo-Dienste parallel: unavatar sagt ehrlich "nicht gefunden" (404),
// icon.horse liefert oft größere Logos, erfindet aber bei Unbekanntem ein Ersatzbild.
async function getImg(u) {
  try {
    const r = await fetch(u, { mode: 'cors', credentials: 'omit', referrerPolicy: 'no-referrer' });
    if (r.status === 404) return 'none';
    if (!r.ok) return null;
    const blob = await r.blob();
    if (blob.size < 80) return null;
    return await normalizeImg(blob, 'contain');
  } catch { return null; }
}
async function fetchIcon(domain) {
  const d = encodeURIComponent(domain);
  const [ua, ih] = await Promise.all([getImg(`https://unavatar.io/${d}?fallback=false`), getImg(`https://icon.horse/icon/${d}`)]);
  let best = null;
  if (ua === 'none') best = null;                          // Seite unbekannt → lieber Buchstabe als Fantasie-Logo
  else if (ua && ih && ih !== 'none') best = ih.w > ua.w ? ih : ua;
  else best = (ua && ua !== 'none') ? ua : (ih && ih !== 'none' ? ih : null);
  return best ? { type: 'logo', data: best.data, domain } : null;
}
// Ohne Logo: grauer Verlauf mit Anfangsbuchstabe – wie Kontakte/Passwörter auf dem iPhone
function iconHTML(it, size = 'm') {
  const d = it.icon?.data;
  if (d && /^data:image\/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(d))
    return `<div class="ic ${size} ${it.icon.type === 'photo' ? 'photo' : 'logo'}"><img src="${d}" alt=""></div>`;
  const ch = (it.title || '').trim().charAt(0).toUpperCase();
  return `<div class="ic ${size}">${ch ? esc(ch) : ic(TYPES[it.type]?.icon || 'key')}</div>`;
}
async function autoIcon(it) {
  if (!navigator.onLine) return false;
  const dom = guessDomain(it); if (!dom) return false;
  const ic = await fetchIcon(dom); if (!ic) return false;
  it.icon = ic; return true;
}
function pickImage() {
  return new Promise(res => {
    const i = document.createElement('input'); i.type = 'file'; i.accept = 'image/*';
    i.onchange = async () => { const f = i.files[0]; if (!f) return res(null); try { res(await normalizeImg(f, 'cover')); } catch { res(null); } };
    i.click();
  });
}

/* ---------- Passwort-Generator & Stärke ---------- */
function genPw(len = 20, o = { upper: true, lower: true, digits: true, symbols: true }) {
  const sets = [];
  if (o.lower) sets.push('abcdefghijkmnopqrstuvwxyz');
  if (o.upper) sets.push('ABCDEFGHJKLMNPQRSTUVWXYZ');
  if (o.digits) sets.push('23456789');
  if (o.symbols) sets.push('!@#$%&*?-_+=.');
  if (!sets.length) sets.push('abcdefghijkmnopqrstuvwxyz');
  const all = sets.join('');
  const pick = str => { const max = 256 - (256 % str.length); let x; do { x = rand(1)[0]; } while (x >= max); return str[x % str.length]; };
  let out = sets.map(pick);
  while (out.length < len) out.push(pick(all));
  for (let i = out.length - 1; i > 0; i--) { const j = Math.floor(crypto.getRandomValues(new Uint32Array(1))[0] / 2 ** 32 * (i + 1)); [out[i], out[j]] = [out[j], out[i]]; }
  return out.join('');
}
function strength(pw) {
  if (!pw) return 0;
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26; if (/[A-Z]/.test(pw)) pool += 26; if (/\d/.test(pw)) pool += 10; if (/[^a-zA-Z0-9]/.test(pw)) pool += 20;
  const bits = pw.length * Math.log2(pool || 1);
  return Math.min(1, bits / 100);
}
function strengthBar(pw) {
  const s = strength(pw), col = s < .35 ? 'var(--red)' : s < .65 ? 'var(--orange)' : 'var(--green)';
  return `<div class="meter"><i style="width:${Math.round(s * 100)}%;background:${col}"></i></div>`;
}

/* ---------- Kleine Helfer ---------- */
let toastT;
function toast(msg, icon = 'check') {
  const t = $('#toast'); t.innerHTML = (icon ? ic(icon) : '') + `<span>${esc(msg)}</span>`;
  t.classList.add('on'); clearTimeout(toastT); toastT = setTimeout(() => t.classList.remove('on'), 1900);
}
let clipT;
async function copy(text, label = 'Text') {
  try {
    await navigator.clipboard.writeText(text); toast(`${label} kopiert`);
    clearTimeout(clipT); clipT = setTimeout(() => navigator.clipboard.writeText('').catch(() => {}), 60000);
  } catch { toast('Kopieren nicht möglich', null); }
}
function openSheet(html, kind = '') {
  $('#sheet-bg').className = kind ? 'k-' + kind : '';
  $('#sheet').innerHTML = html;
}
function closeSheet() { $('#sheet-bg').className = 'hidden'; $('#sheet').innerHTML = ''; }
function download(name, text, type = 'application/json') {
  const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name;
  document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}
function readFile(accept) {
  return new Promise(res => { const i = document.createElement('input'); i.type = 'file'; i.accept = accept; i.onchange = () => { const f = i.files[0]; if (!f) return res(null); f.text().then(res); }; i.click(); });
}
const subtitle = it => it.fields.find(f => f.kind === 'text' && f.value)?.value || TYPES[it.type]?.name || '';
const allLabels = () => [...new Set(S.vault.items.flatMap(i => i.labels))].sort((a, b) => a.localeCompare(b, 'de'));
const getItem = id => S.vault.items.find(i => i.id === id);
const fine = () => !matchMedia('(pointer:coarse)').matches;

/* ---------- Bausteine ---------- */
const nb = (act, content, cls = '') => `<button class="nb ${cls}" data-act="${act}">${content}</button>`;
const backBtn = (act, label) => nb(act, ic('chevL') + `<span>${esc(label)}</span>`, 'back');
function nav(l, title, r, large = true) {
  return `<div class="nav ${large ? 'haslarge' : ''}"><div class="l">${l || ''}</div><div class="nt">${esc(title)}</div><div class="r">${r || ''}</div></div>
    ${large ? `<h1 class="large">${esc(title)}</h1>` : ''}`;
}
const sq = (icon, color) => `<span class="sq" style="background:${color}">${ic(icon)}</span>`;
const search = ph => `<div class="search">${ic('search')}<input id="q" type="search" placeholder="${ph}" value="${esc(S.q)}" autocomplete="off" autocorrect="off" spellcheck="false"></div>`;
function filterName(f = S.filter) {
  if (f === 'all') return 'Alle'; if (f === 'fav') return 'Favoriten';
  if (f.startsWith('t:')) return TYPES[f.slice(2)].plural; return f.slice(2);
}
function itemsFor(filter, q) {
  q = q.trim().toLowerCase();
  return S.vault.items.filter(it => {
    if (filter === 'fav' && !it.fav) return false;
    if (filter.startsWith('t:') && it.type !== filter.slice(2)) return false;
    if (filter.startsWith('l:') && !it.labels.includes(filter.slice(2))) return false;
    if (!q) return true;
    return it.title.toLowerCase().includes(q) || it.notes.toLowerCase().includes(q) || it.labels.some(l => l.toLowerCase().includes(q))
      || it.fields.some(f => f.kind !== 'password' && f.value.toLowerCase().includes(q));
  }).sort((a, b) => a.title.localeCompare(b.title, 'de', { sensitivity: 'base' }));
}
const rowHTML = it => `<button class="cell site" data-act="open" data-id="${it.id}">${iconHTML(it)}
    <div class="main"><div class="ti">${esc(it.title || 'Ohne Titel')}${it.fav ? ' ' + icf('star', 'tiny') : ''}</div><div class="su">${esc(subtitle(it))}</div></div>${chev}</button>`;
function listHTML(items, sections) {
  if (!sections) return `<div class="group">${items.map(rowHTML).join('')}</div>`;
  const groups = {};
  for (const it of items) { let k = (it.title || '#').charAt(0).toUpperCase(); if (!/\p{L}/u.test(k)) k = '#'; (groups[k] ??= []).push(it); }
  return Object.entries(groups).map(([k, arr]) => `<div class="ghead">${esc(k)}</div><div class="group tight">${arr.map(rowHTML).join('')}</div>`).join('');
}
const emptyHTML = (title, text, btn) => `<div class="empty">${ic('key')}<h3>${title}</h3><p>${text}</p>${btn ? `<button class="bigbtn" style="margin:0 auto" data-act="add">${btn}</button>` : ''}</div>`;

/* =========================================================
   Ansichten
   ========================================================= */
function go(view, opts = {}) { Object.assign(S, opts); S.view = view; render(); window.scrollTo(0, 0); document.body.classList.remove('scrolled'); }
function render() {
  const app = $('#app'), v = S.view;
  if (v === 'setup') app.innerHTML = vSetup();
  else if (v === 'lock' || !S.vk) { S.view = 'lock'; app.innerHTML = vLock(); }
  else if (v === 'home') { app.innerHTML = vHome(); renderHome(); }
  else if (v === 'list') { app.innerHTML = vList(); renderList(); }
  else if (v === 'detail') app.innerHTML = vDetail();
  else if (v === 'edit') app.innerHTML = vEdit();
  else if (v === 'settings') app.innerHTML = vSettings();
  const f = app.querySelector('[autofocus]'); if (f && fine()) f.focus();
}

function vSetup() {
  return `<div class="lockw">
    <div class="lk-ic">${ic('lock')}</div>
    <h2>Tresor einrichten</h2>
    <p>Lege ein Master-Passwort fest. Damit werden alle deine Daten verschlüsselt.</p>
    <div class="group">
      <div class="cell"><input class="fi" id="pw1" type="password" placeholder="Master-Passwort" autocomplete="new-password" autofocus></div>
      <div class="cell"><input class="fi" id="pw2" type="password" placeholder="Wiederholen" autocomplete="new-password"></div>
    </div>
    <div style="width:calc(100% - 64px);max-width:356px" id="pw1s">${strengthBar('')}</div>
    <div class="err" id="err"></div>
    <button class="bigbtn" data-act="create">Fortfahren</button>
    <p class="fn">Es gibt keine „Passwort vergessen“-Funktion. Ohne Master-Passwort oder Face ID kommt niemand an die Daten – auch du nicht.</p>
    <button class="link" data-act="restore-setup">Aus Backup wiederherstellen</button>
  </div>`;
}
function vLock() {
  const bio = !!S.rec?.bio;
  return `<div class="lockw">
    <div class="lk-ic">${ic('lock')}</div>
    <h2>Tresor ist gesperrt</h2>
    <p>${bio ? 'Entsperre mit Face ID oder deinem Master-Passwort.' : 'Gib dein Master-Passwort ein.'}</p>
    ${bio ? `<button class="fidbtn" data-act="unlock-bio">${ic('faceid')}<span>Face ID verwenden</span></button>` : ''}
    <div class="group"><div class="cell"><input class="fi" id="mpw" type="password" placeholder="Master-Passwort" autocomplete="current-password" ${bio ? '' : 'autofocus'}></div></div>
    <div class="err" id="err"></div>
    <button class="bigbtn" data-act="unlock">Entsperren</button>
  </div>`;
}

function vHome() {
  return nav(nb('lock', ic('lock')), 'Tresor', nb('settings', ic('gear')) + nb('add', ic('plus'))) +
    search('Suchen') + `<div id="homebody"></div>`;
}
function renderHome() {
  const box = $('#homebody'); if (!box) return;
  const items = S.vault.items;
  if (S.q.trim()) {
    const r = itemsFor('all', S.q);
    box.innerHTML = r.length ? listHTML(r, false) : `<div class="empty"><h3>Keine Ergebnisse</h3><p>Für „${esc(S.q)}“ wurde nichts gefunden.</p></div>`;
    return;
  }
  if (!items.length) { box.innerHTML = emptyHTML('Keine Einträge', 'Speichere Passwörter, Karten, WLANs und Notizen – verschlüsselt und nur auf diesem Gerät.', 'Ersten Eintrag hinzufügen'); return; }
  const tile = (k, name, icon, color, n, filled) => `<button class="tile" data-act="cat" data-k="${esc(k)}">
      <span class="ci" style="background:${color}">${filled ? icf(icon) : ic(icon)}</span><b>${n}</b><span class="tn">${esc(name)}</span></button>`;
  const types = Object.keys(TYPES).filter(t => items.some(i => i.type === t));
  let h = `<div class="tiles">${tile('all', 'Alle', 'list', '#007AFF', items.length)}${tile('fav', 'Favoriten', 'star', '#FF9500', items.filter(i => i.fav).length, true)}
    ${types.map(t => tile('t:' + t, TYPES[t].plural, TYPES[t].icon, TYPES[t].color, items.filter(i => i.type === t).length)).join('')}</div>`;
  const labs = allLabels();
  if (labs.length) h += `<div class="ghead big">Labels</div><div class="group">${labs.map(l => `<button class="cell ico" data-act="cat" data-k="l:${esc(l)}">
      ${sq('tag', '#8E8E93')}<div class="main ti">${esc(l)}</div><span class="val">${items.filter(i => i.labels.includes(l)).length}</span>${chev}</button>`).join('')}</div>`;
  box.innerHTML = h;
}

function vList() {
  return nav(backBtn('home', 'Tresor'), filterName(), nb('add', ic('plus'))) + search('Suchen') + `<div id="listbox"></div>`;
}
function renderList() {
  const box = $('#listbox'); if (!box) return;
  const r = itemsFor(S.filter, S.q);
  if (!r.length) { box.innerHTML = S.q.trim() ? `<div class="empty"><h3>Keine Ergebnisse</h3></div>` : `<div class="empty"><h3>Keine Einträge</h3><p>Hier ist noch nichts.</p></div>`; return; }
  box.innerHTML = listHTML(r, !S.q.trim() && r.length > 6);
}

function vDetail() {
  const it = getItem(S.cur); if (!it) { S.view = 'home'; return vHome(); }
  const back = S.from === 'list' ? filterName() : 'Tresor';
  const fields = it.fields.map((f, idx) => {
    if (!f.value) return '';
    const shown = S.reveal[idx];
    let val;
    if (f.kind === 'password') val = `<div class="fv mono">${shown ? esc(f.value) : '••••••••••••'}</div>`;
    else if (f.kind === 'url') { const href = /^https?:\/\//i.test(f.value) ? f.value : 'https://' + f.value; val = `<div class="fv"><a href="${esc(href)}" target="_blank" rel="noopener noreferrer">${esc(f.value)}</a></div>`; }
    else val = `<div class="fv">${esc(f.value)}</div>`;
    return `<div class="cell"><div class="main"><div class="fl">${esc(f.label)}</div>${val}</div>
      ${f.kind === 'password' ? `<button class="ib" data-act="reveal" data-i="${idx}" aria-label="Anzeigen">${ic(shown ? 'eyeOff' : 'eye')}</button>` : ''}
      <button class="ib" data-act="copy" data-i="${idx}" aria-label="Kopieren">${ic('copy')}</button></div>`;
  }).join('');
  return nav(backBtn('back', back), '', nb('edit', 'Bearbeiten'), false) +
    `<div class="dhead">${iconHTML(it, 'l')}<h2>${esc(it.title || 'Ohne Titel')}</h2><div class="su">${TYPES[it.type].name}</div></div>
    ${fields ? `<div class="group">${fields}</div>` : ''}
    ${it.notes ? `<div class="ghead">Notizen</div><div class="group"><div class="notes">${esc(it.notes)}</div></div>` : ''}
    ${it.labels.length ? `<div class="ghead">Labels</div><div class="group"><div class="cell"><div class="main">${it.labels.map(esc).join(', ')}</div></div></div>` : ''}
    <div class="group"><button class="cell blue" data-act="fav">${it.fav ? 'Aus Favoriten entfernen' : 'Zu Favoriten hinzufügen'}</button></div>
    <div class="group"><button class="cell red" data-act="delete">Eintrag löschen</button></div>
    <div class="foot-c">Geändert am ${new Date(it.updated).toLocaleString('de-DE', { dateStyle: 'long', timeStyle: 'short' })}</div>`;
}

function vEdit() {
  const d = S.draft;
  const fields = d.fields.map((f, i) => `<div class="cell">
      <button class="minus" data-act="rmfield" data-i="${i}" aria-label="Feld entfernen"></button>
      <div class="main">
        <input class="fi flab" data-f="${i}" data-k="label" value="${esc(f.label)}" placeholder="Bezeichnung">
        <input class="fi ${f.kind === 'password' ? 'mono' : ''}" data-f="${i}" data-k="value" type="${f.kind === 'password' && !S.reveal['e' + i] ? 'password' : f.kind === 'url' ? 'url' : 'text'}"
          value="${esc(f.value)}" placeholder="${esc(f.label || 'Wert')}" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false">
        ${f.kind === 'password' ? `<div id="st${i}">${strengthBar(f.value)}</div>` : ''}
      </div>
      ${f.kind === 'password' ? `<button class="ib" data-act="ereveal" data-i="${i}" aria-label="Anzeigen">${ic(S.reveal['e' + i] ? 'eyeOff' : 'eye')}</button>
        <button class="ib" data-act="gen" data-i="${i}" aria-label="Passwort erzeugen">${ic('wand')}</button>` : ''}
    </div>`).join('');
  const labs = [...new Set([...allLabels(), ...d.labels])];
  return nav(nb('cancel', 'Abbrechen'), S.isNew ? 'Neuer Eintrag' : 'Bearbeiten', nb('save', 'Fertig', 'bold'), false) +
    `<div class="ehead"><div id="edicon">${iconHTML(d, 'l')}</div><button class="link" data-act="iconmenu">${d.icon ? 'Bild ändern' : 'Bild hinzufügen'}</button></div>
    <div class="group"><div class="cell"><input class="fi" id="d-title" value="${esc(d.title)}" placeholder="Titel (z. B. Instagram)" autocomplete="off" ${S.isNew ? 'autofocus' : ''}></div></div>
    <div class="group">${fields}
      <button class="cell" data-act="addfieldmenu"><span class="plus"></span><span class="main">Feld hinzufügen</span></button></div>
    <div class="ghead">Notizen</div>
    <div class="group"><textarea class="fta" id="d-notes" placeholder="Notizen hinzufügen">${esc(d.notes)}</textarea></div>
    <div class="ghead">Labels</div>
    <div class="group">${labs.map(l => `<button class="cell" data-act="tlabel" data-l="${esc(l)}"><span class="main">${esc(l)}</span>${d.labels.includes(l) ? ic('check', 'check') : ''}</button>`).join('')}
      <button class="cell blue" data-act="newlabel">Neues Label …</button></div>`;
}

function vSettings() {
  const st = S.vault.settings;
  return nav(backBtn('home', 'Tresor'), 'Einstellungen', '') +
    `<div class="ghead">Sicherheit</div>
    <div class="group">
      <div class="cell ico">${sq('faceid', '#34C759')}<span class="main">Face ID</span><input type="checkbox" class="sw" id="biosw" ${S.rec.bio ? 'checked' : ''}></div>
      <button class="cell ico" data-act="autolockmenu">${sq('timer', '#007AFF')}<span class="main">Automatisch sperren</span><span class="val">${st.autolock} Min.</span>${chev}</button>
      <button class="cell ico" data-act="chpw">${sq('key', '#8E8E93')}<span class="main">Master-Passwort ändern</span>${chev}</button>
    </div>
    <div class="ghead">Werkzeuge</div>
    <div class="group">
      <button class="cell ico" data-act="genonly">${sq('wand', '#AF52DE')}<span class="main">Passwort-Generator</span>${chev}</button>
      <button class="cell ico" data-act="icons-all">${sq('globe', '#32ADE6')}<span class="main">Fehlende Logos suchen</span>${chev}</button>
    </div>
    <div class="ghead">Daten</div>
    <div class="group">
      <button class="cell ico" data-act="export">${sq('up', '#007AFF')}<span class="main">Backup exportieren</span>${chev}</button>
      <button class="cell ico" data-act="import">${sq('down', '#007AFF')}<span class="main">Backup importieren</span>${chev}</button>
      <button class="cell ico" data-act="import-sic">${sq('down', '#FF9500')}<span class="main">Aus SafeInCloud importieren</span>${chev}</button>
    </div>
    <div class="gfoot">Alles liegt nur auf diesem Gerät. Exportiere regelmäßig ein Backup, z. B. in iCloud Drive – es ist mit deinem Master-Passwort verschlüsselt. Für Logos wird nur der Name der Website an unavatar.io bzw. icon.horse gesendet.</div>
    <div class="group"><button class="cell red center" data-act="wipe">Tresor löschen</button></div>
    <div class="foot-c">${S.vault.items.length} Einträge · Tresor 1.1</div>`;
}

/* ---------- Sheets, Aktionsblätter, Alerts ---------- */
let sheetCbs = [];
function actionSheet(title, opts) {
  sheetCbs = opts.map(o => o.fn);
  openSheet(`<div class="asg">${title ? `<div class="astitle">${esc(title)}</div>` : ''}
    ${opts.map((o, i) => `<button class="asb ${o.red ? 'red' : ''}" data-act="as" data-i="${i}">${esc(o.t)}</button>`).join('')}</div>
    <div class="asg cancel"><button class="asb" data-act="close">Abbrechen</button></div>`, 'as');
}
function alertBox(title, text, btn, onOk) {
  sheetCbs = [onOk];
  openSheet(`<div class="alert"><h4>${esc(title)}</h4><p>${esc(text)}</p>
    <div class="btns"><button data-act="close">Abbrechen</button><button class="red" data-act="as" data-i="0">${esc(btn)}</button></div></div>`, 'alert');
}
function formSheet(title, body, right = '') {
  openSheet(`<div class="grab"></div><div class="snav"><div>${nb('close', 'Abbrechen')}</div><div class="nt">${esc(title)}</div><div class="r">${right}</div></div>${body}`);
}
function sheetAdd() {
  formSheet('Neuer Eintrag', `<div class="group">${Object.entries(TYPES).map(([k, t]) =>
    `<button class="cell ico" data-act="newtype" data-k="${k}">${sq(t.icon, t.color)}<span class="main">${t.name}</span>${chev}</button>`).join('')}</div>`);
}
let genState = { len: 20, upper: true, lower: true, digits: true, symbols: true, target: null, pw: '' };
function sheetGen(target = null) { genState.target = target; genState.pw = genPw(genState.len, genState); drawGen(); }
function drawGen() {
  const g = genState, opt = (k, t) => `<label class="cell"><span class="main">${t}</span><input type="checkbox" class="sw" data-gopt="${k}" ${g[k] ? 'checked' : ''}></label>`;
  formSheet('Passwort', `
    <div class="group"><div class="cell"><div class="pwout" id="gout">${esc(g.pw)}</div><button class="ib" data-act="gnew" aria-label="Neu">${ic('refresh')}</button></div></div>
    <div class="ghead">Länge: <span id="glen">${g.len}</span> Zeichen</div>
    <div class="group"><div class="cell"><input type="range" min="8" max="48" value="${g.len}" id="grange"></div></div>
    <div class="group">${opt('upper', 'Großbuchstaben')}${opt('lower', 'Kleinbuchstaben')}${opt('digits', 'Ziffern')}${opt('symbols', 'Sonderzeichen')}</div>`,
    g.target !== null ? nb('guse', 'Verwenden', 'bold') : nb('gcopy', 'Kopieren', 'bold'));
}
function sheetPrompt(title, fields, btn, onOk, hint = '') {
  formSheet(title, `<div class="group">${fields.map((f, i) => `<div class="cell"><input class="fi" id="sp${i}" type="${f.type || 'password'}" placeholder="${esc(f.ph)}" autocomplete="off" ${i === 0 ? 'autofocus' : ''}></div>`).join('')}</div>
    <div class="gfoot" id="sperr" style="color:var(--red)"></div>${hint ? `<div class="gfoot">${hint}</div>` : ''}`,
    `<button class="nb bold" id="spok">${esc(btn)}</button>`);
  const ok = $('#spok');
  const run = async () => {
    const vals = fields.map((_, i) => $('#sp' + i).value);
    ok.disabled = true; ok.innerHTML = '<span class="spin">◌</span>';
    try { const r = await onOk(vals); if (r !== false) closeSheet(); }
    catch (e) { $('#sperr').textContent = e.message || 'Fehler'; }
    finally { if (document.body.contains(ok)) { ok.disabled = false; ok.textContent = btn; } }
  };
  ok.onclick = run;
  $('#sheet').querySelectorAll('input').forEach(i => i.addEventListener('keydown', e => { if (e.key === 'Enter') run(); }));
  if (fine()) $('#sp0')?.focus();
}
function offerBio() {
  sheetCbs = [async () => { await A['bio-on'](); }];
  openSheet(`<div class="alert"><h4>Face ID verwenden?</h4><p>Entsperre den Tresor mit deinem Gesicht. Dein Master-Passwort bleibt als Alternative.</p>
    <div class="btns"><button data-act="close">Später</button><button data-act="as" data-i="0" style="font-weight:600">Aktivieren</button></div></div>`, 'alert');
}

/* ---------- Import / Export ---------- */
function mergeItems(list) {
  const have = new Set(S.vault.items.map(i => i.id)); let n = 0;
  for (const it of list) { if (have.has(it.id)) continue; S.vault.items.push(it); n++; }
  return n;
}
function parseSafeInCloud(xml) {
  const doc = new DOMParser().parseFromString(xml, 'application/xml');
  if (doc.querySelector('parsererror') || !doc.querySelector('database')) throw new Error('Keine gültige SafeInCloud-XML-Datei');
  const labels = {};
  doc.querySelectorAll('database > label').forEach(l => labels[l.getAttribute('id')] = l.getAttribute('name'));
  const out = [];
  doc.querySelectorAll('database > card').forEach(c => {
    if (c.getAttribute('template') === 'true' || c.getAttribute('deleted') === 'true') return;
    const fields = [];
    c.querySelectorAll(':scope > field').forEach(f => {
      const ft = (f.getAttribute('type') || 'text').toLowerCase();
      const kind = ['password', 'pin', 'secret', 'one_time_password'].includes(ft) ? 'password' : ft === 'website' ? 'url' : 'text';
      fields.push({ label: f.getAttribute('name') || ft, kind, value: f.textContent || '', _t: ft });
    });
    const ts = new Set(fields.map(f => f._t));
    const type = ts.has('expiry') || ts.has('number') && ts.has('pin') ? 'card' : (ts.has('login') || ts.has('password') || ts.has('website')) ? 'login' : fields.length ? 'other' : 'note';
    fields.forEach(f => delete f._t);
    const labs = [...c.querySelectorAll(':scope > label_id')].map(l => labels[l.textContent]).filter(Boolean);
    out.push({ ...newItem(type), title: c.getAttribute('title') || 'Ohne Titel', fields, labels: labs,
      notes: c.querySelector(':scope > notes')?.textContent || '', fav: c.getAttribute('star') === 'true' });
  });
  return out;
}
async function iconsForAll(list) {
  let n = 0;
  for (const it of list) { if (it.icon) continue; try { if (await autoIcon(it)) n++; } catch {} }
  if (n) await persist();
  return n;
}

/* =========================================================
   Aktionen (Event-Delegation)
   ========================================================= */
const A = {
  async create() {
    const p1 = $('#pw1').value, p2 = $('#pw2').value, err = $('#err');
    if (p1.length < 8) return err.textContent = 'Mindestens 8 Zeichen.';
    if (p1 !== p2) return err.textContent = 'Die Passwörter stimmen nicht überein.';
    err.innerHTML = '<span style="color:var(--sec)">Verschlüssele …</span>';
    await createVault(p1);
    navigator.storage?.persist?.();
    go('home');
    if (await bioAvailable()) offerBio();
  },
  async unlock() {
    const pw = $('#mpw').value, err = $('#err'); if (!pw) return;
    err.innerHTML = '<span style="color:var(--sec)">Entsperre …</span>';
    try { const r = await unlockPw(pw); S.vk = r.vk; S.vault = r.vault; S.vault.settings ??= { autolock: 5 }; go('home', { filter: 'all', q: '' }); }
    catch { await new Promise(r => setTimeout(r, 600)); err.textContent = 'Falsches Master-Passwort.'; $('#mpw').select(); }
  },
  async 'unlock-bio'() {
    const err = $('#err');
    try {
      const b = S.rec.bio; const out = await bioGet(b.credId, b.prfSalt);
      S.vk = await unwrap(b, await prfKey(out)); S.vault = await decJSON(S.rec.vault, S.vk);
      go('home', { filter: 'all', q: '' });
    } catch (e) { if (err) err.textContent = e.name === 'NotAllowedError' ? 'Face ID abgebrochen.' : 'Face ID fehlgeschlagen – nutze dein Master-Passwort.'; }
  },
  lock() { lock(); },
  settings() { go('settings', { q: '' }); },
  home() { go('home', { q: '' }); },
  cat(el) { go('list', { filter: el.dataset.k, q: '' }); },
  back() { go(S.from === 'list' ? 'list' : 'home'); },
  add() { sheetAdd(); },
  close() { closeSheet(); },
  as(el) { const fn = sheetCbs[+el.dataset.i]; closeSheet(); return fn && fn(); },
  newtype(el) { closeSheet(); S.draft = newItem(el.dataset.k); S.isNew = true; S.reveal = {}; S.from = S.view === 'list' ? 'list' : S.from; go('edit'); },
  open(el) { S.from = S.view; S.cur = el.dataset.id; S.reveal = {}; go('detail'); },
  reveal(el) { S.reveal[el.dataset.i] = !S.reveal[el.dataset.i]; render(); },
  copy(el) { const f = getItem(S.cur).fields[+el.dataset.i]; copy(f.value, f.label); },
  async fav() { const it = getItem(S.cur); it.fav = !it.fav; await persist(); render(); toast(it.fav ? 'Zu Favoriten hinzugefügt' : 'Aus Favoriten entfernt', 'star'); },
  delete() {
    const it = getItem(S.cur);
    alertBox('Eintrag löschen?', `„${it.title}“ wird endgültig gelöscht.`, 'Löschen', async () => {
      S.vault.items = S.vault.items.filter(i => i !== it); await persist(); A.back(); toast('Gelöscht', 'trash');
    });
  },
  edit() { S.draft = structuredClone(getItem(S.cur)); S.isNew = false; S.reveal = {}; go('edit'); },
  cancel() { S.reveal = {}; if (S.isNew) A.back(); else go('detail'); },
  async save() {
    const d = S.draft;
    if (!d.title.trim()) { toast('Bitte einen Titel eingeben', null); $('#d-title')?.focus(); return; }
    d.title = d.title.trim(); d.updated = Date.now();
    const i = S.vault.items.findIndex(x => x.id === d.id);
    if (i >= 0) S.vault.items[i] = d; else S.vault.items.push(d);
    await persist();
    S.cur = d.id; S.reveal = {}; go('detail'); toast('Gesichert');
    if (!d.icon) { const it = getItem(d.id); if (await autoIcon(it).catch(() => false)) { await persist(); if (S.view === 'detail' && S.cur === it.id) render(); } }
  },
  ereveal(el) { S.reveal['e' + el.dataset.i] = !S.reveal['e' + el.dataset.i]; render(); },
  gen(el) { sheetGen(+el.dataset.i); },
  genonly() { sheetGen(null); },
  gnew() { genState.pw = genPw(genState.len, genState); $('#gout').textContent = genState.pw; },
  guse() { S.draft.fields[genState.target].value = genState.pw; S.reveal['e' + genState.target] = true; closeSheet(); render(); },
  gcopy() { copy(genState.pw, 'Passwort'); },
  rmfield(el) { S.draft.fields.splice(+el.dataset.i, 1); render(); },
  addfieldmenu() {
    const add = kind => () => { S.draft.fields.push({ label: kind === 'password' ? 'Passwort' : 'Feld', kind, value: '' }); render(); };
    actionSheet('Feld hinzufügen', [{ t: 'Textfeld', fn: add('text') }, { t: 'Geheimes Feld (Passwort, PIN)', fn: add('password') }, { t: 'Webseite', fn: add('url') }]);
  },
  tlabel(el) { const l = el.dataset.l, L = S.draft.labels; const i = L.indexOf(l); i >= 0 ? L.splice(i, 1) : L.push(l); render(); },
  newlabel() {
    sheetPrompt('Neues Label', [{ ph: 'z. B. Arbeit, Gaming, Bank', type: 'text' }], 'Hinzufügen', ([v]) => {
      v = v.trim(); if (!v) return false; if (!S.draft.labels.includes(v)) S.draft.labels.push(v); render();
    });
  },
  iconmenu() {
    const opts = [
      { t: 'Logo automatisch suchen', fn: () => A['icon-auto']() },
      { t: 'Foto auswählen', fn: () => A['icon-pick']() },
    ];
    if (S.draft.icon) opts.push({ t: 'Bild entfernen', red: true, fn: () => A['icon-clear']() });
    actionSheet('Bild für diesen Eintrag', opts);
  },
  async 'icon-auto'() {
    if (!S.draft.title.trim() && !S.draft.fields.some(f => f.kind === 'url' && f.value)) return toast('Erst einen Titel eingeben', null);
    toast('Suche Logo …', 'globe');
    const ok = await autoIcon(S.draft).catch(() => false);
    if (ok) { render(); toast('Logo gefunden'); }
    else toast(navigator.onLine ? 'Kein Logo gefunden' : 'Keine Internetverbindung', null);
  },
  async 'icon-pick'() { const r = await pickImage(); if (r) { S.draft.icon = { type: 'photo', data: r.data }; render(); } },
  'icon-clear'() { S.draft.icon = null; render(); },

  async 'bio-on'() {
    if (!(await bioAvailable())) { toast('Face ID ist hier nicht verfügbar', null); if (S.view === 'settings') render(); return; }
    try { await enableBio(); toast('Face ID aktiviert', 'faceid'); }
    catch (e) {
      if (e.message === 'noprf') { pendingBio = null; toast('Gerät unterstützt das nicht', null); }
      else if (pendingBio) toast('Fast fertig – bitte nochmal einschalten', null);
      else toast('Face ID abgebrochen', null);
    }
    if (S.view === 'settings') render();
  },
  async 'bio-off'() { S.rec.bio = null; await DB.set('tresor', S.rec); toast('Face ID ausgeschaltet', null); render(); },
  autolockmenu() {
    actionSheet('Automatisch sperren nach', [1, 3, 5, 15, 60].map(m => ({ t: m === 60 ? '1 Stunde' : `${m} Minute${m > 1 ? 'n' : ''}`, fn: async () => { S.vault.settings.autolock = m; await persist(); render(); } })));
  },
  chpw() {
    sheetPrompt('Master-Passwort', [{ ph: 'Aktuelles Passwort' }, { ph: 'Neues Passwort' }, { ph: 'Neues Passwort bestätigen' }], 'Ändern', async ([o, n1, n2]) => {
      try { await unlockPw(o); } catch { throw new Error('Das aktuelle Passwort ist falsch.'); }
      if (n1.length < 8) throw new Error('Das neue Passwort braucht mindestens 8 Zeichen.');
      if (n1 !== n2) throw new Error('Die neuen Passwörter stimmen nicht überein.');
      const salt = rand(16);
      S.rec.salt = b64(salt); S.rec.iter = ITER; S.rec.pw = await wrap(S.vk, await pwKey(n1, salt));
      await DB.set('tresor', S.rec); toast('Master-Passwort geändert');
    });
  },
  async export() {
    await persist();
    const { bio, ...rec } = S.rec; // Face-ID-Daten gehören nur zu diesem Gerät
    download(`Tresor-Backup-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify({ app: 'tresor', ...rec }));
    toast('Backup erstellt');
  },
  async import() {
    const txt = await readFile('.json,application/json'); if (!txt) return;
    let rec; try { rec = JSON.parse(txt); if (rec.app !== 'tresor') throw 0; } catch { return toast('Keine Tresor-Backup-Datei', null); }
    sheetPrompt('Backup importieren', [{ ph: 'Master-Passwort des Backups' }], 'Import', async ([pw]) => {
      let r; try { r = await unlockPw(pw, rec); } catch { throw new Error('Falsches Passwort für dieses Backup.'); }
      const n = mergeItems(r.vault.items); await persist(); render(); toast(`${n} Einträge importiert`);
    }, 'Die Einträge werden zu deinem Tresor hinzugefügt. Es wird nichts überschrieben.');
  },
  async 'restore-setup'() {
    const txt = await readFile('.json,application/json'); if (!txt) return;
    let rec; try { rec = JSON.parse(txt); if (rec.app !== 'tresor') throw 0; } catch { return toast('Keine Tresor-Backup-Datei', null); }
    sheetPrompt('Wiederherstellen', [{ ph: 'Master-Passwort des Backups' }], 'Weiter', async ([pw]) => {
      let r; try { r = await unlockPw(pw, rec); } catch { throw new Error('Falsches Passwort für dieses Backup.'); }
      delete rec.app; rec.bio = null; S.rec = rec; S.vk = r.vk; S.vault = r.vault;
      await DB.set('tresor', S.rec); navigator.storage?.persist?.(); go('home'); toast('Wiederhergestellt');
      if (await bioAvailable()) offerBio();
    });
  },
  async 'import-sic'() {
    const txt = await readFile('.xml,text/xml,application/xml'); if (!txt) return;
    let items; try { items = parseSafeInCloud(txt); } catch (e) { return toast(e.message, null); }
    const n = mergeItems(items); await persist(); toast(`${n} Einträge importiert`);
    render();
    const k = await iconsForAll(items); if (S.vk) { render(); toast(`${k} Logos gefunden`); }
  },
  async 'icons-all'() {
    toast('Suche Logos …', 'globe');
    const k = await iconsForAll(S.vault.items); render(); toast(`${k} Logos gefunden`);
  },
  wipe() {
    alertBox('Tresor löschen?', 'Alle Einträge auf diesem Gerät werden unwiderruflich gelöscht. Ohne Backup sind sie für immer weg.', 'Löschen', async () => {
      await DB.del('tresor'); S.rec = null; S.vk = null; S.vault = null; go('setup');
    });
  },
};

document.addEventListener('click', async e => {
  const el = e.target.closest('[data-act]');
  if (!el) { if (e.target.id === 'sheet-bg') closeSheet(); return; }
  const fn = A[el.dataset.act]; if (!fn) return;
  e.preventDefault();
  try { await fn(el); } catch (err) { console.error(err); toast('Fehler: ' + (err.message || err), null); }
});
document.addEventListener('input', e => {
  const t = e.target;
  if (t.id === 'q') { S.q = t.value; S.view === 'home' ? renderHome() : renderList(); }
  else if (t.id === 'pw1') $('#pw1s').innerHTML = strengthBar(t.value);
  else if (S.draft && t.dataset.f != null) {
    S.draft.fields[+t.dataset.f][t.dataset.k] = t.value;
    const st = $('#st' + t.dataset.f); if (st && t.dataset.k === 'value') st.innerHTML = strengthBar(t.value);
  }
  else if (t.id === 'd-title') { S.draft.title = t.value; if (!S.draft.icon) $('#edicon').innerHTML = iconHTML(S.draft, 'l'); }
  else if (t.id === 'd-notes') S.draft.notes = t.value;
  else if (t.id === 'grange') { genState.len = +t.value; $('#glen').textContent = t.value; A.gnew(); }
});
document.addEventListener('change', async e => {
  const t = e.target;
  if (t.dataset.gopt) { genState[t.dataset.gopt] = t.checked; A.gnew(); }
  if (t.id === 'biosw') { t.checked ? await A['bio-on']() : await A['bio-off'](); }
});
document.addEventListener('keydown', e => {
  if (e.key !== 'Enter') return;
  if (e.target.id === 'mpw') A.unlock();
  if (e.target.id === 'pw2') A.create();
});
addEventListener('scroll', () => document.body.classList.toggle('scrolled', scrollY > 30), { passive: true });

/* ---------- Auto-Sperre ---------- */
let lastAct = Date.now(), hiddenAt = 0;
['pointerdown', 'keydown', 'touchstart', 'scroll'].forEach(ev => addEventListener(ev, () => lastAct = Date.now(), { passive: true }));
setInterval(() => { if (S.vk && Date.now() - lastAct > (S.vault.settings.autolock || 5) * 60000) lock(); }, 5000);
document.addEventListener('visibilitychange', () => {
  if (document.hidden) { hiddenAt = Date.now(); document.body.classList.add('privacy'); }
  else {
    document.body.classList.remove('privacy');
    if (S.vk && hiddenAt && Date.now() - hiddenAt > 30000) lock();
  }
});

/* ---------- Start ---------- */
(async function init() {
  if (!window.crypto?.subtle || !window.indexedDB) {
    $('#app').innerHTML = '<div class="lock"><h1>⚠️</h1><p>Dieser Browser unterstützt keine sichere Verschlüsselung. Öffne die App über https:// in Safari.</p></div>'; return;
  }
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
  S.rec = await DB.get('tresor');
  go(S.rec ? 'lock' : 'setup');
})();
