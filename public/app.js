// وصلة على Firebase: Auth للدخول، Firestore للداتا، والتشفير من طرف لطرف زي ما هو.
import { firebaseConfig } from './firebase-config.js';
import { initializeApp } from './vendor/firebase-app.js';
import {
  getAuth, onAuthStateChanged, createUserWithEmailAndPassword, signInWithEmailAndPassword, signOut,
  updatePassword, reauthenticateWithCredential, EmailAuthProvider, sendPasswordResetEmail, verifyBeforeUpdateEmail,
} from './vendor/firebase-auth.js';
import {
  getFirestore, doc, getDoc, setDoc, updateDoc, deleteDoc, addDoc, collection, query, where, orderBy, limit,
  startAfter, onSnapshot, getDocs, arrayUnion, arrayRemove, increment,
} from './vendor/firebase-firestore.js';

const { b64, unb64, rewrap } = window.WaslaWrap;
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const enc_ = new TextEncoder(), dec_ = new TextDecoder();
const ECDH = { name: 'ECDH', namedCurve: 'P-256' };
const PBKDF2_ITER = 310000;
const DOMAIN = 'wasla.local';
const CHAT_PHOTO_CHARS = 600000;   // base64 of a JPEG; sealed it is about 800 KB, under the 1 MiB document limit
const POST_PHOTO_CHARS = 690000;   // posts and stories are plain base64 (about 500 KB of JPEG)
const AVATAR_CHARS = 80000;
const COVER_CHARS = 200000;
const VOICE_SEC = 30;
const VOICE_CHARS = 200000;
const DAY = 86400000;
const TIMER_TEXT = { 0: 'الرسايل ما بتتمسحش', 86400: 'الرسايل هتتمسح بعد 24 ساعة', 604800: 'الرسايل هتتمسح بعد 7 أيام' };
const REACTIONS = ['\u{1F44D}', '\u{2764}\u{FE0F}', '\u{1F602}', '\u{1F62E}', '\u{1F622}', '\u{1F64F}'];
const NOTI_TEXT = { like: 'عمل لايك على بوستك', comment: 'علّق على بوستك', follow: 'بدأ يتابعك', follow_request: 'طلب يتابعك', follow_ok: 'قبل طلب المتابعة' };

const ERR = {
  'auth/invalid-credential': 'اسم المستخدم أو الباسورد غلط', 'auth/wrong-password': 'اسم المستخدم أو الباسورد غلط',
  'auth/user-not-found': 'اسم المستخدم أو الباسورد غلط', 'auth/invalid-email': 'الاسم أو الجيميل مش صحيح',
  'auth/email-already-in-use': 'الاسم ده متاخد', 'auth/weak-password': 'الباسورد ضعيف',
  'auth/too-many-requests': 'محاولات كتير، استنى شوية', 'auth/requires-recent-login': 'ادخل تاني عشان نكمل',
  'auth/network-request-failed': 'مفيش اتصال بالإنترنت', 'permission-denied': 'مش مسموحلك تعمل كده',
};
// Only fixed Arabic text reaches the screen. Raw error text from the service never does.
function errText(e) {
  const c = String((e && e.code) || '');
  if (c.startsWith('unavailable') || c.includes('network')) return 'مفيش اتصال بالإنترنت';
  return ERR[c] || 'حصلت مشكلة، جرب تاني';
}

function el(tag, attrs = {}, kids = []) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null) continue;
    if (k === 'class') n.className = v;
    else if (k === 'text') n.textContent = v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v);
  }
  for (const kid of [].concat(kids)) if (kid != null) n.append(kid);
  return n;
}
let toastTimer = null;
function toast(msg) {
  const t = $('#toast'); t.textContent = msg; t.classList.add('show');
  clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove('show'), 2600);
}
const fmtTime = ts => new Date(ts).toLocaleTimeString('ar-EG', { hour: '2-digit', minute: '2-digit' });
const fmtDur = s => { s = Math.max(0, Math.round(s || 0)); return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0'); };
const pairId = (a, b) => [a, b].sort().join('__');
const checkUser = u => /^[a-z0-9_]{3,20}$/.test(u);
const checkPass = p => p.length >= 8 && p.length <= 64 && /[A-Za-z]/.test(p) && /\d/.test(p);
const fileToDataUrl = file => new Promise((res, rej) => { const r = new FileReader(); r.onload = () => res(r.result); r.onerror = () => rej(r.error); r.readAsDataURL(file); });
const blobToB64 = blob => fileToDataUrl(blob).then(u => u.slice(u.indexOf(',') + 1));
const jpegUrl = d => 'data:image/jpeg;base64,' + d;

// Shrinks an image on the device: the longest side and the JPEG quality go down until the base64 fits maxChars.
async function shrinkImage(file, maxChars) {
  const bmp = await createImageBitmap(file);
  try {
    for (const side of [1280, 1024, 800, 640]) {
      const scale = Math.min(1, side / Math.max(bmp.width, bmp.height));
      const c = document.createElement('canvas');
      c.width = Math.max(1, Math.round(bmp.width * scale)); c.height = Math.max(1, Math.round(bmp.height * scale));
      c.getContext('2d').drawImage(bmp, 0, 0, c.width, c.height);
      for (const q of [0.85, 0.7, 0.55, 0.4]) {
        const url = c.toDataURL('image/jpeg', q);
        const data = url.slice(url.indexOf(',') + 1);
        if (data.length <= maxChars) return data;
      }
    }
    return null;
  } finally { bmp.close && bmp.close(); }
}
const audioCache = new Map();
function audioUrl(key, mime, d) {
  if (!audioCache.has(key)) audioCache.set(key, URL.createObjectURL(new Blob([unb64(d)], { type: mime || 'audio/webm' })));
  return audioCache.get(key);
}

// ---------- Keys: the same E2E design as the original app (ECDH P-256, AES-GCM, PBKDF2 wrap of the private key) ----------
async function wrapKeyFromPassword(password, salt) {
  const base = await crypto.subtle.importKey('raw', enc_.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: PBKDF2_ITER, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function makeKeys(password) {
  const pair = await crypto.subtle.generateKey(ECDH, true, ['deriveKey', 'deriveBits']);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const pubJwk = { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const wk = await wrapKeyFromPassword(password, salt);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, wk, pkcs8));
  const priv = await crypto.subtle.importKey('pkcs8', pkcs8, ECDH, false, ['deriveKey', 'deriveBits']);
  pkcs8.fill(0);
  return { priv, pubJwk, wrapped: { v: 1, salt: b64(salt), iv: b64(iv), ct: b64(ct) } };
}
async function unlockKey(password, wrapped) {
  const wk = await wrapKeyFromPassword(password, unb64(wrapped.salt));
  const pkcs8 = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(wrapped.iv) }, wk, unb64(wrapped.ct)));
  const priv = await crypto.subtle.importKey('pkcs8', pkcs8, ECDH, false, ['deriveKey', 'deriveBits']);
  pkcs8.fill(0);
  return priv;
}
// The non-extractable private key is kept in IndexedDB, so a reload does not ask for the password again.
const idb = {
  open() {
    return new Promise((res, rej) => {
      const r = indexedDB.open('wasla-keys', 1);
      r.onupgradeneeded = () => r.result.createObjectStore('k');
      r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
    });
  },
  async run(mode, fn) {
    const db = await this.open();
    return new Promise((res, rej) => {
      const tx = db.transaction('k', mode);
      const req = fn(tx.objectStore('k'));
      tx.oncomplete = () => { db.close(); res(req ? req.result : undefined); };
      tx.onerror = () => { db.close(); rej(tx.error); };
    });
  },
  get: key => idb.run('readonly', s => s.get(key)),
  put: (key, val) => idb.run('readwrite', s => s.put(val, key)),
  del: key => idb.run('readwrite', s => s.delete(key)),
};

const S = {
  me: null, uid: null, priv: null, authing: false, mode: 'login', keysReset: false,
  users: new Map(), shared: new Map(), following: new Set(), blocks: new Set(), notes: [],
  chats: [], chat: null, msgs: new Map(), dec: new Map(), prev: new Map(), chatUnsub: null, firstSnap: true,
  unsubs: [], sweep: null, findTimer: null, timerValue: 0, editing: null, rec: null, ctx: null,
  feed: [], feedCursor: null, feedMore: true, profPosts: [], profileUser: null, profState: {},
  open: new Set(), comments: new Map(), stories: [], storyGroup: null, storyIdx: 0, storyTimer: null,
  pane: 'chat',
};
let curAudio = null;
let auth = null, db = null;

// Shared key with one peer: ECDH between my private key and their public key, then AES-GCM 256.
async function sharedKey(peer) {
  if (S.shared.has(peer)) return S.shared.get(peer);
  const u = await getUser(peer);
  if (!u || !u.pubJwk) throw Object.assign(new Error('nokey'), { nokey: true });
  const pub = await crypto.subtle.importKey('jwk', u.pubJwk, ECDH, false, []);
  const k = await crypto.subtle.deriveKey({ name: 'ECDH', public: pub }, S.priv, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  S.shared.set(peer, k);
  return k;
}
async function seal(peer, obj) {
  const k = await sharedKey(peer);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, enc_.encode(JSON.stringify(obj))));
  const out = new Uint8Array(iv.length + ct.length); out.set(iv); out.set(ct, iv.length);
  return b64(out);
}
async function openSealed(peer, text) {
  const k = await sharedKey(peer);
  const raw = unb64(text);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(0, 12) }, k, raw.slice(12));
  return JSON.parse(dec_.decode(pt));
}

// ---------- Users and screens ----------
async function getUser(name) {
  if (!name) return null;
  if (S.users.has(name)) return S.users.get(name);
  const s = await getDoc(doc(db, 'users', name));
  const u = s.exists() ? { name, ...s.data() } : null;
  if (u) S.users.set(name, u);
  return u;
}
async function refreshMe() { S.users.delete(S.me); return getUser(S.me); }
async function prefetchUsers(names) {
  await Promise.all([...new Set(names.filter(Boolean))].map(n => getUser(n).catch(() => null)));
}
const canSee = u => u === S.me || !((S.users.get(u) || {}).isPrivate) || S.following.has(u);
async function isBlocked(peer) {
  const [a, b] = await Promise.all([getDoc(doc(db, 'blocks', S.me + '__' + peer)), getDoc(doc(db, 'blocks', peer + '__' + S.me))]);
  return a.exists() || b.exists();
}
function avatarEl(name, u, size) {
  const cls = 'avatar' + (size ? ' ' + size : '');
  if (u && u.avatar) return el('img', { class: cls, alt: '', src: jpegUrl(u.avatar) });
  return el('span', { class: cls, 'aria-hidden': 'true', text: (name || '?').charAt(0).toUpperCase() });
}
function showOnly(id) {
  for (const s of ['auth', 'unlock', 'app']) $('#' + s).classList.toggle('hidden', s !== id);
}
function showAuth() { showOnly('auth'); setMode('login'); $('#aPass').value = ''; }
function setMode(mode) {
  S.mode = mode;
  const login = mode === 'login';
  $('#tabLogin').classList.toggle('on', login); $('#tabSignup').classList.toggle('on', !login);
  $('#tabLogin').setAttribute('aria-selected', String(login)); $('#tabSignup').setAttribute('aria-selected', String(!login));
  $('#aEmailField').classList.toggle('hidden', login);
  $('#aExplain').classList.toggle('hidden', login);
  $('#forgot').classList.toggle('hidden', !login);
  $('#resetBox').classList.add('hidden');
  $('#aGo').textContent = login ? 'دخول' : 'اعمل حساب';
  $('#aPass').setAttribute('autocomplete', login ? 'current-password' : 'new-password');
  $('#aUser').placeholder = login ? 'اسم المستخدم أو الجيميل' : '@username';
  $('#aHint').textContent = login ? '' : 'الاسم 3 لـ 20 حرف: حروف إنجليزي صغيرة وأرقام و_ بس. الباسورد 8 حروف على الأقل فيه حرف ورقم.';
  $('#aErr').textContent = '';
}

// ---------- Auth ----------
async function submitAuth(ev) {
  ev.preventDefault();
  const err = $('#aErr'); err.textContent = '';
  if (!auth) { err.textContent = 'لسه متظبطش الاتصال بفايربيز. اتبع الخطوات في README'; return; }
  const raw = $('#aUser').value.trim(), pass = $('#aPass').value;
  const go = $('#aGo'); go.disabled = true;
  S.authing = true;
  try {
    if (S.mode === 'login') {
      const email = raw.includes('@') ? raw : `${raw.toLowerCase()}@${DOMAIN}`;
      const cred = await signInWithEmailAndPassword(auth, email, pass);
      await afterSignIn(cred.user, pass);
      enterApp();
    } else {
      const u = raw.toLowerCase();
      if (!checkUser(u)) { err.textContent = 'الاسم مش مظبوط'; return; }
      if (!checkPass(pass)) { err.textContent = 'الباسورد لازم 8 حروف على الأقل، فيه حرف ورقم'; return; }
      // A taken name fails in Auth (the fake email is already in use), so no public read is needed before sign-up.
      const cred = await createUserWithEmailAndPassword(auth, `${u}@${DOMAIN}`, pass);
      const k = await makeKeys(pass);
      // Order matters: the uids doc first (the rules read it), then the public profile, then the secret key.
      await setDoc(doc(db, 'uids', cred.user.uid), { username: u });
      await setDoc(doc(db, 'users', u), { uid: cred.user.uid, name: u, avatar: '', cover: '', isPrivate: false, createdAt: Date.now(), pubJwk: k.pubJwk });
      await setDoc(doc(db, 'users', u, 'secret', 'key'), { wrapped: k.wrapped });
      S.uid = cred.user.uid; S.me = u; S.priv = k.priv;
      await idb.put('priv:' + u, k.priv);
      const realMail = $('#aEmail').value.trim();
      if (realMail) {
        try { await verifyBeforeUpdateEmail(cred.user, realMail); toast('بعتنالك لينك على الجيميل، اضغط عليه عشان يتربط'); }
        catch (e) { toast(errText(e)); }
      }
      enterApp();
    }
  } catch (e) {
    err.textContent = e && e.nokey ? 'الحساب مش مكتمل، جرب تعمل حساب بالاسم ده تاني' : errText(e);
  } finally {
    S.authing = false; go.disabled = false;
  }
}

// Runs after Auth succeeded: loads my username and unlocks the private key when it can.
async function afterSignIn(user, password) {
  const us = await getDoc(doc(db, 'uids', user.uid));
  if (!us.exists()) throw new Error('nouser');
  S.uid = user.uid; S.me = us.data().username;
  const md = await refreshMe();
  const cached = await idb.get('priv:' + S.me);
  if (cached) { S.priv = cached; return; }
  if (!password) { S.priv = null; return; }
  const sec = await getDoc(doc(db, 'users', S.me, 'secret', 'key'));
  let priv = null;
  if (sec.exists()) { try { priv = await unlockKey(password, sec.data().wrapped); } catch (e) { priv = null; } }
  if (!priv) {
    // The password changed outside the app (reset link). The old private key cannot be opened any more,
    // so a new key pair is made. Older encrypted messages stay unreadable on this account.
    const k = await makeKeys(password);
    await setDoc(doc(db, 'users', S.me), { pubJwk: k.pubJwk }, { merge: true });
    await setDoc(doc(db, 'users', S.me, 'secret', 'key'), { wrapped: k.wrapped });
    S.users.delete(S.me); S.shared.clear();
    priv = k.priv;
    S.keysReset = true;
  }
  S.priv = priv; await idb.put('priv:' + S.me, priv);
  return md;
}

async function submitUnlock(ev) {
  ev.preventDefault();
  const pass = $('#unlockPass').value; const err = $('#unlockErr'); err.textContent = '';
  try {
    const sec = await getDoc(doc(db, 'users', S.me, 'secret', 'key'));
    if (!sec.exists()) throw new Error('nokey');
    S.priv = await unlockKey(pass, sec.data().wrapped);
    await idb.put('priv:' + S.me, S.priv);
    $('#unlockPass').value = '';
    enterApp();
  } catch (e) { err.textContent = 'الباسورد غلط'; }
}

async function resetStart() {
  const email = $('#rUser').value.trim();
  if (!email.includes('@')) { toast('اكتب الجيميل اللي مربوط بالحساب'); return; }
  try { await sendPasswordResetEmail(auth, email); toast('بعتنالك لينك تغيير الباسورد على الجيميل'); }
  catch (e) { toast(errText(e)); }
}

async function logoutNow() {
  const me = S.me;
  stopListeners();
  try { await signOut(auth); } catch (e) { /* signed out anyway */ }
  if (me) await idb.del('priv:' + me).catch(() => {});
  S.me = S.uid = S.priv = null; S.users.clear(); S.shared.clear();
  S.msgs = new Map(); S.feed = []; S.profPosts = []; S.chats = []; S.notes = []; S.chat = null;
  S.following = new Set(); S.blocks = new Set(); S.open.clear(); S.comments.clear();
  $('#sheet').classList.add('hidden'); $('#notiSheet').classList.add('hidden');
  $('#chatCol').classList.remove('open'); $('#msgs').replaceChildren();
  showAuth();
}

// ---------- Real-time listeners for the signed-in user ----------
function startListeners() {
  stopListeners();
  S.unsubs.push(onSnapshot(query(collection(db, 'chats'), where('parts', 'array-contains', S.me)), snap => {
    S.chats = snap.docs.map(d => ({ id: d.id, ...d.data() })).sort((a, b) => (b.lastTs || 0) - (a.lastTs || 0));
    prefetchUsers(S.chats.map(c => c.parts.find(p => p !== S.me))).then(renderContacts);
    if (S.chat) { const cur = S.chats.find(c => c.id === pairId(S.me, S.chat)); setTimerUi(cur ? cur.timer || 0 : 0); }
    renderContacts();
  }, err => toast(errText(err))));
  S.unsubs.push(onSnapshot(query(collection(db, 'follows'), where('follower', '==', S.me)), snap => {
    S.following = new Set(snap.docs.map(d => d.data().followee));
    renderFeed();
  }, err => toast(errText(err))));
  S.unsubs.push(onSnapshot(query(collection(db, 'blocks'), where('by', '==', S.me)), snap => {
    S.blocks = new Set(snap.docs.map(d => d.data().of));
    renderFeed();
  }, err => toast(errText(err))));
  S.unsubs.push(onSnapshot(query(collection(db, 'notes'), where('to', '==', S.me)), snap => {
    S.notes = snap.docs.map(d => ({ id: d.id, ...d.data() })).sort((a, b) => b.ts - a.ts).slice(0, 40);
    refreshBell();
  }, err => toast(errText(err))));
  S.sweep = setInterval(sweepExpired, 30000);
}
function stopListeners() {
  S.unsubs.forEach(u => u()); S.unsubs = [];
  if (S.chatUnsub) { S.chatUnsub(); S.chatUnsub = null; }
  if (S.sweep) { clearInterval(S.sweep); S.sweep = null; }
  if (S.storyTimer) { clearTimeout(S.storyTimer); S.storyTimer = null; }
}

function enterApp() {
  showOnly('app');
  $('#meName').textContent = '@' + S.me;
  if (S.keysReset) { toast('الباسورد اتغير من برا، فاتعملت مفاتيح جديدة. الرسايل القديمة مش هتتفتح'); S.keysReset = false; }
  startListeners();
  showTab('chat');
}

// ---------- Panes ----------
function setPane(name) {
  S.pane = name;
  $('#paneChat').classList.toggle('on', name === 'chat');
  $('#paneFeed').classList.toggle('on', name === 'feed');
  $('#paneMe').classList.toggle('on', name === 'me');
  $$('[data-tab]').forEach(b => b.classList.toggle('on', b.dataset.tab === name));
}
function showTab(name) {
  setPane(name);
  if (name === 'feed') { loadFeed(true); loadStories(); }
  if (name === 'me') openProfile(S.me);
}

// ---------- Chats ----------
function renderContacts() {
  const box = $('#contacts');
  box.replaceChildren();
  $('#contactsEmpty').classList.toggle('hidden', S.chats.length > 0);
  for (const c of S.chats) {
    const peer = c.parts.find(p => p !== S.me);
    if (!peer) continue;
    const unread = (c.unread || {})[S.me] || 0;
    const key = c.id + ':' + (c.lastTs || 0);
    if (!S.prev.has(key) && c.lastBody) decodePreview(c, peer, key);
    box.append(el('button', { class: 'contact' + (S.chat === peer ? ' on' : ''), type: 'button', onclick: () => openChat(peer) }, [
      avatarEl(peer, S.users.get(peer), 'sm'),
      el('div', { class: 'cinfo' }, [el('b', { text: '@' + peer }), el('small', { text: S.prev.get(key) || '' })]),
      el('div', { class: 'cmeta' }, [
        el('small', { text: c.lastTs ? fmtTime(c.lastTs) : '' }),
        unread ? el('span', { class: 'badge', text: String(unread) }) : null,
      ]),
    ]));
  }
}
async function decodePreview(c, peer, key) {
  S.prev.set(key, '');
  let t;
  try {
    const p = await openSealed(peer, c.lastBody);
    t = p.k === 't' ? p.t : p.k === 'p' ? 'صورة' : 'رسالة صوتية';
  } catch (e) { t = 'رسالة مشفرة'; }
  S.prev.set(key, t);
  renderContacts();
}

async function openChat(peer) {
  if (!peer || peer === S.me) return;
  if (S.chatUnsub) { S.chatUnsub(); S.chatUnsub = null; }
  S.chat = peer; S.msgs = new Map(); S.firstSnap = true; clearCtx(); cancelEdit();
  setPane('chat');
  $('#chatCol').classList.add('open');
  const u = await getUser(peer);
  const av = avatarEl(peer, u, 'sm'); av.id = 'peerAv';
  $('#peerAv').replaceWith(av);
  $('#peerName').textContent = '@' + peer;
  $('#peerState').textContent = u ? '' : 'الحساب ده مش موجود';
  const chatId = pairId(S.me, peer);
  const cur = S.chats.find(c => c.id === chatId);
  setTimerUi(cur ? cur.timer || 0 : 0);
  $('#msgs').replaceChildren();
  S.chatUnsub = onSnapshot(query(collection(db, 'msgs'), where('chat', '==', chatId), where('parts', 'array-contains', S.me)), snap => {
    if (S.chat !== peer) return;
    snap.docChanges().forEach(ch => {
      if (ch.type === 'removed') S.msgs.delete(ch.doc.id);
      else S.msgs.set(ch.doc.id, { id: ch.doc.id, ...ch.doc.data() });
    });
    markRead(chatId);
    renderMessages(S.firstSnap);
    S.firstSnap = false;
  }, err => toast(errText(err)));
  renderContacts();
}
function closeChat() {
  if (S.chatUnsub) { S.chatUnsub(); S.chatUnsub = null; }
  S.chat = null; S.msgs = new Map(); clearCtx(); cancelEdit();
  $('#chatCol').classList.remove('open');
  toggleTimerMenu(false);
  renderContacts();
}

function markRead(chatId) {
  for (const m of S.msgs.values()) if (m.to === S.me && !m.read) updateDoc(doc(db, 'msgs', m.id), { read: true }).catch(() => {});
  const c = S.chats.find(x => x.id === chatId);
  if (c && ((c.unread || {})[S.me] || 0) > 0) updateDoc(doc(db, 'chats', chatId), { ['unread.' + S.me]: 0 }).catch(() => {});
}

async function decrypted(m) {
  const key = m.id + ':' + m.body.length + ':' + m.body.slice(0, 24);
  if (S.dec.has(key)) return S.dec.get(key);
  const peer = m.from === S.me ? m.to : m.from;
  let p;
  try { p = await openSealed(peer, m.body); } catch (e) { p = { k: 'x', t: 'الرسالة دي مش مفتوحة على الجهاز ده' }; }
  S.dec.set(key, p);
  return p;
}

async function renderMessages(forceScroll) {
  const box = $('#msgs');
  const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 140;
  const now = Date.now();
  const list = [...S.msgs.values()].filter(m => !(m.exp && m.exp < now)).sort((a, b) => a.ts - b.ts);
  const nodes = [];
  let lastDay = '';
  for (const m of list) {
    const day = new Date(m.ts).toLocaleDateString('ar-EG', { day: 'numeric', month: 'short' });
    if (day !== lastDay) { nodes.push(el('p', { class: 'muted', style: 'text-align:center', text: day })); lastDay = day; }
    nodes.push(await buildMsg(m));
  }
  box.replaceChildren(...nodes);
  if (forceScroll || nearBottom) box.scrollTop = box.scrollHeight;
}

async function buildMsg(m) {
  const mine = m.from === S.me;
  const p = await decrypted(m);
  let content;
  if (p.k === 'p') content = el('img', { class: 'photo', alt: 'صورة', src: jpegUrl(p.d), loading: 'lazy' });
  else if (p.k === 'v') content = voiceEl(m, p);
  else content = el('span', { class: 'txt', text: p.t || '' });
  const rx = Object.values(m.rx || {}).filter(Boolean);
  const bubble = el('div', { class: 'bubble', 'data-id': m.id, onclick: () => setCtx(m, p, mine) }, [
    content,
    rx.length ? el('div', { class: 'rx' }, rx.map(e => el('span', { class: 'rx-chip', text: e }))) : null,
    el('div', { class: 'meta' }, [
      m.edited ? el('span', { class: 'edited', text: 'اتعدلت' }) : null,
      el('span', { text: fmtTime(m.ts) }),
      mine ? el('span', { class: 'tick' + (m.read ? ' read' : ''), text: m.read ? '✓✓' : '✓' }) : null,
    ]),
  ]);
  return el('div', { class: 'row ' + (mine ? 'mine' : 'theirs') }, [bubble]);
}

// Voice bubble: a hidden audio element plays the decrypted clip; the bars show progress.
function voiceEl(m, p) {
  const audio = new Audio(audioUrl(m.id + ':' + m.body.length, p.m, p.d));
  const N = 24;
  const bars = Array.from({ length: N }, (_, i) => el('i', { style: 'height:' + (8 + ((i * 37) % 20)) + 'px' }));
  const dur = el('span', { class: 'v-dur', text: fmtDur(p.s) });
  const btn = el('button', { class: 'v-play', type: 'button', 'aria-label': 'شغّل الرسالة الصوتية' }, [el('span', { class: 'tri', 'aria-hidden': 'true' })]);
  audio.addEventListener('timeupdate', () => {
    const f = audio.duration ? audio.currentTime / audio.duration : 0;
    bars.forEach((b, i) => b.classList.toggle('on', (i + 1) / N <= f));
    dur.textContent = fmtDur(audio.currentTime);
  });
  audio.addEventListener('play', () => btn.classList.add('playing'));
  audio.addEventListener('pause', () => btn.classList.remove('playing'));
  audio.addEventListener('ended', () => { btn.classList.remove('playing'); bars.forEach(b => b.classList.remove('on')); dur.textContent = fmtDur(p.s); });
  btn.addEventListener('click', e => {
    e.stopPropagation();
    if (curAudio && curAudio !== audio) curAudio.pause();
    if (audio.paused) { curAudio = audio; audio.play().catch(() => toast('الصوت مش شغال على الجهاز ده')); } else audio.pause();
  });
  return el('div', { class: 'voice' }, [btn, el('div', { class: 'v-bars', 'aria-hidden': 'true' }, bars), dur]);
}

function setCtx(m, p, mine) {
  S.ctx = { id: m.id, mine, kind: p.k };
  $('#ctxText').textContent = p.k === 't' ? (p.t || '').slice(0, 40) : p.k === 'p' ? 'صورة' : p.k === 'v' ? 'رسالة صوتية' : '';
  clearCtxActs();
  const palette = el('div', { class: 'palette' }, REACTIONS.map(r => el('button', { class: 'emo', type: 'button', text: r, 'aria-label': 'تفاعل', onclick: () => reactTo(m, r) })));
  const acts = el('div', { class: 'act-row' }, [
    mine && p.k === 't' ? el('button', { class: 'act', type: 'button', text: 'تعديل', onclick: () => editPrompt(m, p) }) : null,
    mine ? el('button', { class: 'act danger', type: 'button', text: 'امسح', onclick: () => deleteMsg(m) }) : null,
  ]);
  $('#ctxBar').insertBefore(el('div', { class: 'ctx-acts' }, [palette, acts]), $('#ctxX'));
  $('#ctxBar').classList.remove('hidden');
}
function clearCtxActs() { $$('#ctxBar .ctx-acts').forEach(n => n.remove()); }
function clearCtx() { S.ctx = null; clearCtxActs(); $('#ctxBar').classList.add('hidden'); }

async function reactTo(m, emoji) {
  const cur = (S.msgs.get(m.id) || m).rx || {};
  const next = { ...cur };
  if (next[S.me] === emoji) delete next[S.me]; else next[S.me] = emoji;
  try { await updateDoc(doc(db, 'msgs', m.id), { rx: next }); } catch (e) { toast(errText(e)); }
  clearCtx();
}
async function editPrompt(m, p) {
  S.editing = m.id;
  const input = $('#msgInput'); input.value = p.t || ''; input.focus();
  $('#sendBtn').setAttribute('aria-label', 'احفظ التعديل');
  clearCtx(); syncComposer();
}
function cancelEdit() {
  S.editing = null;
  $('#sendBtn').setAttribute('aria-label', 'إرسال');
  syncComposer();
}
async function deleteMsg(m) {
  clearCtx();
  try { await deleteDoc(doc(db, 'msgs', m.id)); } catch (e) { toast(errText(e)); }
}

// The send button shows when there is text (or an edit); the mic shows otherwise (CSS does the swap).
function syncComposer() {
  const has = !!$('#msgInput').value.trim();
  $('#sendBtn').classList.toggle('ready', has || !!S.editing);
}

async function sendPayload(peer, payload) {
  if (!S.priv) throw Object.assign(new Error('nokey'), { nokey: true });
  if (await isBlocked(peer)) { toast('مش هتقدر تبعت، في حظر بينكم'); return false; }
  const chatId = pairId(S.me, peer);
  const timer = S.timerValue || 0;
  const body = await seal(peer, payload);
  const preview = await seal(peer, payload.k === 't' ? { k: 't', t: (payload.t || '').slice(0, 60) } : { k: payload.k });
  const ts = Date.now();
  await addDoc(collection(db, 'msgs'), {
    chat: chatId, parts: [S.me, peer], from: S.me, to: peer, ts, body,
    exp: timer ? ts + timer * 1000 : 0, read: false, edited: false, rx: {},
  });
  await setDoc(doc(db, 'chats', chatId), {
    parts: [S.me, peer], lastTs: ts, lastFrom: S.me, lastBody: preview, lastKind: payload.k,
    unread: { [peer]: increment(1) },
  }, { merge: true });
  return true;
}

async function sendText() {
  const input = $('#msgInput'); const text = input.value.trim();
  if (!text || !S.chat) return;
  try {
    if (S.editing) {
      const body = await seal(S.chat, { k: 't', t: text });
      await updateDoc(doc(db, 'msgs', S.editing), { body, edited: true });
      cancelEdit();
    } else if (!(await sendPayload(S.chat, { k: 't', t: text }))) return;
    input.value = ''; syncComposer();
  } catch (e) { toast(e.nokey ? 'الطرف التاني لسه مفتحش وصلة' : errText(e)); }
}

async function sendPhoto(file) {
  if (!file || !S.chat) return;
  try {
    const d = await shrinkImage(file, CHAT_PHOTO_CHARS);
    if (!d) { toast('الصورة كبيرة، جرب صورة تانية'); return; }
    await sendPayload(S.chat, { k: 'p', m: 'image/jpeg', d });
  } catch (e) { toast(errText(e)); }
}

// Voice: mono opus at 16 kbps, stopped at 30 seconds, sent inside the message as encrypted base64.
async function startRec() {
  if (S.rec || !S.chat) return;
  if (!navigator.mediaDevices || !window.MediaRecorder) { toast('التسجيل مش مدعوم على الجهاز ده'); return; }
  let stream;
  try { stream = await navigator.mediaDevices.getUserMedia({ audio: true }); }
  catch (e) { toast('محتاجين إذنك للمايك'); return; }
  const type = ['audio/webm;codecs=opus', 'audio/webm', 'audio/mp4'].find(t => MediaRecorder.isTypeSupported(t)) || '';
  const rec = new MediaRecorder(stream, type ? { mimeType: type, audioBitsPerSecond: 16000 } : { audioBitsPerSecond: 16000 });
  const chunks = []; const started = Date.now(); const peer = S.chat;
  const st = { rec, cancel: false, tick: null, stop: null };
  S.rec = st;
  rec.ondataavailable = e => { if (e.data && e.data.size) chunks.push(e.data); };
  rec.onstop = async () => {
    stream.getTracks().forEach(t => t.stop());
    clearInterval(st.tick); clearTimeout(st.stop);
    S.rec = null; $('#recBar').classList.add('hidden');
    if (st.cancel) return;
    const sec = Math.round((Date.now() - started) / 1000);
    try {
      const blob = new Blob(chunks, { type: rec.mimeType || 'audio/webm' });
      const d = await blobToB64(blob);
      if (d.length > VOICE_CHARS) { toast('التسجيل طويل، خليه 30 ثانية أو أقل'); return; }
      await sendPayload(peer, { k: 'v', m: blob.type, d, s: sec });
    } catch (e) { toast(errText(e)); }
  };
  rec.start(1000);
  $('#recTime').textContent = '0:00';
  $('#recBar').classList.remove('hidden');
  st.tick = setInterval(() => { $('#recTime').textContent = fmtDur((Date.now() - started) / 1000); }, 250);
  st.stop = setTimeout(() => stopRec(false), VOICE_SEC * 1000);
}
function stopRec(cancel) {
  const st = S.rec; if (!st) return;
  st.cancel = !!cancel;
  if (st.rec.state !== 'inactive') st.rec.stop();
}

// Messages with a timer are hidden here once they expire. The sender's open browser also deletes them.
function sweepExpired() {
  const now = Date.now();
  let changed = false;
  for (const m of [...S.msgs.values()]) if (m.exp && m.exp < now) {
    S.msgs.delete(m.id); changed = true;
    if (m.from === S.me) deleteDoc(doc(db, 'msgs', m.id)).catch(() => {});
  }
  if (changed && S.chat) renderMessages(false);
}

function setTimerUi(v) {
  S.timerValue = v;
  $('#timerBtn').classList.toggle('on', v > 0);
  $$('#timerMenu button[data-sec]').forEach(b => b.setAttribute('aria-checked', String(Number(b.dataset.sec) === v)));
}
function toggleTimerMenu(open) {
  const menu = $('#timerMenu');
  const next = typeof open === 'boolean' ? open : menu.classList.contains('hidden');
  menu.classList.toggle('hidden', !next);
  $('#timerBtn').setAttribute('aria-expanded', String(next));
}
async function pickTimer(sec) {
  toggleTimerMenu(false);
  setTimerUi(sec);
  if (!S.chat) return;
  try {
    await setDoc(doc(db, 'chats', pairId(S.me, S.chat)), { parts: [S.me, S.chat], timer: sec }, { merge: true });
    toast(TIMER_TEXT[sec] || '');
  } catch (e) { toast(errText(e)); }
}

async function onFind() {
  const name = $('#findInput').value.trim().toLowerCase();
  const res = $('#findRes'); res.replaceChildren();
  if (!name) return;
  if (!checkUser(name)) { res.append(el('p', { class: 'muted', text: 'الاسم مش مظبوط' })); return; }
  if (name === S.me) { res.append(el('p', { class: 'muted', text: 'ده حسابك' })); return; }
  const u = await getUser(name);
  if (!u) { res.append(el('p', { class: 'muted', text: 'مفيش حد بالاسم ده' })); return; }
  res.append(el('button', { class: 'contact', type: 'button', onclick: () => { $('#findInput').value = ''; res.replaceChildren(); openChat(name); } }, [
    avatarEl(name, u, 'sm'), el('div', { class: 'cinfo' }, [el('b', { text: '@' + name })]),
  ]));
}

// ---------- Feed, posts, comments, stories ----------
async function loadFeed(first) {
  if (first) { S.feed = []; S.feedCursor = null; S.feedMore = true; }
  if (!S.feedMore) return;
  const q = S.feedCursor
    ? query(collection(db, 'posts'), orderBy('ts', 'desc'), startAfter(S.feedCursor), limit(15))
    : query(collection(db, 'posts'), orderBy('ts', 'desc'), limit(15));
  const snap = await getDocs(q);
  if (snap.docs.length < 15) S.feedMore = false;
  if (snap.docs.length) S.feedCursor = snap.docs[snap.docs.length - 1];
  for (const d of snap.docs) if (!S.feed.some(p => p.id === d.id)) S.feed.push({ id: d.id, ...d.data() });
  await prefetchUsers(S.feed.map(p => p.user));
  renderFeed();
}
function renderFeed() {
  const posts = S.feed.filter(p => canSee(p.user) && !S.blocks.has(p.user));
  $('#feed').replaceChildren(...posts.map(postCard));
  $('#feedEmpty').classList.toggle('hidden', S.feed.length > 0);
  $('#feedMore').classList.toggle('hidden', !S.feedMore);
}
function renderProfPosts() {
  const box = $('#profItems');
  const name = S.profileUser, st = S.profState || {};
  const u = S.users.get(name);
  const mine = name === S.me;
  if (!mine && st.blocked) { box.replaceChildren(el('p', { class: 'muted', text: 'انت حاظره. فكّ الحظر عشان تشوف بوستاته' })); return; }
  if (!mine && u && u.isPrivate && !st.followed) { box.replaceChildren(el('p', { class: 'muted', text: 'الحساب ده خاص. تابعه عشان تشوف بوستاته' })); return; }
  box.replaceChildren(...(S.profPosts.length ? S.profPosts.map(postCard) : [el('p', { class: 'muted', text: 'لسه مفيش منشورات' })]));
}
function redrawPosts() { renderFeed(); renderProfPosts(); }

function postCard(p) {
  const mine = p.user === S.me;
  const liked = (p.likes || []).includes(S.me);
  const n = (p.likes || []).length;
  return el('article', { class: 'card pop', 'data-id': p.id }, [
    el('header', { class: 'post-head' }, [
      avatarEl(p.user, S.users.get(p.user), 'sm'),
      el('div', { class: 'who' }, [
        el('button', { class: 'linkish', type: 'button', text: '@' + p.user, onclick: () => openProfile(p.user) }),
        el('small', { text: fmtTime(p.ts) }),
      ]),
    ]),
    p.body ? el('p', { class: 'post-body', text: p.body }) : null,
    p.photo ? el('img', { class: 'post-img', alt: 'صورة', src: jpegUrl(p.photo), loading: 'lazy' }) : null,
    el('div', { class: 'actions' }, [
      el('button', { class: 'act like-post' + (liked ? ' on' : ''), type: 'button', 'aria-pressed': String(liked), text: n + ' لايك', onclick: () => togglePostLike(p) }),
      el('button', { class: 'act', type: 'button', text: 'التعليقات', onclick: () => toggleComments(p) }),
      mine ? el('button', { class: 'act del', type: 'button', text: 'امسح', onclick: () => deletePost(p) }) : null,
    ]),
    S.open.has(p.id) ? commentsBox(p) : null,
  ]);
}
function patchPost(id, fn) {
  S.feed = S.feed.map(x => x.id === id ? fn(x) : x);
  S.profPosts = S.profPosts.map(x => x.id === id ? fn(x) : x);
  redrawPosts();
}
async function togglePostLike(p) {
  const liked = (p.likes || []).includes(S.me);
  try {
    await updateDoc(doc(db, 'posts', p.id), { likes: liked ? arrayRemove(S.me) : arrayUnion(S.me) });
    patchPost(p.id, x => ({ ...x, likes: liked ? (x.likes || []).filter(n => n !== S.me) : [...(x.likes || []), S.me] }));
    if (!liked && p.user !== S.me) notify(p.user, 'like', p.id);
  } catch (e) { toast(errText(e)); }
}
async function toggleComments(p) {
  if (S.open.has(p.id)) { S.open.delete(p.id); redrawPosts(); return; }
  S.open.add(p.id); redrawPosts();
  await loadComments(p.id);
}
async function loadComments(postId) {
  const snap = await getDocs(query(collection(db, 'posts', postId, 'comments'), orderBy('ts', 'asc'), limit(50)));
  const list = snap.docs.map(d => ({ id: d.id, ...d.data() }));
  S.comments.set(postId, list);
  await prefetchUsers(list.map(c => c.user));
  redrawPosts();
}
function commentsBox(p) {
  const list = (S.comments.get(p.id) || []).map(c => el('div', { class: 'cmt-row' }, [
    avatarEl(c.user, S.users.get(c.user), 'xs'),
    el('div', { class: 'cmt-body' }, [el('b', { text: '@' + c.user }), el('p', { text: c.body })]),
  ]));
  const input = el('input', { maxlength: '300', placeholder: 'اكتب تعليق', 'aria-label': 'اكتب تعليق' });
  const send = el('button', {
    class: 'mini', type: 'button', text: 'ابعت',
    onclick: async () => {
      const body = input.value.trim().slice(0, 300); if (!body) return;
      try {
        await addDoc(collection(db, 'posts', p.id, 'comments'), { user: S.me, body, ts: Date.now() });
        if (p.user !== S.me) notify(p.user, 'comment', p.id);
        input.value = '';
        await loadComments(p.id);
      } catch (e) { toast(errText(e)); }
    },
  });
  return el('div', { class: 'comments' }, [el('div', { class: 'cmt-list' }, list), el('div', { class: 'cmt-in' }, [input, send])]);
}
async function deletePost(p) {
  try {
    await deleteDoc(doc(db, 'posts', p.id));
    S.feed = S.feed.filter(x => x.id !== p.id); S.profPosts = S.profPosts.filter(x => x.id !== p.id);
    redrawPosts();
  } catch (e) { toast(errText(e)); }
}

async function publishPost() {
  const body = $('#postText').value.trim();
  const f = $('#postPhoto').files[0];
  if (!body && !f) { toast('اكتب حاجة أو ضيف صورة'); return; }
  $('#postGo').disabled = true;
  try {
    let photo = '';
    if (f) { photo = (await shrinkImage(f, POST_PHOTO_CHARS)) || ''; if (!photo) { toast('الصورة كبيرة، جرب صورة تانية'); return; } }
    await addDoc(collection(db, 'posts'), { user: S.me, kind: photo ? 'photo' : 'text', body: body.slice(0, 500), photo, ts: Date.now(), likes: [] });
    $('#postText').value = ''; $('#postPhoto').value = ''; $('#postPhotoName').textContent = '';
    toast('اتنشر');
    await loadFeed(true);
  } catch (e) { toast(errText(e)); }
  finally { $('#postGo').disabled = false; }
}

async function loadStories() {
  const snap = await getDocs(query(collection(db, 'stories'), where('exp', '>', Date.now())));
  const items = snap.docs.map(d => ({ id: d.id, ...d.data() })).sort((a, b) => a.ts - b.ts);
  await prefetchUsers(items.map(s => s.user));
  const groups = new Map();
  for (const s of items) {
    if (!canSee(s.user) || S.blocks.has(s.user)) continue;
    if (!groups.has(s.user)) groups.set(s.user, { user: s.user, items: [] });
    groups.get(s.user).items.push(s);
  }
  S.stories = [...groups.values()].sort((a, b) => (b.user === S.me) - (a.user === S.me));
  renderStories();
}
function renderStories() {
  const addInput = el('input', { type: 'file', accept: 'image/*', 'aria-label': 'قصة جديدة', onchange: e => addStory(e.target) });
  const add = el('label', { class: 'story add', title: 'قصة جديدة' }, [
    el('span', { class: 'ring' }, [el('span', { class: 'plus', 'aria-hidden': 'true', text: '+' })]),
    el('small', { text: 'قصتك' }),
    addInput,
  ]);
  $('#stories').replaceChildren(add, ...S.stories.map(g => el('button', { class: 'story', type: 'button', onclick: () => openStories(g) }, [
    el('span', { class: 'ring' }, [avatarEl(g.user, S.users.get(g.user), '')]),
    el('small', { text: g.user === S.me ? 'قصتك' : '@' + g.user }),
  ])));
}
async function addStory(input) {
  const f = input.files && input.files[0]; input.value = ''; if (!f) return;
  try {
    const photo = await shrinkImage(f, POST_PHOTO_CHARS);
    if (!photo) { toast('الصورة كبيرة، جرب صورة تانية'); return; }
    const ts = Date.now();
    await addDoc(collection(db, 'stories'), { user: S.me, photo, ts, exp: ts + DAY });
    toast('اتضافت القصة');
    await loadStories();
  } catch (e) { toast(errText(e)); }
}
function openStories(group) {
  S.storyGroup = group; S.storyIdx = 0;
  $('#storyView').classList.remove('hidden');
  showStory();
}
function showStory() {
  clearTimeout(S.storyTimer);
  const g = S.storyGroup;
  const item = g && g.items[S.storyIdx];
  if (!item) { closeStories(); return; }
  $('#storyImg').src = jpegUrl(item.photo);
  $('#storyMeta').textContent = '@' + g.user + ' · ' + fmtTime(item.ts);
  S.storyTimer = setTimeout(() => { S.storyIdx++; showStory(); }, 5000);
}
function closeStories() {
  clearTimeout(S.storyTimer); S.storyTimer = null;
  S.storyGroup = null;
  $('#storyView').classList.add('hidden');
}

// ---------- Profiles, follow, block, report, notifications ----------
const docExists = async ref => (await getDoc(ref)).exists();
async function openProfile(name) {
  S.profileUser = name;
  setPane('me');
  const mine = name === S.me;
  $('#profMine').classList.toggle('hidden', !mine);
  $('#profOther').classList.toggle('hidden', mine);
  const u = await getUser(name);
  $('#profName').textContent = '@' + name;
  if (!u) {
    $('#profMeta').textContent = 'الحساب ده مش موجود';
    $('#profAv').replaceChildren(document.createTextNode(name.charAt(0).toUpperCase()));
    $('#profCover').style.backgroundImage = '';
    S.profPosts = []; S.profState = {};
    $('#profItems').replaceChildren();
    return;
  }
  $('#profMeta').textContent = u.isPrivate ? 'حساب خاص' : 'حساب عام';
  $('#profAv').replaceChildren(u.avatar ? el('img', { alt: '', src: jpegUrl(u.avatar) }) : document.createTextNode(name.charAt(0).toUpperCase()));
  $('#profCover').style.backgroundImage = u.cover ? `url(${jpegUrl(u.cover)})` : '';
  if (!mine) {
    const [followed, requested, blocked] = await Promise.all([
      docExists(doc(db, 'follows', S.me + '__' + name)),
      docExists(doc(db, 'freq', S.me + '__' + name)),
      docExists(doc(db, 'blocks', S.me + '__' + name)),
    ]);
    if (S.profileUser !== name) return;
    S.profState = { followed, requested, blocked };
    $('#profFollow').textContent = followed ? 'الغي المتابعة' : requested ? 'الغي الطلب' : 'تابع';
    $('#profBlock').textContent = blocked ? 'فك الحظر' : 'احظره';
  } else {
    S.profState = {};
  }
  const locked = !mine && (S.profState.blocked || (u.isPrivate && !S.profState.followed));
  if (locked) S.profPosts = [];
  else {
    const snap = await getDocs(query(collection(db, 'posts'), where('user', '==', name)));
    if (S.profileUser !== name) return;
    S.profPosts = snap.docs.map(d => ({ id: d.id, ...d.data() })).sort((a, b) => b.ts - a.ts);
  }
  renderProfPosts();
}
async function followToggle() {
  const name = S.profileUser; const st = S.profState || {};
  const key = S.me + '__' + name;
  try {
    if (st.followed) await deleteDoc(doc(db, 'follows', key));
    else if (st.requested) await deleteDoc(doc(db, 'freq', key));
    else {
      const u = await getUser(name);
      if (u && u.isPrivate) { await setDoc(doc(db, 'freq', key), { requester: S.me, target: name, ts: Date.now() }); notify(name, 'follow_request', null); }
      else { await setDoc(doc(db, 'follows', key), { follower: S.me, followee: name, ts: Date.now() }); notify(name, 'follow', null); }
    }
    await openProfile(name);
  } catch (e) { toast(errText(e)); }
}
async function blockToggle() {
  const name = S.profileUser; const st = S.profState || {};
  const key = S.me + '__' + name;
  try {
    if (st.blocked) await deleteDoc(doc(db, 'blocks', key));
    else {
      await setDoc(doc(db, 'blocks', key), { by: S.me, of: name, ts: Date.now() });
      if (st.followed) await deleteDoc(doc(db, 'follows', key));
      if (st.requested) await deleteDoc(doc(db, 'freq', key));
    }
    await openProfile(name);
  } catch (e) { toast(errText(e)); }
}
async function reportUser() {
  const name = S.profileUser;
  const reason = window.prompt('اكتب سبب البلاغ');
  if (!reason || !reason.trim()) return;
  try { await addDoc(collection(db, 'reports'), { by: S.me, of: name, reason: reason.trim().slice(0, 300), ts: Date.now() }); toast('اتبعت البلاغ'); }
  catch (e) { toast(errText(e)); }
}
async function openChatWith() { if (S.profileUser) openChat(S.profileUser); }

function notify(to, kind, ref) {
  if (!to || to === S.me) return;
  addDoc(collection(db, 'notes'), { to, from: S.me, kind, ref: ref || '', ts: Date.now(), read: false }).catch(() => {});
}
function refreshBell() {
  const unread = S.notes.filter(n => !n.read).length;
  const dot = $('#bellDot');
  dot.textContent = String(unread);
  dot.classList.toggle('hidden', unread === 0);
}
async function openNoti() {
  await prefetchUsers(S.notes.map(n => n.from));
  const box = $('#notiList');
  box.replaceChildren(...(S.notes.length ? S.notes.map(n => el('div', { class: 'noti-item' + (n.read ? '' : ' new') }, [
    avatarEl(n.from, S.users.get(n.from), 'xs'),
    el('span', {}, [el('b', { text: '@' + n.from + ' ' }), el('span', { text: NOTI_TEXT[n.kind] || '' })]),
    el('small', { text: fmtTime(n.ts) }),
  ])) : [el('p', { class: 'muted', text: 'مفيش إشعارات لسه' })]));
  $('#notiSheet').classList.remove('hidden');
  S.notes.filter(n => !n.read).forEach(n => updateDoc(doc(db, 'notes', n.id), { read: true }).catch(() => {}));
}

async function loadRequests() {
  const box = $('#frList');
  const snap = await getDocs(query(collection(db, 'freq'), where('target', '==', S.me)));
  box.replaceChildren();
  if (!snap.docs.length) { box.append(el('p', { class: 'muted', text: 'مفيش طلبات متابعة' })); return; }
  for (const d of snap.docs) {
    const r = d.data();
    box.append(el('div', { class: 'fr-row' }, [
      el('span', { class: 'fr-name', text: '@' + r.requester }),
      el('button', { class: 'mini', type: 'button', text: 'قبول', onclick: () => decideRequest(r.requester, true) }),
      el('button', { class: 'mini ghost', type: 'button', text: 'رفض', onclick: () => decideRequest(r.requester, false) }),
    ]));
  }
}
async function decideRequest(requester, accept) {
  const key = requester + '__' + S.me;
  try {
    if (accept) {
      await setDoc(doc(db, 'follows', key), { follower: requester, followee: S.me, ts: Date.now() });
      notify(requester, 'follow_ok', null);
    }
    await deleteDoc(doc(db, 'freq', key));
    await loadRequests();
  } catch (e) { toast(errText(e)); }
}

// ---------- Account sheet ----------
function renderMe() {
  const user = auth && auth.currentUser;
  $('#acctName').textContent = S.me ? '@' + S.me : '';
  const real = user && user.email && !user.email.endsWith('@' + DOMAIN) ? user.email : '';
  $('#acctMail').textContent = real ? 'الجيميل المربوط: ' + real : 'مفيش جيميل مربوط';
  $('#linkBox').classList.toggle('hidden', !!real);
  $('#linkNote').textContent = '';
  const priv = !!((S.users.get(S.me) || {}).isPrivate);
  $('#privBtn').textContent = priv ? 'افتح الحساب' : 'اقفل الحساب';
  $('#privBtn').dataset.on = priv ? '1' : '0';
  $('#privNote').textContent = priv ? 'الحساب مقفول: بس اللي بيتابعك بيشوف بوستاتك' : 'الحساب مفتوح: أي حد بيشوف بوستاتك';
  loadRequests().catch(() => {});
}
async function togglePrivacy() {
  const next = !((S.users.get(S.me) || {}).isPrivate);
  try {
    await updateDoc(doc(db, 'users', S.me), { isPrivate: next });
    await refreshMe();
    renderMe();
  } catch (e) { toast(errText(e)); }
}
async function changePassword() {
  const oldP = $('#pwOld').value, newP = $('#pwNew').value; const note = $('#pwNote'); note.textContent = '';
  if (!checkPass(newP)) { note.textContent = 'الباسورد لازم 8 حروف على الأقل، فيه حرف ورقم'; return; }
  const user = auth.currentUser;
  try {
    await reauthenticateWithCredential(user, EmailAuthProvider.credential(user.email, oldP));
    const sec = await getDoc(doc(db, 'users', S.me, 'secret', 'key'));
    const wrapped = await rewrap(oldP, newP, sec.data().wrapped);
    await updatePassword(user, newP);
    await setDoc(doc(db, 'users', S.me, 'secret', 'key'), { wrapped });
    $('#pwOld').value = ''; $('#pwNew').value = '';
    toast('الباسورد اتغير');
  } catch (e) {
    const c = String((e && e.code) || '');
    note.textContent = c === 'auth/invalid-credential' || c === 'auth/wrong-password' ? 'الباسورد القديم غلط' : errText(e);
  }
}
async function linkEmail() {
  const mail = $('#linkMail').value.trim(); const note = $('#linkNote'); note.textContent = '';
  if (!mail.includes('@')) { note.textContent = 'اكتب جيميل مظبوط'; return; }
  try {
    await verifyBeforeUpdateEmail(auth.currentUser, mail);
    note.textContent = 'بعتنالك لينك على الجيميل. اضغط عليه عشان يتربط. بعد الربط ادخل بالجيميل مش باسم المستخدم';
  } catch (e) { note.textContent = errText(e); }
}
async function saveProfileImage(kind, input) {
  const f = input.files && input.files[0]; input.value = ''; if (!f) return;
  try {
    const d = await shrinkImage(f, kind === 'cover' ? COVER_CHARS : AVATAR_CHARS);
    if (!d) { toast('الصورة كبيرة، جرب صورة تانية'); return; }
    await updateDoc(doc(db, 'users', S.me), { [kind]: d });
    await refreshMe();
    await openProfile(S.me);
    toast('اتحفظت');
  } catch (e) { toast(errText(e)); }
}

// ---------- Theme, search tab, wiring ----------
function applyTheme(t) {
  document.documentElement.dataset.theme = t;
  $('#themeBtn').textContent = t === 'light' ? 'الوضع الغامق' : 'الوضع الفاتح';
}
function toggleTheme() {
  const t = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
  localStorage.setItem('wasla-theme', t); applyTheme(t);
}

function wire() {
  $('#tabLogin').addEventListener('click', () => setMode('login'));
  $('#tabSignup').addEventListener('click', () => setMode('signup'));
  $('#authForm').addEventListener('submit', submitAuth);
  $('#forgotBtn').addEventListener('click', () => $('#resetBox').classList.toggle('hidden'));
  $('#rGo1').addEventListener('click', resetStart);
  $('#rBack').addEventListener('click', () => $('#resetBox').classList.add('hidden'));
  $('#unlockForm').addEventListener('submit', submitUnlock);
  $('#unlockOut').addEventListener('click', logoutNow);
  $$('[data-tab]').forEach(b => b.addEventListener('click', () => showTab(b.dataset.tab)));
  $('#newPostBtn').addEventListener('click', () => { showTab('feed'); $('#postText').focus(); });
  $('#searchTab').addEventListener('click', () => { showTab('chat'); $('#findInput').focus(); });
  $('#acctBtn').addEventListener('click', () => { renderMe(); $('#sheet').classList.remove('hidden'); });
  $('#sheetClose').addEventListener('click', () => $('#sheet').classList.add('hidden'));
  $('#bellBtn').addEventListener('click', openNoti);
  $('#notiClose').addEventListener('click', () => $('#notiSheet').classList.add('hidden'));
  $('#storyClose').addEventListener('click', closeStories);
  $('#storyView').addEventListener('click', e => { if (e.target.id === 'storyView') closeStories(); });
  $('#findInput').addEventListener('input', () => { clearTimeout(S.findTimer); S.findTimer = setTimeout(onFind, 350); });
  $('#backBtn').addEventListener('click', closeChat);
  $('#timerBtn').addEventListener('click', () => toggleTimerMenu());
  $$('#timerMenu button[data-sec]').forEach(b => b.addEventListener('click', () => pickTimer(Number(b.dataset.sec))));
  $('#sendBtn').addEventListener('click', sendText);
  $('#msgInput').addEventListener('input', syncComposer);
  $('#msgInput').addEventListener('keydown', e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendText(); } });
  $('#photoBtn').addEventListener('click', () => $('#chatPhoto').click());
  $('#chatPhoto').addEventListener('change', e => { const f = e.target.files[0]; e.target.value = ''; sendPhoto(f); });
  $('#micBtn').addEventListener('click', startRec);
  $('#recCancel').addEventListener('click', () => stopRec(true));
  $('#recSend').addEventListener('click', () => stopRec(false));
  $('#ctxX').addEventListener('click', clearCtx);
  $('#postPhoto').addEventListener('change', e => { $('#postPhotoName').textContent = e.target.files[0] ? e.target.files[0].name : ''; });
  $('#postGo').addEventListener('click', publishPost);
  $('#feedMore').addEventListener('click', () => loadFeed(false));
  $('#profFollow').addEventListener('click', followToggle);
  $('#profBlock').addEventListener('click', blockToggle);
  $('#profReport').addEventListener('click', reportUser);
  $('#profChat').addEventListener('click', openChatWith);
  $('#profAdd').addEventListener('click', openChatWith);
  $('#avatarFile').addEventListener('change', e => saveProfileImage('avatar', e.target));
  $('#coverFile').addEventListener('change', e => saveProfileImage('cover', e.target));
  $('#linkGo1').addEventListener('click', linkEmail);
  $('#privBtn').addEventListener('click', togglePrivacy);
  $('#pwGo').addEventListener('click', changePassword);
  $('#themeBtn').addEventListener('click', toggleTheme);
  $('#logoutBtn').addEventListener('click', logoutNow);
  window.addEventListener('offline', () => { $('#conn').textContent = 'مفيش اتصال بالإنترنت'; $('#conn').classList.add('show'); });
  window.addEventListener('online', () => $('#conn').classList.remove('show'));
}

function configured() {
  const c = firebaseConfig || {};
  return !!c.apiKey && !String(c.apiKey).startsWith('PUT_') && !!c.projectId && !String(c.projectId).startsWith('PUT_');
}

function boot() {
  applyTheme(localStorage.getItem('wasla-theme') || 'dark');
  wire();
  if (!configured()) {
    showAuth();
    $('#aErr').textContent = 'لسه متظبطش الاتصال بفايربيز. اتبع الخطوات في README';
    return;
  }
  const app = initializeApp(firebaseConfig);
  auth = getAuth(app);
  db = getFirestore(app);
  onAuthStateChanged(auth, async user => {
    if (S.authing) return;
    if (!user) { stopListeners(); S.me = null; showAuth(); return; }
    try {
      await afterSignIn(user, null);
      if (!S.priv) {
        $('#unlockTitle').textContent = 'افتح الشات على الجهاز ده';
        $('#unlockHint').textContent = 'اكتب الباسورد عشان المفاتيح تتفتح على الجهاز ده. لو الباسورد اتغير من لينك الجيميل، اخرج وادخل بالباسورد الجديد';
        showOnly('unlock');
        return;
      }
      enterApp();
    } catch (e) { showAuth(); $('#aErr').textContent = errText(e); }
  });
}

boot();
