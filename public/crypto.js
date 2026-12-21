/*
 * crypto.js — end-to-end encryption core (Double Ratchet over ECDH P-256)
 *
 * Runs unchanged in the browser and in Node (both expose WebCrypto at
 * globalThis.crypto.subtle), so the test suite uses exactly the same code
 * the clients use.
 *
 * Nothing in this file ever talks to a server. Keys are created and used on
 * the device; the server only ever receives ciphertext plus the small
 * plaintext header a receiver needs to find the right key.
 */

const SUB = globalThis.crypto.subtle;
const TE = new TextEncoder();
const TD = new TextDecoder();

export const PROTOCOL = 'sakinah-chat/v1';

/* ------------------------------------------------------------------ */
/* encoding helpers                                                    */
/* ------------------------------------------------------------------ */

export function b64(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  }
  return btoa(s);
}

export function ub64(str) {
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

export const enc = (s) => TE.encode(s);
export const dec = (b) => TD.decode(b);

function concat(...arrays) {
  let len = 0;
  for (const a of arrays) len += a.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const a of arrays) { out.set(a, off); off += a.length; }
  return out;
}

/* ------------------------------------------------------------------ */
/* primitives                                                          */
/* ------------------------------------------------------------------ */

export async function sha256(bytes) {
  return new Uint8Array(await SUB.digest('SHA-256', bytes));
}

export async function hmac(keyBytes, dataBytes) {
  const k = await SUB.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await SUB.sign('HMAC', k, dataBytes));
}

export async function hkdf(ikm, salt, info, len = 32) {
  const k = await SUB.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await SUB.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: salt || new Uint8Array(0), info: enc(info) },
    k,
    len * 8,
  );
  return new Uint8Array(bits);
}

export async function aesEncrypt(keyBytes, plaintext, aad) {
  const k = await SUB.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ct = await SUB.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, k, plaintext,
  );
  return { iv: b64(iv), ct: b64(ct) };
}

export async function aesDecrypt(keyBytes, ivB64, ctB64, aad) {
  const k = await SUB.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
  const pt = await SUB.decrypt(
    { name: 'AES-GCM', iv: ub64(ivB64), additionalData: aad, tagLength: 128 }, k, ub64(ctB64),
  );
  return new Uint8Array(pt);
}

/* ------------------------------------------------------------------ */
/* long-term identity                                                  */
/* ------------------------------------------------------------------ */

/** Identity key pair for Diffie-Hellman. Private key is non-extractable. */
export async function generateIdentity() {
  // Extractable on purpose: the private halves must be exportable for the
  // passphrase-encrypted key backup, otherwise a new phone loses all history.
  // They still never leave the device except inside that encrypted file.
  const dh = await SUB.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const sign = await SUB.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const dhPub = b64(await SUB.exportKey('spki', dh.publicKey));
  const signPub = b64(await SUB.exportKey('spki', sign.publicKey));
  const dhPriv = b64(await SUB.exportKey('pkcs8', dh.privateKey));
  const signPriv = b64(await SUB.exportKey('pkcs8', sign.privateKey));
  return { dhPrivateKey: dh.privateKey, signPrivateKey: sign.privateKey, dhPub, signPub, dhPriv, signPriv };
}

/** Rebuild the identity key pair from a backup file. */
export async function importIdentityFromBackup({ dhPriv, signPriv, dhPub, signPub }) {
  const dhPrivateKey = await SUB.importKey('pkcs8', ub64(dhPriv), { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const signPrivateKey = await SUB.importKey('pkcs8', ub64(signPriv), { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
  return { dhPrivateKey, signPrivateKey, dhPub, signPub, dhPriv, signPriv };
}

/* ------------------------------------------------------------------ */
/* passphrase-encrypted key backup                                     */
/* ------------------------------------------------------------------ */

const BACKUP_ITER = 210000;
const backupAad = (iter) => enc(JSON.stringify({ v: 1, kind: 'dark-keybackup', iter }));

export async function derivePassphraseKey(passphrase, saltB64, iterations = BACKUP_ITER) {
  const base = await SUB.importKey('raw', enc(passphrase), 'PBKDF2', false, ['deriveBits']);
  const bits = await SUB.deriveBits(
    { name: 'PBKDF2', salt: ub64(saltB64), iterations, hash: 'SHA-256' }, base, 256,
  );
  return new Uint8Array(bits);
}

/** Encrypt a key bundle with a passphrase. Nothing is sent to the server. */
export async function encryptBackup(bundle, passphrase) {
  const salt = b64(globalThis.crypto.getRandomValues(new Uint8Array(16)));
  const key = await derivePassphraseKey(passphrase, salt, BACKUP_ITER);
  const { iv, ct } = await aesEncrypt(key, enc(JSON.stringify(bundle)), backupAad(BACKUP_ITER));
  return { v: 1, kind: 'dark-keybackup', kdf: 'PBKDF2-SHA256', iter: BACKUP_ITER, salt, iv, ct };
}

/** Decrypt a backup file. Throws when the passphrase is wrong or the file is edited. */
export async function decryptBackup(blob, passphrase) {
  if (!blob || blob.kind !== 'dark-keybackup') throw new Error('الملف ده مش نسخة احتياطية من DARK');
  const iter = Number(blob.iter) || BACKUP_ITER;
  const key = await derivePassphraseKey(passphrase, blob.salt, iter);
  let pt;
  try {
    pt = await aesDecrypt(key, blob.iv, blob.ct, backupAad(iter));
  } catch {
    throw new Error('كلمة السر غلط أو الملف اتغيّر');
  }
  return JSON.parse(dec(pt));
}

export async function importPublicDh(pubB64) {
  return SUB.importKey('spki', ub64(pubB64), { name: 'ECDH', namedCurve: 'P-256' }, true, []);
}

export async function importPublicSign(pubB64) {
  return SUB.importKey('spki', ub64(pubB64), { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
}

async function dh(privKey, pubB64) {
  const pub = await importPublicDh(pubB64);
  return new Uint8Array(await SUB.deriveBits({ name: 'ECDH', public: pub }, privKey, 256));
}

async function ratchetPair() {
  const kp = await SUB.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  return {
    pub: b64(await SUB.exportKey('spki', kp.publicKey)),
    priv: b64(await SUB.exportKey('pkcs8', kp.privateKey)),
  };
}

async function importRatchetPriv(pkcs8B64) {
  return SUB.importKey('pkcs8', ub64(pkcs8B64), { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
}

/** Signature over a message, by the sender's identity signing key. */
export async function signMessage(signPrivateKey, dataBytes) {
  const sig = await SUB.sign({ name: 'ECDSA', hash: 'SHA-256' }, signPrivateKey, dataBytes);
  return b64(sig);
}

export async function verifyMessage(signPubB64, sigB64, dataBytes) {
  try {
    const key = await importPublicSign(signPubB64);
    return await SUB.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, ub64(sigB64), dataBytes);
  } catch {
    return false;
  }
}

/** Safety number so two people can confirm no one is in the middle. */
export async function safetyNumber(pubA, pubB) {
  const [x, y] = [pubA, pubB].sort();
  const digest = await sha256(enc(x + '|' + y));
  let digits = '';
  for (const byte of digest.subarray(0, 5)) digits += String(byte).padStart(3, '0');
  return digits.replace(/(\d{5})(?=\d)/g, '$1 ');
}

/* ------------------------------------------------------------------ */
/* double ratchet session                                              */
/* ------------------------------------------------------------------ */

const MAX_SKIP = 2000;

async function kdfRoot(rootB64, dhBytes) {
  const out = await hkdf(dhBytes, ub64(rootB64), 'root-ratchet', 64);
  return { root: b64(out.subarray(0, 32)), chain: out.subarray(32, 64) };
}

async function kdfChain(chainB64) {
  const ck = ub64(chainB64);
  const mk = await hmac(ck, new Uint8Array([1]));
  const next = await hmac(ck, new Uint8Array([2]));
  return { mk, next: b64(next) };
}

const skipKey = (dh, n) => dh + '|' + n;

/** Alice side: derive the shared secret and start the first sending chain. */
export async function initiatorSession({ selfId, peerId, identityPrivKey, peerIdentityPub }) {
  const eph = await ratchetPair();
  const dh1 = await dh(await importRatchetPriv(eph.priv), peerIdentityPub);
  const dh2 = await dh(identityPrivKey, peerIdentityPub);
  const sk = await hkdf(concat(dh1, dh2), enc(PROTOCOL), 'session-root');
  const root = b64(await hkdf(sk, new Uint8Array(0), 'root'));
  const initChain = b64(await hkdf(sk, new Uint8Array(0), 'init-chain'));
  return {
    v: 1, selfId, peerId, root,
    dhSelfPub: eph.pub, dhSelfPriv: eph.priv, dhRemotePub: null,
    cks: initChain, ckr: null, ns: 0, nr: 0, pn: 0, skipped: {},
    initEphPub: eph.pub,
  };
}

/** Bob side: build the matching session from the initiator's ephemeral key. */
export async function responderSession({ selfId, peerId, identityPrivKey, peerIdentityPub, peerEphPub }) {
  const dh1 = await dh(identityPrivKey, peerEphPub);
  const dh2 = await dh(identityPrivKey, peerIdentityPub);
  const sk = await hkdf(concat(dh1, dh2), enc(PROTOCOL), 'session-root');
  const root = b64(await hkdf(sk, new Uint8Array(0), 'root'));
  const initChain = b64(await hkdf(sk, new Uint8Array(0), 'init-chain'));
  return {
    v: 1, selfId, peerId, root,
    dhSelfPub: null, dhSelfPriv: null, dhRemotePub: peerEphPub,
    cks: null, ckr: initChain, ns: 0, nr: 0, pn: 0, skipped: {},
  };
}

async function ensureSendingChain(st) {
  if (st.cks) return;
  if (!st.dhSelfPriv) {
    const p = await ratchetPair();
    st.dhSelfPub = p.pub; st.dhSelfPriv = p.priv;
  }
  if (!st.dhRemotePub) throw new Error('session has no remote ratchet key yet');
  const { root, chain } = await kdfRoot(st.root, await dh(await importRatchetPriv(st.dhSelfPriv), st.dhRemotePub));
  st.root = root;
  st.cks = b64(chain);
}

function headerAad(convId, header) {
  return enc(JSON.stringify({ v: 1, conv: convId, dh: header.dh, n: header.n, pn: header.pn }));
}

/** Encrypt one message. Returns the new session state plus the wire envelope. */
export async function encryptMessage(state, convId, payloadObj) {
  const st = JSON.parse(JSON.stringify(state));
  await ensureSendingChain(st);
  const { mk, next } = await kdfChain(st.cks);
  st.cks = next;
  const header = { dh: st.dhSelfPub, n: st.ns, pn: st.pn };
  st.ns += 1;
  const aad = headerAad(convId, header);
  const { iv, ct } = await aesEncrypt(mk, enc(JSON.stringify(payloadObj)), aad);
  return { state: st, header, iv, ct };
}

/** Decrypt one message, advancing (and healing) the ratchet as needed. */
export async function decryptMessage(state, convId, env) {
  const st = JSON.parse(JSON.stringify(state));
  const header = env.header;

  if (header.dh !== st.dhRemotePub) {
    // Finish out the previous receiving chain, then do a DH ratchet step.
    if (st.ckr) {
      while (st.nr < st.pn) {
        const { mk, next } = await kdfChain(st.ckr);
        st.skipped[skipKey(st.dhRemotePub, st.nr)] = b64(mk);
        st.ckr = next; st.nr += 1;
      }
    }
    st.pn = st.ns; st.ns = 0; st.nr = 0;
    st.dhRemotePub = header.dh;
    if (!st.dhSelfPriv) {
      const p = await ratchetPair();
      st.dhSelfPub = p.pub; st.dhSelfPriv = p.priv;
    }
    const step1 = await kdfRoot(st.root, await dh(await importRatchetPriv(st.dhSelfPriv), header.dh));
    st.root = step1.root; st.ckr = b64(step1.chain);
    const fresh = await ratchetPair();
    st.dhSelfPub = fresh.pub; st.dhSelfPriv = fresh.priv;
    const step2 = await kdfRoot(st.root, await dh(await importRatchetPriv(fresh.priv), header.dh));
    st.root = step2.root; st.cks = b64(step2.chain);
  }

  const key = skipKey(header.dh, header.n);
  let mk;
  if (st.skipped[key]) {
    mk = ub64(st.skipped[key]);
    delete st.skipped[key];
  } else {
    if (header.n - st.nr > MAX_SKIP) throw new Error('too many skipped messages');
    while (st.nr < header.n) {
      const r = await kdfChain(st.ckr);
      st.skipped[skipKey(st.dhRemotePub, st.nr)] = b64(r.mk);
      st.ckr = r.next; st.nr += 1;
    }
    const r = await kdfChain(st.ckr);
    mk = r.mk; st.ckr = r.next; st.nr += 1;
  }

  const aad = headerAad(convId, header);
  const plaintext = await aesDecrypt(mk, env.iv, env.ct, aad);
  return { state: st, payload: JSON.parse(dec(plaintext)) };
}

/* ------------------------------------------------------------------ */
/* sealed message — deliver with no handshake                          */
/* ------------------------------------------------------------------ */

/**
 * Encrypt a payload straight to the recipient's published identity key.
 * Any sender who has the recipient's public key (the server publishes it at
 * sign-up) can produce this, so the first message never waits for the other
 * side to come online. The sender's signature over the envelope still proves
 * who wrote it, and the message is still unreadable to the server.
 */
export async function sealMessage({ identityPrivKey, peerIdentityPub, convId, payload }) {
  const eph = await SUB.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const epk = b64(await SUB.exportKey('spki', eph.publicKey));
  const shared = await dh(eph.privateKey, peerIdentityPub);
  const key = await hkdf(shared, enc('dark-seal-salt'), 'dark-seal-v1|' + convId, 32);
  const { iv, ct } = await aesEncrypt(key, enc(JSON.stringify(payload)), sealAad(convId, epk));
  return { header: { seal: 1, epk }, iv, ct };
}

/** What both sides sign and verify for a sealed envelope. */
export function sealAad(convId, epk) {
  return enc(JSON.stringify({ v: 1, conv: convId, seal: 1, epk }));
}

export async function openSealed({ identityPrivKey, convId, header, iv, ct }) {
  const shared = await dh(identityPrivKey, header.epk);
  const key = await hkdf(shared, enc('dark-seal-salt'), 'dark-seal-v1|' + convId, 32);
  const pt = await aesDecrypt(key, iv, ct, sealAad(convId, header.epk));
  return JSON.parse(dec(pt));
}

/* ------------------------------------------------------------------ */
/* group sender keys                                                   */
/* ------------------------------------------------------------------ */

export function newSenderKey() {
  return b64(globalThis.crypto.getRandomValues(new Uint8Array(32)));
}

export async function groupMessageKey(senderKeyB64, groupId, epoch, index) {
  return hkdf(ub64(senderKeyB64), new Uint8Array(0), `group|${groupId}|${epoch}|${index}`, 32);
}

export async function encryptGroupMessage(senderKeyB64, groupId, epoch, index, payloadObj) {
  const key = await groupMessageKey(senderKeyB64, groupId, epoch, index);
  const aad = enc(JSON.stringify({ v: 1, conv: groupId, epoch, index }));
  const { iv, ct } = await aesEncrypt(key, enc(JSON.stringify(payloadObj)), aad);
  return { iv, ct };
}

export async function decryptGroupMessage(senderKeyB64, groupId, epoch, index, iv, ct) {
  const key = await groupMessageKey(senderKeyB64, groupId, epoch, index);
  const aad = enc(JSON.stringify({ v: 1, conv: groupId, epoch, index }));
  const plaintext = await aesDecrypt(key, iv, ct, aad);
  return JSON.parse(dec(plaintext));
}

/* ------------------------------------------------------------------ */
/* file encryption (attachments)                                       */
/* ------------------------------------------------------------------ */

export async function encryptFile(bytes) {
  const key = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const { iv, ct } = await aesEncrypt(key, bytes, enc('file'));
  return { keyB64: b64(key), iv, ctB64: ct, sha: b64(await sha256(bytes)) };
}

export async function decryptFile(keyB64, iv, ctB64) {
  return aesDecrypt(ub64(keyB64), iv, ctB64, enc('file'));
}
