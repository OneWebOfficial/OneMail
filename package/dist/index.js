import { x25519 } from "@noble/curves/ed25519";
import { xchacha20poly1305 } from "@noble/ciphers/chacha";
import { hkdf } from "@noble/hashes/hkdf";
import { hmac } from "@noble/hashes/hmac";
import { sha256 } from "@noble/hashes/sha2";
import { randomBytes } from "@noble/hashes/utils";
import { ml_kem768 } from "@noble/post-quantum/ml-kem";
import { scryptAsync } from "@noble/hashes/scrypt";
import { createHash, randomBytes as randomBytes$1 } from "node:crypto";
import { chmodSync, closeSync, constants, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, readdirSync, readlinkSync, renameSync, statSync, unlinkSync, writeSync } from "node:fs";
import { hostname } from "node:os";
import { join } from "node:path";
import { keccak_256 } from "@noble/hashes/sha3";
// src/errors.ts
var OmailError = class extends Error {
	code;
	constructor(code, message) {
		super(message);
		this.name = "OmailError";
		this.code = code;
	}
};
// ../../web/src/lib/mail/errors.ts
var MailError = class extends Error {
	code;
	constructor(code, message) {
		super(message);
		this.name = "MailError";
		this.code = code;
	}
};
var KEM_PUBLIC_LEN = 1184;
var KEM_SECRET_LEN = 2400;
var KEM_CT_LEN = 1088;
var systemRng = (length) => randomBytes(length);
var encoder = new TextEncoder();
function utf8(text) {
	return encoder.encode(text);
}
function concat(...parts) {
	let total = 0;
	for (const p of parts) total += p.length;
	const out = new Uint8Array(total);
	let at = 0;
	for (const p of parts) {
		out.set(p, at);
		at += p.length;
	}
	return out;
}
function u32(value) {
	if (!Number.isInteger(value) || value < 0 || value > 4294967295) throw new MailError("bad-input", "not a uint32");
	const out = /* @__PURE__ */ new Uint8Array(4);
	new DataView(out.buffer).setUint32(0, value, false);
	return out;
}
function readU32(bytes, at) {
	if (at < 0 || at + 4 > bytes.length) throw new MailError("bad-format", "truncated");
	return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(at, false);
}
/** Constant-time comparison (length is not secret). */
function equal(a, b) {
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
	return diff === 0;
}
function toHex(bytes) {
	let out = "";
	for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
	return out;
}
function fromHex(hex) {
	const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
	if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) throw new MailError("bad-input", "not hex");
	const out = new Uint8Array(clean.length / 2);
	for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
	return out;
}
function requireLen(bytes, length, what) {
	if (!(bytes instanceof Uint8Array) || bytes.length !== length) throw new MailError("bad-input", `${what} must be ${length} bytes`);
	return bytes;
}
function generateKeyPair(rng) {
	const privateKey = requireLen(rng(32), 32, "random private key");
	return {
		privateKey,
		publicKey: x25519.getPublicKey(privateKey)
	};
}
/**
* X25519 shared secret. Throws on a public key that yields the all-zero output (a low-order
* point), so a peer cannot force a known secret.
*/
function dh(privateKey, publicKey) {
	requireLen(privateKey, 32, "private key");
	requireLen(publicKey, 32, "public key");
	let out;
	try {
		out = x25519.getSharedSecret(privateKey, publicKey);
	} catch {
		throw new MailError("bad-input", "invalid X25519 public key");
	}
	if (equal(out, /* @__PURE__ */ new Uint8Array(32))) throw new MailError("bad-input", "invalid X25519 public key");
	return out;
}
function kemGenerate(rng) {
	const seed = requireLen(rng(64), 64, "random KEM seed");
	const { publicKey, secretKey } = ml_kem768.keygen(seed);
	return {
		publicKey,
		secretKey
	};
}
function kemEncapsulate(publicKey, rng) {
	requireLen(publicKey, KEM_PUBLIC_LEN, "KEM public key");
	try {
		return ml_kem768.encapsulate(publicKey, requireLen(rng(32), 32, "random KEM message"));
	} catch (e) {
		if (e instanceof MailError) throw e;
		throw new MailError("bad-input", "invalid KEM public key");
	}
}
/** Never fails on a wrong ciphertext: ML-KEM then returns an unrelated secret. */
function kemDecapsulate(cipherText, secretKey) {
	requireLen(cipherText, KEM_CT_LEN, "KEM ciphertext");
	requireLen(secretKey, KEM_SECRET_LEN, "KEM secret key");
	return ml_kem768.decapsulate(cipherText, secretKey);
}
function hkdf$1(ikm, salt, info, length) {
	return hkdf(sha256, ikm, salt, info, length);
}
function hmac$1(key, message) {
	return hmac(sha256, key, message);
}
function hash(message) {
	return sha256(message);
}
function seal(key, nonce, plaintext, aad) {
	requireLen(key, 32, "AEAD key");
	requireLen(nonce, 24, "AEAD nonce");
	return xchacha20poly1305(key, nonce, aad).encrypt(plaintext);
}
/** Returns null when the key, nonce, data or ciphertext does not match. */
function open(key, nonce, ciphertext, aad) {
	requireLen(key, 32, "AEAD key");
	requireLen(nonce, 24, "AEAD nonce");
	if (ciphertext.length < 16) return null;
	try {
		return xchacha20poly1305(key, nonce, aad).decrypt(ciphertext);
	} catch {
		return null;
	}
}
// ../../web/src/lib/mail/padding.ts
/**
* ONS Mail protocol, padding. Plaintext is framed as `uint32 length || content || zeros` and
* padded to a fixed bucket, so the ciphertext length reveals only the bucket.
*/
var PAD_BUCKETS = [
	256,
	512,
	1024,
	2048,
	4096
];
var LEN_PREFIX = 4;
/** Largest content, in bytes, one message can carry. */
var MAX_CONTENT = PAD_BUCKETS[PAD_BUCKETS.length - 1] - LEN_PREFIX;
function pad(content) {
	if (content.length > MAX_CONTENT) throw new MailError("too-large", `message is ${content.length} bytes, the limit is ${MAX_CONTENT}`);
	const needed = content.length + LEN_PREFIX;
	const bucket = PAD_BUCKETS.find((b) => b >= needed);
	const out = new Uint8Array(bucket);
	out.set(u32(content.length), 0);
	out.set(content, LEN_PREFIX);
	return out;
}
function unpad(padded) {
	if (!PAD_BUCKETS.includes(padded.length)) throw new MailError("bad-format", "padded length is not a bucket");
	const length = readU32(padded, 0);
	if (length > padded.length - LEN_PREFIX) throw new MailError("bad-format", "bad padding length");
	for (let i = LEN_PREFIX + length; i < padded.length; i++) if (padded[i] !== 0) throw new MailError("bad-format", "bad padding bytes");
	return padded.slice(LEN_PREFIX, LEN_PREFIX + length);
}
var HEADER_PLAIN_LEN = 40;
var HEADER_CT_LEN = HEADER_PLAIN_LEN + 16;
/** Bytes a ratchet message adds around the padded plaintext. */
var RATCHET_OVERHEAD = 24 + HEADER_CT_LEN + 24 + 16;
var INFO_RATCHET = utf8("ONS-Mail-v1 ratchet");
var INFO_MESSAGE = utf8("ONS-Mail-v1 message");
var LABEL_HEADER_KEY = utf8("ONS-Mail-v1 header key");
var LABEL_TAG_KEY = utf8("ONS-Mail-v1 tag key");
var AAD_HEADER = utf8("ONS-Mail-v1 header");
var ZERO_SALT$1 = /* @__PURE__ */ new Uint8Array(32);
function kdfRoot(rk, dhOut) {
	const okm = hkdf$1(dhOut, rk, INFO_RATCHET, 96);
	return {
		rk: okm.slice(0, 32),
		ck: okm.slice(32, 64),
		nhk: okm.slice(64, 96)
	};
}
function kdfChain(ck) {
	return {
		mk: hmac$1(ck, Uint8Array.of(1)),
		ck: hmac$1(ck, Uint8Array.of(2))
	};
}
function bodyKey(mk) {
	return hkdf$1(mk, ZERO_SALT$1, INFO_MESSAGE, 32);
}
function headerCipherKey(hk) {
	return hmac$1(hk, LABEL_HEADER_KEY);
}
/** The public tag of message number `n` in the chain with header key `hk`. */
function tagFor(hk, n) {
	return hmac$1(hmac$1(hk, LABEL_TAG_KEY), u32(n));
}
/** State of the party that starts the thread. `peerRatchetKey` is the peer's signed prekey. */
function initInitiator(sk, sharedHka, sharedNhkb, peerRatchetKey, rng) {
	requireLen(sk, 32, "shared secret");
	const dhs = generateKeyPair(rng);
	const root = kdfRoot(sk, dh(dhs.privateKey, peerRatchetKey));
	return {
		dhs,
		dhr: peerRatchetKey.slice(),
		rk: root.rk,
		cks: root.ck,
		ckr: null,
		ns: 0,
		nr: 0,
		pn: 0,
		hks: sharedHka.slice(),
		hkr: null,
		nhks: root.nhk,
		nhkr: sharedNhkb.slice(),
		skipped: []
	};
}
/** State of the party that receives the first message. `ownPrekey` is its signed prekey pair. */
function initResponder(sk, sharedHka, sharedNhkb, ownPrekey) {
	requireLen(sk, 32, "shared secret");
	return {
		dhs: {
			privateKey: ownPrekey.privateKey.slice(),
			publicKey: ownPrekey.publicKey.slice()
		},
		dhr: null,
		rk: sk.slice(),
		cks: null,
		ckr: null,
		ns: 0,
		nr: 0,
		pn: 0,
		hks: null,
		hkr: null,
		nhks: sharedNhkb.slice(),
		nhkr: sharedHka.slice(),
		skipped: []
	};
}
function copy(state) {
	return {
		...state,
		skipped: state.skipped.slice()
	};
}
/** True once the state can encrypt (a responder can only after its first received message). */
function canSend(state) {
	return state.cks !== null && state.hks !== null;
}
function ratchetEncrypt(state, plaintext, ad, rng) {
	if (state.cks === null || state.hks === null) throw new MailError("no-session", "this side cannot send before it has received a message");
	if (state.ns >= 4294967295) throw new MailError("bad-input", "sending chain exhausted");
	const next = copy(state);
	const chain = kdfChain(state.cks);
	next.cks = chain.ck;
	const n = state.ns;
	next.ns = n + 1;
	const header = concat(state.dhs.publicKey, u32(state.pn), u32(n));
	const headerNonce = requireLen(rng(24), 24, "random nonce");
	const headerCt = seal(headerCipherKey(state.hks), headerNonce, header, AAD_HEADER);
	const bodyNonce = requireLen(rng(24), 24, "random nonce");
	return {
		state: next,
		message: {
			headerNonce,
			headerCt,
			bodyNonce,
			bodyCt: seal(bodyKey(chain.mk), bodyNonce, plaintext, concat(ad, headerNonce, headerCt))
		},
		n,
		tag: tagFor(state.hks, n)
	};
}
function openHeader(hk, message) {
	const plain = open(headerCipherKey(hk), message.headerNonce, message.headerCt, AAD_HEADER);
	if (plain === null || plain.length !== HEADER_PLAIN_LEN) return null;
	return {
		dhPub: plain.slice(0, 32),
		pn: readU32(plain, 32),
		n: readU32(plain, 36)
	};
}
function openBody(mk, message, ad) {
	const plain = open(bodyKey(mk), message.bodyNonce, message.bodyCt, concat(ad, message.headerNonce, message.headerCt));
	if (plain === null) throw new MailError("decrypt-failed", "message does not decrypt");
	return plain;
}
/** Advances the receiving chain to `until`, keeping the keys of the messages passed over. */
function skipTo(state, until) {
	if (state.ckr === null || state.hkr === null) return;
	if (until - state.nr > 256) throw new MailError("too-many-skipped", "too many messages missing before this one");
	while (state.nr < until) {
		const chain = kdfChain(state.ckr);
		state.skipped.push({
			hk: state.hkr,
			n: state.nr,
			mk: chain.mk
		});
		state.ckr = chain.ck;
		state.nr += 1;
	}
	if (state.skipped.length > 512) state.skipped.splice(0, state.skipped.length - 512);
}
function takeSkipped(state, hk, n) {
	const at = state.skipped.findIndex((s) => s.n === n && equal(s.hk, hk));
	if (at < 0) return null;
	const [found] = state.skipped.splice(at, 1);
	return found.mk;
}
/**
* Decrypts one message. Throws MailError:
*   "not-for-us"       no header key of this state opens the header;
*   "duplicate"        the header opens but that message key was already used (or dropped);
*   "too-many-skipped" more than MAX_SKIP messages would have to be skipped;
*   "decrypt-failed"   the header opens but the body does not.
*/
function ratchetDecrypt(state, message, ad, rng) {
	const next = copy(state);
	if (state.hkr !== null) {
		const header = openHeader(state.hkr, message);
		if (header !== null) {
			if (header.n < next.nr) {
				const mk = takeSkipped(next, state.hkr, header.n);
				if (mk === null) throw new MailError("duplicate", "message was already read");
				return {
					state: next,
					plaintext: openBody(mk, message, ad),
					dhRatchet: false
				};
			}
			skipTo(next, header.n);
			const chain = kdfChain(next.ckr);
			const plaintext = openBody(chain.mk, message, ad);
			next.ckr = chain.ck;
			next.nr += 1;
			return {
				state: next,
				plaintext,
				dhRatchet: false
			};
		}
	}
	const tried = state.hkr ? [state.hkr] : [];
	for (const s of state.skipped) {
		if (tried.some((t) => equal(t, s.hk))) continue;
		tried.push(s.hk);
		const header = openHeader(s.hk, message);
		if (header === null) continue;
		const mk = takeSkipped(next, s.hk, header.n);
		if (mk === null) throw new MailError("duplicate", "message was already read");
		return {
			state: next,
			plaintext: openBody(mk, message, ad),
			dhRatchet: false
		};
	}
	const header = openHeader(state.nhkr, message);
	if (header === null) throw new MailError("not-for-us", "no key of this thread opens the message");
	skipTo(next, header.pn);
	next.pn = next.ns;
	next.ns = 0;
	next.nr = 0;
	next.hks = next.nhks;
	next.hkr = next.nhkr;
	next.dhr = header.dhPub;
	const recv = kdfRoot(next.rk, dh(next.dhs.privateKey, header.dhPub));
	next.ckr = recv.ck;
	next.nhkr = recv.nhk;
	next.dhs = generateKeyPair(rng);
	const send = kdfRoot(recv.rk, dh(next.dhs.privateKey, header.dhPub));
	next.rk = send.rk;
	next.cks = send.ck;
	next.nhks = send.nhk;
	skipTo(next, header.n);
	const chain = kdfChain(next.ckr);
	const plaintext = openBody(chain.mk, message, ad);
	next.ckr = chain.ck;
	next.nr += 1;
	return {
		state: next,
		plaintext,
		dhRatchet: true
	};
}
/** Every tag a message for this state may carry next. */
function watchedTags(state, window = 64) {
	const out = [];
	for (const s of state.skipped) out.push({
		tag: tagFor(s.hk, s.n),
		n: s.n
	});
	if (state.hkr !== null) for (let i = 0; i < window; i++) out.push({
		tag: tagFor(state.hkr, state.nr + i),
		n: state.nr + i
	});
	for (let i = 0; i < window; i++) out.push({
		tag: tagFor(state.nhkr, i),
		n: i
	});
	return out;
}
function encodeRatchetMessage(m) {
	return concat(m.headerNonce, m.headerCt, m.bodyNonce, m.bodyCt);
}
function decodeRatchetMessage(bytes) {
	if (bytes.length < RATCHET_OVERHEAD) throw new MailError("bad-format", "message too short");
	let at = 0;
	const take = (n) => bytes.slice(at, at += n);
	return {
		headerNonce: take(24),
		headerCt: take(HEADER_CT_LEN),
		bodyNonce: take(24),
		bodyCt: bytes.slice(at)
	};
}
var TYPE_INIT = 1;
var TYPE_MESSAGE = 2;
/** Tag of every init message (first contact and everything sent before the first reply). */
var INIT_TAG = hash(utf8("ONS-Mail-v1 init tag"));
var EXT_TYPE_MLKEM768 = 1;
var ADDRESS_LEN = 20;
var OUTER_PLAIN_LEN = ADDRESS_LEN + 32 + 4 + 32 + 32;
var OUTER_CT_LEN = OUTER_PLAIN_LEN + 16;
var INIT_HEADER_LEN = 32 + KEM_CT_LEN + 24 + OUTER_CT_LEN;
var LABEL_AD = utf8("ONS-Mail-v1");
var INFO_OUTER = utf8("ONS-Mail-v1 outer");
var INFO_X3DH = utf8("ONS-Mail-v1 X3DH");
var LABEL_SESSION = utf8("ONS-Mail-v1 session");
var ZERO_SALT = /* @__PURE__ */ new Uint8Array(32);
var X3DH_PREFIX = (/* @__PURE__ */ new Uint8Array(32)).fill(255);
function normalizeAddress(address) {
	if (!/^0x[0-9a-fA-F]{40}$/.test(address)) throw new MailError("bad-input", "not an address");
	return address.toLowerCase();
}
function addressBytes(address) {
	return fromHex(normalizeAddress(address));
}
/** Binds every key to one chain and one mailbox contract. */
function mailContext(chainId, mailbox) {
	if (!Number.isSafeInteger(chainId) || chainId <= 0) throw new MailError("bad-input", "bad chain id");
	const id = /* @__PURE__ */ new Uint8Array(8);
	new DataView(id.buffer).setBigUint64(0, BigInt(chainId), false);
	return concat(id, addressBytes(mailbox));
}
/** The registry's `ext` field for a post-quantum key. */
function encodeExt(kemPublicKey) {
	return concat(Uint8Array.of(EXT_TYPE_MLKEM768), requireLen(kemPublicKey, KEM_PUBLIC_LEN, "KEM public key"));
}
function decodeExt(ext) {
	if (ext.length !== 1185 || ext[0] !== EXT_TYPE_MLKEM768) throw new MailError("bad-format", "unknown key extension");
	return ext.slice(1);
}
function newGeneration(rng, now, kem) {
	return {
		signed: generateKeyPair(rng),
		kem: kem ?? kemGenerate(rng),
		createdAt: now,
		seenSessions: []
	};
}
function createAccount(address, context, opts) {
	if (context.length === 0) throw new MailError("bad-input", "empty context");
	return {
		address: normalizeAddress(address),
		context: context.slice(),
		identity: generateKeyPair(opts.rng),
		keyVersion: 0,
		prekeys: [newGeneration(opts.rng, opts.now)],
		sessions: [],
		seq: 0,
		pinned: {}
	};
}
/** Arguments for the registry's `setKeys` (current generation). */
function publishedKeys(account) {
	const current = account.prekeys[0];
	return {
		identityKey: account.identity.publicKey,
		signedPrekey: current.signed.publicKey,
		ext: encodeExt(current.kem.publicKey)
	};
}
function withKeyVersion(account, keyVersion) {
	if (!Number.isInteger(keyVersion) || keyVersion < 1 || keyVersion > 4294967295) throw new MailError("bad-input", "bad key version");
	return {
		...account,
		keyVersion
	};
}
/**
* Adds a new prekey generation (to be published next). With `newKem: false` only the signed
* prekey changes (registry `rotatePrekey`); otherwise both change (registry `setKeys`). Older
* generations stay readable until `prunePrekeys` or the generation limit removes them.
*/
function rotatePrekeys(account, opts) {
	const kem = opts.newKem ? void 0 : account.prekeys[0].kem;
	const prekeys = [newGeneration(opts.rng, opts.now, kem), ...account.prekeys].slice(0, 3);
	return {
		...account,
		prekeys
	};
}
/** Records that the registry now publishes the generation with this signed prekey. */
function markPublished(account, signedPrekey, now) {
	if (!account.prekeys.some((g) => g.publishedAt === void 0 && equal(g.signed.publicKey, signedPrekey))) return account;
	return {
		...account,
		prekeys: account.prekeys.map((g) => g.publishedAt === void 0 && equal(g.signed.publicKey, signedPrekey) ? {
			...g,
			publishedAt: now
		} : g)
	};
}
/**
* Deletes prekey generations whose successor has been published (`markPublished`) for more
* than `maxAge` seconds. Always kept: the newest generation, and the one whose signed prekey
* is `keepSignedPrekey` (pass what the key registry currently holds). A rotation that never
* reached the chain therefore deletes nothing.
*/
function prunePrekeys(account, now, maxAge, keepSignedPrekey) {
	const prekeys = account.prekeys.filter((g, i) => {
		if (i === 0) return true;
		if (keepSignedPrekey && equal(g.signed.publicKey, keepSignedPrekey)) return true;
		return !account.prekeys.slice(0, i).some((n) => n.publishedAt !== void 0 && now - n.publishedAt > maxAge);
	});
	return {
		...account,
		prekeys
	};
}
/**
* To be applied to an account restored from a backup: every existing thread stays readable
* but is never sent on again, so the next message to each correspondent starts a new thread.
*/
function afterRestore(account) {
	return {
		...account,
		sessions: account.sessions.map((s) => ({
			...s,
			sendDisabled: true,
			init: null
		}))
	};
}
function prekeyBinding(context, signedPrekey, kemPublicKey) {
	return concat(u32(context.length), context, signedPrekey, hash(kemPublicKey));
}
/** T' of the header comment (a hash, so HKDF `info` stays short). */
function outerTranscript(context, ekOuter, kemCt, signedPrekey, kemPublicKey) {
	return hash(concat(ekOuter, kemCt, prekeyBinding(context, signedPrekey, kemPublicKey)));
}
/** T of the header comment. */
function threadTranscript(context, ek, signedPrekey, kemPublicKey) {
	return hash(concat(ek, prekeyBinding(context, signedPrekey, kemPublicKey)));
}
function outerKey(dhOuter, ss, t) {
	return hkdf$1(concat(dhOuter, ss), ZERO_SALT, concat(INFO_OUTER, t), 32);
}
function handshake(dh1, dh2, dh3, secret, t, context, initiator, responder, ikA, ikB) {
	const parties = concat(addressBytes(initiator), addressBytes(responder), ikA, ikB);
	const okm = hkdf$1(concat(X3DH_PREFIX, dh1, dh2, dh3, secret), ZERO_SALT, concat(INFO_X3DH, t, parties), 96);
	return {
		sk: okm.slice(0, 32),
		hka: okm.slice(32, 64),
		nhkb: okm.slice(64, 96),
		ad: concat(LABEL_AD, u32(context.length), context, parties)
	};
}
function sessionIdOf(ek, secret) {
	return toHex(hash(concat(LABEL_SESSION, ek, secret)).slice(0, 16));
}
function sessionsWith(account, peer) {
	return account.sessions.filter((s) => s.peer === peer);
}
/**
* Adds or replaces a session. At most MAX_SESSIONS_PER_PEER are kept per correspondent: the
* one being written and, of the others, those used most recently (`seq`). A thread just
* started has a high `seq`, so it is not the one dropped.
*/
function putSession(account, session) {
	const others = account.sessions.filter((s) => !(s.peer === session.peer && s.id === session.id));
	const rest = others.filter((s) => s.peer === session.peer).sort((x, y) => y.seq - x.seq).slice(0, 3);
	return {
		...account,
		sessions: [
			...others.filter((s) => s.peer !== session.peer),
			...rest,
			session
		]
	};
}
/** The usable session with `peer` under exactly this identity key that was used last. */
function bestSession(account, peer, identityKey) {
	let best = null;
	for (const s of sessionsWith(account, peer)) {
		if (s.sendDisabled || !canSend(s.ratchet) || !equal(s.peerIdentityKey, identityKey)) continue;
		if (best === null || s.seq > best.seq) best = s;
	}
	return best;
}
function checkPeer(account, peer) {
	const address = normalizeAddress(peer.address);
	if (address === account.address) throw new MailError("bad-input", "cannot write to yourself");
	requireLen(peer.identityKey, 32, "identity key");
	requireLen(peer.signedPrekey, 32, "signed prekey");
	requireLen(peer.kemPublicKey, KEM_PUBLIC_LEN, "KEM public key");
	return address;
}
/**
* Starts a new thread with `peer` from its registry keys and makes it the one to send on.
* `encryptTo` calls this when needed; call it directly only to force a fresh thread.
*/
function startSession(account, peer, opts) {
	const peerAddress = checkPeer(account, peer);
	if (account.keyVersion < 1) throw new MailError("bad-input", "publish your own oMail keys first");
	const ek = generateKeyPair(opts.rng);
	const secret = requireLen(opts.rng(32), 32, "random secret");
	const hs = handshake(dh(account.identity.privateKey, peer.signedPrekey), dh(ek.privateKey, peer.identityKey), dh(ek.privateKey, peer.signedPrekey), secret, threadTranscript(account.context, ek.publicKey, peer.signedPrekey, peer.kemPublicKey), account.context, account.address, peerAddress, account.identity.publicKey, peer.identityKey);
	const seq = account.seq + 1;
	const session = {
		id: sessionIdOf(ek.publicKey, secret),
		role: "initiator",
		peer: peerAddress,
		peerIdentityKey: peer.identityKey.slice(),
		ad: hs.ad,
		ratchet: initInitiator(hs.sk, hs.hka, hs.nhkb, peer.signedPrekey, opts.rng),
		init: {
			ek: ek.publicKey,
			secret,
			peerPrekey: peer.signedPrekey.slice(),
			peerKemPublicKey: peer.kemPublicKey.slice()
		},
		seq,
		createdAt: opts.now,
		lastReceivedAt: 0
	};
	const pinned = {
		...account.pinned,
		[peerAddress]: peer.identityKey.slice()
	};
	return {
		account: putSession({
			...account,
			seq,
			pinned
		}, session),
		sessionId: session.id
	};
}
/** A fresh outer layer for one init of `session` (see the header comment). */
function initPrefix(account, init, rng) {
	const ekOuter = generateKeyPair(rng);
	const dhOuter = dh(ekOuter.privateKey, init.peerPrekey);
	const { cipherText: kemCt, sharedSecret: ss } = kemEncapsulate(init.peerKemPublicKey, rng);
	const t = outerTranscript(account.context, ekOuter.publicKey, kemCt, init.peerPrekey, init.peerKemPublicKey);
	const plain = concat(addressBytes(account.address), account.identity.publicKey, u32(account.keyVersion), init.ek, init.secret);
	const nonce = requireLen(rng(24), 24, "random nonce");
	return concat(ekOuter.publicKey, kemCt, nonce, seal(outerKey(dhOuter, ss, t), nonce, plain, concat(INFO_OUTER, t)));
}
/**
* True when writing to `peer` (its current registry keys) starts a fresh thread: there is no
* usable thread under that identity key, or the thread is still unanswered and the peer has
* rotated the prekeys it was started with (the peer may no longer hold them).
*/
function needsNewSession(account, peer) {
	const session = bestSession(account, checkPeer(account, peer), peer.identityKey);
	if (session === null) return true;
	if (session.init !== null) {
		if (!equal(session.init.peerPrekey, peer.signedPrekey)) return true;
		if (!equal(session.init.peerKemPublicKey, peer.kemPublicKey)) return true;
	}
	return false;
}
/**
* Encrypts `content` (at most MAX_CONTENT bytes) for `peer`. `peer` MUST be the recipient's
* keys as the key registry holds them now: the message is only ever encrypted to a thread
* with exactly that identity key, and a new thread is started when there is none.
*/
function encryptTo(account, peer, content, opts) {
	const address = checkPeer(account, peer);
	const padded = pad(content);
	let acc = account;
	let startedSession = false;
	if (needsNewSession(acc, peer)) {
		acc = startSession(acc, peer, opts).account;
		startedSession = true;
	}
	acc = {
		...acc,
		pinned: {
			...acc.pinned,
			[address]: peer.identityKey.slice()
		}
	};
	const session = bestSession(acc, address, peer.identityKey);
	const enc = ratchetEncrypt(session.ratchet, padded, session.ad, opts.rng);
	const body = encodeRatchetMessage(enc.message);
	const data = session.init !== null ? concat(Uint8Array.of(1, TYPE_INIT), initPrefix(acc, session.init, opts.rng), body) : concat(Uint8Array.of(1, TYPE_MESSAGE), body);
	return {
		account: putSession(acc, {
			...session,
			ratchet: enc.state
		}),
		tag: session.init !== null ? INIT_TAG.slice() : enc.tag,
		data,
		sessionId: session.id,
		startedSession
	};
}
function parse$1(data) {
	if (data.length < 2) throw new MailError("bad-format", "message too short");
	if (data[0] !== 1) throw new MailError("bad-format", "unknown message version");
	const type = data[1];
	if (type !== TYPE_INIT && type !== TYPE_MESSAGE) throw new MailError("bad-format", "unknown message type");
	return {
		type,
		rest: data.subarray(2)
	};
}
function deliver(account, session, ratchetBytes, opts, flags) {
	const dec = ratchetDecrypt(session.ratchet, decodeRatchetMessage(ratchetBytes), session.ad, opts.rng);
	const content = unpad(dec.plaintext);
	const seq = account.seq + 1;
	const updated = {
		...session,
		ratchet: dec.state,
		seq,
		lastReceivedAt: Math.max(opts.now, 1),
		init: null
	};
	const pinnedKey = account.pinned[session.peer];
	return {
		account: putSession({
			...account,
			seq
		}, updated),
		content,
		peer: session.peer,
		sessionId: session.id,
		staleIdentity: pinnedKey !== void 0 && !equal(pinnedKey, session.peerIdentityKey),
		...flags
	};
}
/**
* Decrypts an ordinary message (any tag but INIT_TAG). With `hint` (from `watchList`) only
* that session is tried; without, every session. Throws "not-for-us" when none matches.
*/
function receive(account, data, opts, hint) {
	const { type, rest } = parse$1(data);
	if (type !== TYPE_MESSAGE) throw new MailError("bad-format", "not an ordinary message");
	const candidates = hint ? account.sessions.filter((s) => s.peer === normalizeAddress(hint.peer) && s.id === hint.sessionId) : account.sessions;
	for (const session of candidates) try {
		return deliver(account, session, rest, opts, {
			newSession: false,
			identityChanged: false
		});
	} catch (e) {
		if (e instanceof MailError && e.code === "not-for-us") continue;
		throw e;
	}
	throw new MailError("not-for-us", "no thread matches this message");
}
/**
* Trial-decrypts an init. Returns null when it is not addressed to this account (the normal
* case for most inits on the chain).
*/
function openInit(account, data) {
	let parsed;
	try {
		parsed = parse$1(data);
	} catch {
		return null;
	}
	const { type, rest } = parsed;
	if (type !== TYPE_INIT || rest.length < INIT_HEADER_LEN) return null;
	let at = 0;
	const take = (n) => rest.slice(at, at += n);
	const ekOuter = take(32);
	const kemCt = take(KEM_CT_LEN);
	const outerNonce = take(24);
	const outerCt = take(OUTER_CT_LEN);
	const ratchetBytes = rest.slice(at);
	for (const generation of account.prekeys) {
		let dhOuter;
		try {
			dhOuter = dh(generation.signed.privateKey, ekOuter);
		} catch {
			return null;
		}
		const ss = kemDecapsulate(kemCt, generation.kem.secretKey);
		const t = outerTranscript(account.context, ekOuter, kemCt, generation.signed.publicKey, generation.kem.publicKey);
		const plain = open(outerKey(dhOuter, ss, t), outerNonce, outerCt, concat(INFO_OUTER, t));
		if (plain === null || plain.length !== OUTER_PLAIN_LEN) continue;
		let p = 0;
		const part = (n) => plain.slice(p, p += n);
		const sender = "0x" + toHex(part(ADDRESS_LEN));
		if (sender === account.address) return null;
		const senderIdentityKey = part(32);
		const senderKeyVersion = readU32(plain, p);
		p += 4;
		const ek = part(32);
		const secret = part(32);
		return {
			sender,
			senderIdentityKey,
			senderKeyVersion,
			sessionId: sessionIdOf(ek, secret),
			_secret: {
				signedPrekey: generation.signed.publicKey.slice(),
				ek,
				secret,
				ratchetBytes
			}
		};
	}
	return null;
}
/**
* Completes an opened init.
*
* `verified` is what the caller read from the key registry for the claimed sender:
*   - `identityKey`: the key the registry held for `address` at the block of this message
*     (NOT a key looked up by the version the sender claims: whoever holds an old key could
*     claim its version);
*   - `current`: whether that is still the registry's current identity key for the address.
* A mismatch with the init throws "sender-mismatch". An init that was already accepted throws
* "duplicate". Only a `current` identity becomes the one mail to this sender is encrypted to;
* mail from an identity that is not current is returned with `staleIdentity` set.
*/
function acceptInit(account, opened, verified, opts) {
	if (normalizeAddress(verified.address) !== opened.sender || !equal(verified.identityKey, opened.senderIdentityKey)) throw new MailError("sender-mismatch", "the sender's keys do not match the key registry");
	let acc = account;
	const pinnedBefore = acc.pinned[opened.sender];
	if (verified.current) acc = {
		...acc,
		pinned: {
			...acc.pinned,
			[opened.sender]: opened.senderIdentityKey.slice()
		}
	};
	const stale = (r) => verified.current ? r : {
		...r,
		staleIdentity: true
	};
	const existing = acc.sessions.find((s) => s.peer === opened.sender && s.id === opened.sessionId);
	if (existing) {
		if (!equal(existing.peerIdentityKey, opened.senderIdentityKey)) throw new MailError("sender-mismatch", "this thread belongs to another identity");
		return stale(deliver(acc, existing, opened._secret.ratchetBytes, opts, {
			newSession: false,
			identityChanged: false
		}));
	}
	const g = acc.prekeys.findIndex((p) => equal(p.signed.publicKey, opened._secret.signedPrekey));
	const generation = acc.prekeys[g];
	if (!generation) throw new MailError("not-for-us", "the prekeys this init was sent to are gone");
	if (generation.seenSessions.includes(opened.sessionId)) throw new MailError("duplicate", "this thread was already opened");
	const { ek, secret, ratchetBytes } = opened._secret;
	const hs = handshake(dh(generation.signed.privateKey, opened.senderIdentityKey), dh(acc.identity.privateKey, ek), dh(generation.signed.privateKey, ek), secret, threadTranscript(acc.context, ek, generation.signed.publicKey, generation.kem.publicKey), acc.context, opened.sender, acc.address, opened.senderIdentityKey, acc.identity.publicKey);
	const session = {
		id: opened.sessionId,
		role: "responder",
		peer: opened.sender,
		peerIdentityKey: opened.senderIdentityKey.slice(),
		ad: hs.ad,
		ratchet: initResponder(hs.sk, hs.hka, hs.nhkb, generation.signed),
		init: null,
		seq: 0,
		createdAt: opts.now,
		lastReceivedAt: 0
	};
	const identityChanged = pinnedBefore !== void 0 && !equal(pinnedBefore, opened.senderIdentityKey) || sessionsWith(acc, opened.sender).some((s) => !equal(s.peerIdentityKey, opened.senderIdentityKey));
	const prekeys = acc.prekeys.map((p, i) => i === g ? {
		...p,
		seenSessions: [...p.seenSessions, opened.sessionId]
	} : p);
	return stale(deliver({
		...acc,
		prekeys
	}, session, ratchetBytes, opts, {
		newSession: true,
		identityChanged
	}));
}
/**
* Every tag a message for this account may carry next, besides INIT_TAG. It changes with
* every message read: rebuild it after each delivery, also within one batch of logs.
*/
function watchList(account) {
	const out = [];
	for (const s of account.sessions) for (const w of watchedTags(s.ratchet)) out.push({
		tag: toHex(w.tag),
		peer: s.peer,
		sessionId: s.id
	});
	return out;
}
// ../../web/src/lib/mail/codec.ts
/** Any value made of plain objects, arrays, strings, numbers, booleans, null and bytes. */
function toJson(value) {
	if (value === null || value === void 0) return null;
	if (value instanceof Uint8Array) return { $b: toHex(value) };
	if (Array.isArray(value)) return value.map(toJson);
	if (typeof value === "object") {
		const out = {};
		for (const [k, v] of Object.entries(value)) if (v !== void 0) out[k] = toJson(v);
		return out;
	}
	if (typeof value === "number") {
		if (!Number.isFinite(value)) throw new MailError("bad-input", "cannot store a non-finite number");
		return value;
	}
	if (typeof value === "string" || typeof value === "boolean") return value;
	throw new MailError("bad-input", `cannot store a ${typeof value}`);
}
function fromJson(value) {
	if (value === null || typeof value !== "object") return value;
	if (Array.isArray(value)) return value.map(fromJson);
	const keys = Object.keys(value);
	if (keys.length === 1 && keys[0] === "$b") {
		if (typeof value.$b !== "string") throw new MailError("bad-format", "bad bytes");
		try {
			return fromHex(value.$b);
		} catch {
			throw new MailError("bad-format", "bad bytes");
		}
	}
	const out = {};
	for (const k of keys) out[k] = fromJson(value[k]);
	return out;
}
function stringify(value) {
	return JSON.stringify(toJson(value));
}
function parse(text) {
	let json;
	try {
		json = JSON.parse(text);
	} catch {
		throw new MailError("bad-format", "not JSON");
	}
	return fromJson(json);
}
function fail(what) {
	throw new MailError("bad-format", `stored data is damaged: ${what}`);
}
function isRecord(v) {
	return typeof v === "object" && v !== null && !Array.isArray(v) && !(v instanceof Uint8Array);
}
function bytesOf(v, what, length) {
	if (!(v instanceof Uint8Array) || length !== void 0 && v.length !== length) fail(what);
	return v;
}
function bytesOrNull(v, what, length) {
	return v === null || v === void 0 ? null : bytesOf(v, what, length);
}
function intOf(v, what, max = Number.MAX_SAFE_INTEGER) {
	if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > max) fail(what);
	return v;
}
function stringOf(v, what) {
	if (typeof v !== "string") fail(what);
	return v;
}
function addressOf(v, what) {
	if (typeof v !== "string" || !/^0x[0-9a-f]{40}$/.test(v)) fail(what);
	return v;
}
function listOf(v, what) {
	if (!Array.isArray(v)) fail(what);
	return v;
}
function keyPairOf(v, what) {
	if (!isRecord(v)) fail(what);
	return {
		privateKey: bytesOf(v.privateKey, what, 32),
		publicKey: bytesOf(v.publicKey, what, 32)
	};
}
function ratchetOf(v) {
	if (!isRecord(v)) fail("ratchet");
	const skipped = listOf(v.skipped, "skipped keys").map((s) => {
		if (!isRecord(s)) fail("skipped key");
		return {
			hk: bytesOf(s.hk, "skipped key", 32),
			n: intOf(s.n, "skipped key", 4294967295),
			mk: bytesOf(s.mk, "skipped key", 32)
		};
	});
	return {
		dhs: keyPairOf(v.dhs, "ratchet key"),
		dhr: bytesOrNull(v.dhr, "ratchet key", 32),
		rk: bytesOf(v.rk, "root key", 32),
		cks: bytesOrNull(v.cks, "chain key", 32),
		ckr: bytesOrNull(v.ckr, "chain key", 32),
		ns: intOf(v.ns, "counter", 4294967295),
		nr: intOf(v.nr, "counter", 4294967295),
		pn: intOf(v.pn, "counter", 4294967295),
		hks: bytesOrNull(v.hks, "header key", 32),
		hkr: bytesOrNull(v.hkr, "header key", 32),
		nhks: bytesOf(v.nhks, "header key", 32),
		nhkr: bytesOf(v.nhkr, "header key", 32),
		skipped
	};
}
function sessionOf(v) {
	if (!isRecord(v)) fail("thread");
	if (v.role !== "initiator" && v.role !== "responder") fail("thread role");
	let init = null;
	if (v.init !== null && v.init !== void 0) {
		if (!isRecord(v.init)) fail("thread start");
		init = {
			ek: bytesOf(v.init.ek, "thread start", 32),
			secret: bytesOf(v.init.secret, "thread start", 32),
			peerPrekey: bytesOf(v.init.peerPrekey, "thread start", 32),
			peerKemPublicKey: bytesOf(v.init.peerKemPublicKey, "thread start", KEM_PUBLIC_LEN)
		};
	}
	const session = {
		id: stringOf(v.id, "thread id"),
		role: v.role,
		peer: addressOf(v.peer, "thread peer"),
		peerIdentityKey: bytesOf(v.peerIdentityKey, "peer key", 32),
		ad: bytesOf(v.ad, "thread data"),
		ratchet: ratchetOf(v.ratchet),
		init,
		seq: intOf(v.seq, "thread order"),
		createdAt: intOf(v.createdAt, "thread time"),
		lastReceivedAt: intOf(v.lastReceivedAt, "thread time")
	};
	if (v.sendDisabled === true) session.sendDisabled = true;
	return session;
}
function generationOf(v) {
	if (!isRecord(v) || !isRecord(v.kem)) fail("prekeys");
	const generation = {
		signed: keyPairOf(v.signed, "prekey"),
		kem: {
			secretKey: bytesOf(v.kem.secretKey, "KEM key", KEM_SECRET_LEN),
			publicKey: bytesOf(v.kem.publicKey, "KEM key", KEM_PUBLIC_LEN)
		},
		createdAt: intOf(v.createdAt, "prekey time"),
		seenSessions: listOf(v.seenSessions, "seen threads").map((s) => stringOf(s, "seen thread"))
	};
	if (v.publishedAt !== null && v.publishedAt !== void 0) generation.publishedAt = intOf(v.publishedAt, "prekey time");
	return generation;
}
/** Checks a value read back with `parse` and returns it as an account. */
function accountOf(v) {
	if (!isRecord(v)) fail("account");
	const prekeys = listOf(v.prekeys, "prekeys").map(generationOf);
	if (prekeys.length === 0) fail("no prekeys");
	if (!isRecord(v.pinned)) fail("pinned keys");
	const pinned = {};
	for (const [peer, key] of Object.entries(v.pinned)) pinned[addressOf(peer, "pinned peer")] = bytesOf(key, "pinned key", 32);
	const context = bytesOf(v.context, "context");
	if (context.length === 0) fail("context");
	return {
		address: addressOf(v.address, "address"),
		context,
		identity: keyPairOf(v.identity, "identity key"),
		keyVersion: intOf(v.keyVersion, "key version", 4294967295),
		prekeys,
		sessions: listOf(v.sessions, "threads").map(sessionOf),
		seq: intOf(v.seq, "order counter"),
		pinned
	};
}
// ../../web/src/lib/mail/backup.ts
/**
* ONS Mail, backup files: any JSON-able value (see codec.ts) encrypted under a passphrase.
*
*   "ONS-MAIL-BACKUP-1\n" | salt(16) | log2(N)(1) | nonce(24) | XChaCha20-Poly1305 ciphertext
*   key = scrypt(NFKC(passphrase), salt, N, r = 8, p = 1); the header is authenticated.
*/
var MAGIC = utf8("ONS-MAIL-BACKUP-1\n");
var SALT_LEN = 16;
var MIN_LOG_N = 10;
var MAX_LOG_N = 20;
async function keyFor(passphrase, salt, logN) {
	return scryptAsync(utf8(passphrase.normalize("NFKC")), salt, {
		N: 2 ** logN,
		r: 8,
		p: 1,
		dkLen: 32
	});
}
async function sealBackup(value, passphrase, opts = {}) {
	if (passphrase.normalize("NFKC").length < 8) throw new MailError("bad-input", `the passphrase needs at least 8 characters`);
	const rng = opts.rng ?? systemRng;
	const logN = opts.logN ?? 17;
	if (!Number.isInteger(logN) || logN < MIN_LOG_N || logN > MAX_LOG_N) throw new MailError("bad-input", "bad scrypt cost");
	const salt = rng(SALT_LEN);
	const header = concat(MAGIC, salt, Uint8Array.of(logN));
	const nonce = rng(24);
	return concat(header, nonce, seal(await keyFor(passphrase, salt, logN), nonce, utf8(stringify(value)), header));
}
async function openBackup(file, passphrase) {
	const headerLen = MAGIC.length + SALT_LEN + 1;
	if (file.length < headerLen + 24 + 16 || !equal(file.subarray(0, MAGIC.length), MAGIC)) throw new MailError("bad-format", "this is not an oMail backup file");
	const header = file.subarray(0, headerLen);
	const salt = file.subarray(MAGIC.length, MAGIC.length + SALT_LEN);
	const logN = file[headerLen - 1];
	if (logN < MIN_LOG_N || logN > MAX_LOG_N) throw new MailError("bad-format", "this backup file is damaged");
	const nonce = file.subarray(headerLen, headerLen + 24);
	const plain = open(await keyFor(passphrase, salt, logN), nonce, file.subarray(headerLen + 24), header);
	if (plain === null) throw new MailError("wrong-passphrase", "wrong passphrase, or the file is damaged");
	return parse(new TextDecoder().decode(plain));
}
// ../../web/src/lib/mail/content.ts
/**
* ONS Mail, what is inside a message once decrypted: one type byte, then the body. Unknown
* types are kept and shown as such, so a newer client can add types without breaking this one.
*/
var TYPE_TEXT = 1;
/**
* Longest text, in UTF-8 bytes: the largest message content (padding.ts, MAX_CONTENT) minus
* the type byte. A literal on purpose, so that this module loads without the cryptography; a
* unit test keeps the two in step.
*/
var MAX_TEXT_BYTES = 4091;
function encodeText(text) {
	const body = new TextEncoder().encode(text);
	if (body.length === 0) throw new MailError("bad-input", "the message is empty");
	if (body.length > 4091) throw new MailError("too-large", `the message is ${body.length} bytes, the limit is ${MAX_TEXT_BYTES}`);
	const out = new Uint8Array(body.length + 1);
	out[0] = TYPE_TEXT;
	out.set(body, 1);
	return out;
}
function decodeContent(content) {
	if (content.length === 0) return {
		kind: "unknown",
		type: null
	};
	if (content[0] !== TYPE_TEXT) return {
		kind: "unknown",
		type: content[0]
	};
	try {
		return {
			kind: "text",
			text: new TextDecoder("utf-8", { fatal: true }).decode(content.subarray(1))
		};
	} catch {
		return {
			kind: "unknown",
			type: TYPE_TEXT
		};
	}
}
var INIT_HEX = toHex(INIT_TAG);
/** Per thread, 64-hex tags (no 0x); empty threads and duplicates left out; never INIT_TAG. */
function noticeThreads(account) {
	const out = [];
	const seen = /* @__PURE__ */ new Set([INIT_HEX]);
	const sessions = [...account.sessions].sort((a, b) => b.seq - a.seq).slice(0, 64);
	for (const s of sessions) {
		const r = s.ratchet;
		const thread = [];
		const add = (tag) => {
			const h = toHex(tag);
			if (!seen.has(h)) {
				seen.add(h);
				thread.push(h);
			}
		};
		if (r.hkr !== null) for (let i = 0; i < 8; i++) add(tagFor(r.hkr, r.nr + i));
		for (let i = 0; i < 4; i++) add(tagFor(r.nhkr, i));
		for (const k of r.skipped.slice(-4)) add(tagFor(k.hk, k.n));
		if (thread.length > 0) out.push(thread);
	}
	return out;
}
// ../../web/src/lib/mail/chain.ts
/** The identity key the registry held for an address just before position (block, index). */
function identityAt(events, block, index) {
	let identity = null;
	for (const e of events) {
		if (e.block > block || e.block === block && e.index >= index) break;
		identity = e.kind === "set" ? e.identityKey : null;
	}
	return identity;
}
// ../../web/src/lib/mail/store.ts
/** Sanity limits for values read back from storage or a backup file (year 5138; block 10^10). */
var MAX_TIME = 1e11;
var MAX_BLOCK = 1e10;
function messageOf(v) {
	if (!isRecord(v)) throw new MailError("bad-format", "stored data is damaged: message");
	if (v.direction !== "in" && v.direction !== "out") throw new MailError("bad-format", "stored data is damaged: direction");
	if (v.status !== "pending" && v.status !== "onchain") throw new MailError("bad-format", "stored data is damaged: status");
	const m = {
		id: stringOf(v.id, "message id"),
		peer: addressOf(v.peer, "message peer"),
		direction: v.direction,
		content: bytesOf(v.content, "message content"),
		time: intOf(v.time, "message time", MAX_TIME),
		block: v.block === null || v.block === void 0 ? null : intOf(v.block, "message block", MAX_BLOCK),
		status: v.status,
		sessionId: stringOf(v.sessionId, "message thread")
	};
	if (v.tag !== null && v.tag !== void 0) m.tag = bytesOf(v.tag, "message tag", 32);
	if (v.data !== null && v.data !== void 0) m.data = bytesOf(v.data, "message data");
	if (v.newSession === true) m.newSession = true;
	if (v.identityChanged === true) m.identityChanged = true;
	if (v.staleIdentity === true) m.staleIdentity = true;
	return m;
}
function stateOf(v) {
	if (!isRecord(v) || !Array.isArray(v.recent)) throw new MailError("bad-format", "stored data is damaged: state");
	return {
		rev: intOf(v.rev, "revision"),
		account: accountOf(v.account),
		cursor: intOf(v.cursor, "cursor", MAX_BLOCK),
		recent: v.recent.map((r) => {
			if (!isRecord(r)) throw new MailError("bad-format", "stored data is damaged: recent");
			return {
				k: stringOf(r.k, "recent"),
				b: intOf(r.b, "recent", MAX_BLOCK)
			};
		})
	};
}
var MailStore = class {
	kv;
	ns;
	/** One store per address, chain and mailbox contract (`context` from `mailContext`). */
	constructor(kv, address, context) {
		this.kv = kv;
		this.ns = `mail/${toHex(context)}/${address.toLowerCase()}/`;
	}
	get revKey() {
		return this.ns + "rev";
	}
	async load() {
		const text = await this.kv.get(this.ns + "state");
		return text === null ? null : stateOf(parse(text));
	}
	/** Creates the mailbox. Refused ("conflict") when one exists. */
	async create(account, cursor) {
		const state = {
			rev: 1,
			account,
			cursor,
			recent: []
		};
		if (!await this.kv.write({
			guard: {
				key: this.revKey,
				equals: null
			},
			put: [[this.revKey, "1"], [this.ns + "state", stringify(state)]]
		})) throw new MailError("conflict", "this mailbox already exists on this device");
		return state;
	}
	/** Writes the changes on top of `prev`, all or nothing. Returns the new state. */
	async commit(prev, change) {
		const next = {
			rev: prev.rev + 1,
			account: change.account ?? prev.account,
			cursor: change.cursor ?? prev.cursor,
			recent: change.recent ?? prev.recent
		};
		const put = [[this.revKey, String(next.rev)], [this.ns + "state", stringify(next)]];
		for (const m of change.putMessages ?? []) put.push([this.ns + "m/" + m.id, stringify(m)]);
		const del = (change.delMessages ?? []).map((id) => this.ns + "m/" + id);
		if (!await this.kv.write({
			guard: {
				key: this.revKey,
				equals: String(prev.rev)
			},
			put,
			del
		})) throw new MailError("conflict", "the mailbox was changed by another tab");
		return next;
	}
	/** Display state per correspondent (requests, blocks, read marks). Not part of the key state. */
	async contacts() {
		const out = {};
		for (const [key, text] of await this.kv.list(this.ns + "c/")) {
			const v = parse(text);
			if (!isRecord(v)) continue;
			const c = {};
			if (v.accepted === true) c.accepted = true;
			if (v.blocked === true) c.blocked = true;
			if (typeof v.readUpTo === "number" && Number.isFinite(v.readUpTo)) c.readUpTo = v.readUpTo;
			out[key.slice((this.ns + "c/").length)] = c;
		}
		return out;
	}
	async setContact(peer, patch) {
		const key = this.ns + "c/" + addressOf(peer.toLowerCase(), "contact");
		const current = (await this.contacts())[peer.toLowerCase()] ?? {};
		const next = {
			...current,
			...patch
		};
		if (patch.readUpTo !== void 0 && current.readUpTo !== void 0) next.readUpTo = Math.max(current.readUpTo, patch.readUpTo);
		await this.kv.write({ put: [[key, stringify(next)]] });
		return next;
	}
	/** Small display facts (for example when the last backup was made). */
	async note(name) {
		return this.kv.get(this.ns + "n/" + name);
	}
	async setNote(name, value) {
		await this.kv.write({ put: [[this.ns + "n/" + name, value]] });
	}
	async messages() {
		return (await this.kv.list(this.ns + "m/")).map(([, text]) => messageOf(parse(text)));
	}
	async message(id) {
		const text = await this.kv.get(this.ns + "m/" + id);
		return text === null ? null : messageOf(parse(text));
	}
	/** Replaces the whole mailbox (restore from backup). */
	async replace(state, messages) {
		const current = await this.kv.get(this.revKey);
		const rev = (current === null ? 0 : Number(current)) + 1;
		const next = {
			...state,
			rev
		};
		const old = await this.kv.list(this.ns + "m/");
		if (!await this.kv.write({
			guard: {
				key: this.revKey,
				equals: current
			},
			del: old.map(([k]) => k),
			put: [
				[this.revKey, String(rev)],
				[this.ns + "state", stringify(next)],
				...messages.map((m) => [this.ns + "m/" + m.id, stringify(m)])
			]
		})) throw new MailError("conflict", "the mailbox was changed by another tab");
		return next;
	}
	/** Deletes the mailbox from this device. Keys and mail are gone for good. */
	async wipe() {
		const all = await this.kv.list(this.ns);
		await this.kv.write({ del: all.map(([k]) => k) });
	}
};
/** A prekey generation is replaced after this long, and its predecessor kept this long again. */
var PREKEY_LIFETIME = 2592e3;
var DEFAULT_CHUNK = 2e3;
/** One-at-a-time within this page. The app adds a cross-tab lock on top (Web Locks). */
function localLock() {
	let tail = Promise.resolve();
	return (fn) => {
		const run = tail.then(fn, fn);
		tail = run.catch(() => void 0);
		return run;
	};
}
function logKey(tag, data) {
	return toHex(hash(concat(tag, data)).slice(0, 16));
}
var MailEngine = class {
	store;
	chain;
	address;
	context;
	rng;
	now;
	lock;
	overlap;
	chunk;
	pause;
	constructor(deps) {
		this.store = deps.store;
		this.chain = deps.chain;
		this.address = deps.address.toLowerCase();
		this.context = deps.context;
		this.rng = deps.rng ?? systemRng;
		this.now = deps.now ?? (() => Math.floor(Date.now() / 1e3));
		this.lock = deps.lock ?? localLock();
		this.overlap = deps.overlap ?? 64;
		this.chunk = deps.chunk ?? DEFAULT_CHUNK;
		this.pause = deps.pause ?? null;
	}
	async mustLoad() {
		const state = await this.store.load();
		if (state === null) throw new MailError("not-set-up", "oMail is not set up on this device");
		return state;
	}
	/**
	* Makes the mailbox on this device if there is none and returns the arguments for the
	* registry's `setKeys`. Safe to call again: the same keys are returned until they are
	* published.
	*/
	create() {
		return this.lock(async () => {
			let state = await this.store.load();
			if (state === null) {
				const head = await this.chain.head();
				const account = createAccount(this.address, this.context, {
					rng: this.rng,
					now: this.now()
				});
				state = await this.store.create(account, head);
			}
			return publishedKeys(state.account);
		});
	}
	/** Compares this device's keys with the registry and records the registry's key version. */
	registration() {
		return this.lock(async () => {
			const state = await this.store.load();
			if (state === null) return "none";
			const current = await this.chain.currentKeys(this.address);
			if (current === null) return state.account.keyVersion === 0 ? "unpublished" : "cleared";
			if (!equal(current.identityKey, state.account.identity.publicKey)) return "replaced";
			let account = markPublished(state.account, current.signedPrekey, this.now());
			if (account.keyVersion !== current.version) account = withKeyVersion(account, current.version);
			if (account !== state.account) await this.store.commit(state, { account });
			return state.account.prekeys.some((g) => equal(g.signed.publicKey, current.signedPrekey) && equal(g.kem.publicKey, current.kemPublicKey)) ? "ok" : "stale-prekeys";
		});
	}
	/**
	* The opaque tags of the next messages of each existing thread (notice.ts): what the web app
	* may hand to One Browser for new-mail counts. Replies only; no key of any kind.
	*/
	async noticeThreads() {
		const state = await this.store.load();
		return state === null ? [] : noticeThreads(state.account);
	}
	/** True when the newest prekeys have been in use for longer than PREKEY_LIFETIME. */
	async rotationDue() {
		const state = await this.store.load();
		if (state === null || state.account.keyVersion === 0) return false;
		const newest = state.account.prekeys[0];
		return this.now() - (newest.publishedAt ?? newest.createdAt) > PREKEY_LIFETIME;
	}
	/**
	* Returns the arguments for the registry's `setKeys` with fresh prekeys. New prekeys are
	* made only when the newest ones on this device are the published ones; keys made earlier
	* and never published (a cancelled or failed transaction) are offered again. However often
	* this is called without publishing, the prekeys the registry holds are never pushed out.
	*/
	prepareRotation() {
		return this.lock(async () => {
			const state = await this.mustLoad();
			const current = await this.chain.currentKeys(this.address);
			const newest = state.account.prekeys[0];
			if (!(newest.publishedAt !== void 0 || current !== null && equal(current.signedPrekey, newest.signed.publicKey) && equal(current.kemPublicKey, newest.kem.publicKey))) return publishedKeys(state.account);
			const account = rotatePrekeys(state.account, {
				rng: this.rng,
				now: this.now(),
				newKem: true
			});
			return publishedKeys((await this.store.commit(state, { account })).account);
		});
	}
	messages() {
		return this.store.messages();
	}
	/**
	* Reads the mailbox contract from where the last sync stopped, decrypts what is addressed
	* to this device and stores it. Throws on a chain or storage failure without losing
	* anything: the next call continues from the last stored point.
	*/
	sync(onProgress) {
		return this.lock(async () => {
			let state = await this.mustLoad();
			const result = {
				head: state.cursor,
				received: [],
				confirmed: []
			};
			const head = await this.chain.head();
			const registry = await this.chain.currentKeys(this.address, head);
			result.head = head;
			if (registry !== null) {
				const marked = markPublished(state.account, registry.signedPrekey, this.now());
				if (marked !== state.account) state = await this.store.commit(state, { account: marked });
			}
			const pending = /* @__PURE__ */ new Map();
			const shallow = /* @__PURE__ */ new Map();
			for (const m of await this.store.messages()) {
				if (m.direction !== "out") continue;
				if (m.status === "pending") pending.set(m.id, m);
				else if (m.tag && m.data) shallow.set(m.id, m);
			}
			const present = /* @__PURE__ */ new Set();
			const seen = new Set(state.recent.map((r) => r.k));
			const recent = state.recent.slice();
			let watch = this.watchMap(state.account);
			const keyEvents = /* @__PURE__ */ new Map();
			const currentKeys = /* @__PURE__ */ new Map();
			const first = Math.max(0, state.cursor - this.overlap + 1);
			let from = first;
			while (from <= head) {
				const to = Math.min(head, from + this.chunk - 1);
				const logs = await this.chain.mailLogs(from, to);
				for (const log of logs) {
					const key = logKey(log.tag, log.data);
					present.add(key);
					if (seen.has(key)) continue;
					const own = pending.get(key);
					if (own) {
						const time = log.time ?? await this.chain.blockTime(log.block);
						const confirmed = {
							...own,
							status: "onchain",
							block: log.block,
							time
						};
						shallow.set(key, confirmed);
						recent.push({
							k: key,
							b: log.block
						});
						state = await this.store.commit(state, {
							recent,
							putMessages: [confirmed]
						});
						seen.add(key);
						pending.delete(key);
						result.confirmed.push(key);
						continue;
					}
					const read = await this.read(state.account, log, head, watch, keyEvents, currentKeys);
					if (read === "later") continue;
					recent.push({
						k: key,
						b: log.block
					});
					seen.add(key);
					if (read === null) continue;
					const { incoming, time } = read;
					const message = {
						id: key,
						peer: incoming.peer,
						direction: "in",
						content: incoming.content,
						time,
						block: log.block,
						status: "onchain",
						sessionId: incoming.sessionId
					};
					if (incoming.newSession) message.newSession = true;
					if (incoming.identityChanged) message.identityChanged = true;
					if (incoming.staleIdentity) message.staleIdentity = true;
					state = await this.store.commit(state, {
						account: incoming.account,
						recent,
						putMessages: [message]
					});
					watch = this.watchMap(state.account);
					result.received.push(message);
				}
				const keep = recent.filter((r) => r.b > head - 2 * this.overlap);
				recent.length = 0;
				recent.push(...keep);
				state = await this.store.commit(state, {
					cursor: to,
					recent
				});
				onProgress?.({
					block: to,
					head
				});
				from = to + 1;
			}
			const changed = [];
			const forget = [];
			for (const [key, m] of shallow) {
				if (m.block === null) continue;
				if (m.block >= first && !present.has(key)) {
					changed.push({
						...m,
						status: "pending",
						block: null
					});
					forget.push(key);
				} else if (m.block <= head - this.overlap) {
					const { tag: _tag, data: _data, ...rest } = m;
					changed.push(rest);
				}
			}
			if (changed.length > 0) {
				const keep = recent.filter((r) => !forget.includes(r.k));
				state = await this.store.commit(state, {
					recent: keep,
					putMessages: changed
				});
				result.confirmed = result.confirmed.filter((k) => !forget.includes(k));
			}
			const pruned = prunePrekeys(state.account, this.now(), PREKEY_LIFETIME, registry?.signedPrekey);
			if (pruned.prekeys.length !== state.account.prekeys.length) state = await this.store.commit(state, { account: pruned });
			return result;
		});
	}
	watchMap(account) {
		const map = /* @__PURE__ */ new Map();
		for (const w of watchList(account)) map.set(w.tag, {
			peer: w.peer,
			sessionId: w.sessionId
		});
		return map;
	}
	/**
	* One log: the message if it is for this mailbox; null if it is not, or was refused by the
	* protocol for good; "later" if its sender cannot be judged yet. Chain failures are thrown,
	* so the log is tried again at the next sync.
	*/
	async read(account, log, head, watch, keyEvents, currentKeys) {
		if (!equal(log.tag, INIT_TAG)) {
			const hit = watch.get(toHex(log.tag));
			if (!hit) return null;
			const time = log.time ?? await this.chain.blockTime(log.block);
			try {
				return {
					incoming: receive(account, log.data, {
						rng: this.rng,
						now: time
					}, hit),
					time
				};
			} catch (e) {
				if (e instanceof MailError) return null;
				throw e;
			}
		}
		const opened = openInit(account, log.data);
		if (this.pause) await this.pause();
		if (opened === null) return null;
		if (!currentKeys.has(opened.sender)) currentKeys.set(opened.sender, await this.chain.currentKeys(opened.sender, head));
		const now = currentKeys.get(opened.sender) ?? null;
		let identityKey;
		if (now !== null && now.keysBlock < log.block) identityKey = now.identityKey;
		else {
			let events = keyEvents.get(opened.sender);
			if (!events) {
				events = await this.chain.keyEvents(opened.sender, head);
				keyEvents.set(opened.sender, events);
			}
			identityKey = identityAt(events, log.block, log.index);
		}
		if (identityKey === null) return log.block > head - this.overlap ? "later" : null;
		const time = log.time ?? await this.chain.blockTime(log.block);
		try {
			return {
				incoming: acceptInit(account, opened, {
					address: opened.sender,
					identityKey,
					current: now !== null && equal(now.identityKey, identityKey)
				}, {
					rng: this.rng,
					now: time
				}),
				time
			};
		} catch (e) {
			if (e instanceof MailError) return null;
			throw e;
		}
	}
	/**
	* Encrypts `text` for `peer` and stores it as pending. Returns what to submit to the
	* mailbox's `send(tag, data)`; if the submission fails, submit the same again later (the
	* stored message keeps both until it is seen on chain).
	*/
	prepareSend(peer, text) {
		return this.lock(async () => {
			const state = await this.mustLoad();
			if (state.account.keyVersion === 0) throw new MailError("not-set-up", "publish your oMail keys first");
			const content = encodeText(text);
			const to = peer.toLowerCase();
			const head = await this.chain.head();
			const [mine, theirs] = await Promise.all([this.chain.currentKeys(this.address, head), this.chain.currentKeys(to, head)]);
			if (mine === null || !equal(mine.identityKey, state.account.identity.publicKey)) throw new MailError("replaced", "oMail for this address was set up again elsewhere; this device can no longer send");
			if (theirs === null) throw new MailError("no-recipient-keys", "this address has not enabled oMail");
			const out = encryptTo(state.account, {
				address: to,
				...theirs
			}, content, {
				rng: this.rng,
				now: this.now()
			});
			const message = {
				id: logKey(out.tag, out.data),
				peer: to,
				direction: "out",
				content,
				time: this.now(),
				block: null,
				status: "pending",
				sessionId: out.sessionId,
				tag: out.tag,
				data: out.data
			};
			if (out.startedSession) message.newSession = true;
			await this.store.commit(state, {
				account: out.account,
				putMessages: [message]
			});
			return message;
		});
	}
	/**
	* To be called right before a stored pending message is submitted (possibly long after it
	* was written). Throws when it should not go out any more: "replaced" when this device no
	* longer holds the address's published identity, "stale-recipient" when the recipient has
	* changed its mail keys since the message was encrypted (it would be readable only by
	* whoever holds the old keys). Returns the message otherwise.
	*/
	async checkPending(id) {
		const state = await this.mustLoad();
		const m = await this.store.message(id);
		if (m === null || m.direction !== "out" || m.status !== "pending" || !m.tag || !m.data) throw new MailError("bad-input", "this message was already sent or discarded");
		const session = state.account.sessions.find((s) => s.peer === m.peer && s.id === m.sessionId);
		const head = await this.chain.head();
		const [mine, theirs] = await Promise.all([this.chain.currentKeys(this.address, head), this.chain.currentKeys(m.peer, head)]);
		if (mine === null || !equal(mine.identityKey, state.account.identity.publicKey)) throw new MailError("replaced", "oMail for this address was set up again elsewhere; this device can no longer send");
		if (theirs === null) throw new MailError("no-recipient-keys", "the recipient has switched oMail off since this message was written");
		if (!session || !equal(session.peerIdentityKey, theirs.identityKey)) throw new MailError("stale-recipient", "the recipient has changed their oMail keys since this message was written; discard it and write it again");
		return m;
	}
	/**
	* Gives up on an outgoing message that was never submitted. Only the local copy goes: if it
	* was submitted after all and is mined later, the recipient still gets it.
	*/
	discardPending(id) {
		return this.lock(async () => {
			const state = await this.mustLoad();
			const m = await this.store.message(id);
			if (m === null || m.direction !== "out" || m.status !== "pending") return;
			await this.store.commit(state, { delMessages: [id] });
		});
	}
	/** Whether `address` has mail keys in the registry right now. */
	async canReceive(address) {
		return await this.chain.currentKeys(address.toLowerCase()) !== null;
	}
	/** Removes the mailbox from this device: keys and mail are gone for good. */
	wipe() {
		return this.lock(() => this.store.wipe());
	}
	/** Outgoing messages not yet seen on chain, oldest first. */
	async pending() {
		return (await this.store.messages()).filter((m) => m.status === "pending").sort((a, b) => a.time - b.time);
	}
	/** The whole mailbox (keys, threads, mail) encrypted under `passphrase`. */
	exportBackup(passphrase, opts = {}) {
		return this.lock(async () => {
			const state = await this.mustLoad();
			const messages = await this.store.messages();
			return sealBackup({
				v: 1,
				address: this.address,
				context: this.context,
				state,
				messages
			}, passphrase, {
				rng: this.rng,
				...opts
			});
		});
	}
	/**
	* Replaces this device's mailbox with a backup. The backup must be of this address on this
	* chain and mailbox. Existing threads stay readable; the next message to each correspondent
	* starts a new thread, because the old ones may have moved on since the backup was made.
	* Refused when a mailbox exists here, unless `overwrite` is set.
	*/
	importBackup(file, passphrase, opts = {}) {
		return this.lock(async () => {
			const payload = await openBackup(file, passphrase);
			if (!isRecord(payload) || intOf(payload.v, "backup version") !== 1 || !Array.isArray(payload.messages)) throw new MailError("bad-format", "this backup file is not understood by this version");
			if (addressOf(payload.address, "backup address") !== this.address) throw new MailError("bad-input", "this backup belongs to another address");
			if (!equal(bytesOf(payload.context, "backup context"), this.context)) throw new MailError("bad-input", "this backup belongs to another network or mailbox");
			const state = stateOf(payload.state);
			if (state.account.address !== this.address || !equal(state.account.context, this.context)) throw new MailError("bad-format", "this backup file is inconsistent");
			const messages = payload.messages.map(messageOf);
			if (new Set(messages.map((m) => m.id)).size !== messages.length) throw new MailError("bad-format", "this backup file is damaged: a message appears twice");
			if (!opts.overwrite && await this.store.load() !== null) throw new MailError("conflict", "a mailbox already exists on this device");
			await this.store.replace({
				account: afterRestore(state.account),
				cursor: state.cursor,
				recent: state.recent
			}, messages);
		});
	}
};
// src/abi.ts
/**
* Hand-written ABI encoding and decoding for exactly the calls and events the package uses
* (docs/omail-format.md section 2.2). Selectors and topics are checked against viem in
* test/abi.test.ts (viem is a dev dependency only).
*/
var SELECTOR = {
	send: "4fdf7085",
	fee: "ddca3f43",
	maxFee: "bc063e1a",
	maxData: "a0b0607f",
	setKeys: "49713c67",
	keysOf: "0e959b29",
	maxExt: "b879d187"
};
var TOPIC = {
	mail: "58e247b30ba5ce52a01c5afd4a1271f60ce9e1de73153b8262a8546463625bfd",
	keysSet: "845b8cba45988d6b4890320dafeca580b9bdc28add339a47fe62254b5854d761",
	keysCleared: "53d6a5cecb0784270f7b88d9900b2a01483f955ca19895dcde7c77eb12c5b74a"
};
var WORD = 32;
var pad32 = (n) => Math.ceil(n / WORD) * WORD;
function uintWord(value) {
	let v = BigInt(value);
	const out = new Uint8Array(WORD);
	for (let i = 31; i >= 0; i--) {
		out[i] = Number(v & 255n);
		v >>= 8n;
	}
	return out;
}
function cat(...parts) {
	const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
	let at = 0;
	for (const p of parts) {
		out.set(p, at);
		at += p.length;
	}
	return out;
}
function tail(bytes) {
	const padded = new Uint8Array(pad32(bytes.length));
	padded.set(bytes);
	return cat(uintWord(bytes.length), padded);
}
function addressWord(address) {
	if (!/^0x[0-9a-fA-F]{40}$/.test(address)) throw new OmailError("bad-config", "not an address");
	const out = new Uint8Array(WORD);
	out.set(fromHex(address), 12);
	return out;
}
/** `send(bytes32 tag, bytes data)` call data. */
function encodeSend(tag, data) {
	if (tag.length !== 32) throw new OmailError("bad-config", "tag must be 32 bytes");
	return cat(fromHex(SELECTOR.send), tag, uintWord(64), tail(data));
}
/** `setKeys(bytes32 identityKey, bytes32 signedPrekey, bytes ext)` call data. */
function encodeSetKeys(identityKey, signedPrekey, ext) {
	if (identityKey.length !== 32 || signedPrekey.length !== 32) throw new OmailError("bad-config", "keys must be 32 bytes");
	return cat(fromHex(SELECTOR.setKeys), identityKey, signedPrekey, uintWord(96), tail(ext));
}
function encodeKeysOf(address) {
	return cat(fromHex(SELECTOR.keysOf), addressWord(address));
}
function hexOf(bytes) {
	return "0x" + toHex(bytes);
}
var bad = (what) => {
	throw new OmailError("rpc-bad-answer", `the node returned malformed data (${what})`);
};
/** Strict hex: `0x` + even number of hex digits. */
function bytesFromRpc(value, what) {
	if (typeof value !== "string" || !/^0x(?:[0-9a-fA-F]{2})*$/.test(value)) return bad(what);
	return fromHex(value);
}
function readUint(b, at, what) {
	if (at < 0 || at + WORD > b.length) return bad(what);
	let v = 0n;
	for (let i = 0; i < WORD; i++) v = v << 8n | BigInt(b[at + i]);
	return v;
}
function smallUint(b, at, max, what) {
	const v = readUint(b, at, what);
	if (v > max) return bad(what);
	return Number(v);
}
/** One ABI `bytes` value whose head offset word sits at `headAt`; the whole input must be consumed. */
function readBytes(b, headAt, base, what) {
	const start = base + smallUint(b, headAt, 65535n, what);
	const len = smallUint(b, start, 16777215n, what);
	const end = start + WORD + pad32(len);
	if (end !== b.length) return bad(what);
	for (let i = start + WORD + len; i < end; i++) if (b[i] !== 0) return bad(what);
	return b.slice(start + WORD, start + WORD + len);
}
/** `Mail(bytes32 indexed tag, bytes data)`: the log's data field is one ABI `bytes`. */
function decodeMailData(data) {
	if (smallUint(data, 0, 65535n, "mail offset") !== 32) return bad("mail offset");
	return readBytes(data, 0, 0, "mail data");
}
/** `keysOf(address)`: seven static words. Null when no keys are registered. */
function decodeKeysOf(result) {
	if (result.length !== 224) return bad("keysOf length");
	const identityKey = result.slice(0, 32);
	const zero = identityKey.every((x) => x === 0);
	const version = smallUint(result, 96, 4294967295n, "keysOf version");
	const keysBlock = smallUint(result, 128, BigInt(Number.MAX_SAFE_INTEGER), "keysOf block");
	smallUint(result, 160, 18446744073709551615n, "keysOf keysAt");
	smallUint(result, 192, 18446744073709551615n, "keysOf prekeyAt");
	if (zero) return null;
	return {
		identityKey,
		signedPrekey: result.slice(32, 64),
		extHash: result.slice(64, 96),
		version,
		keysBlock
	};
}
/** `KeysSet(address indexed account, uint32 version, bytes32 identityKey, bytes32 signedPrekey, bytes ext)` log data. */
function decodeKeysSetData(data) {
	if (data.length < 160) return bad("KeysSet length");
	if (smallUint(data, 96, 65535n, "KeysSet offset") !== 128) return bad("KeysSet offset");
	return {
		version: smallUint(data, 0, 4294967295n, "KeysSet version"),
		identityKey: data.slice(32, 64),
		signedPrekey: data.slice(64, 96),
		ext: readBytes(data, 96, 0, "KeysSet ext")
	};
}
function decodeUint256(result, what) {
	if (result.length !== WORD) return bad(what);
	return readUint(result, 0, what);
}
// src/fileKv.ts
/**
* A `KvBackend` (web/src/lib/mail/kv.ts) over ONE directory, for a server.
*
* Semantics are those of kv.idb.ts: `write` applies a whole batch or nothing, and refuses
* (returns false, which the store turns into "conflict") when the guard does not hold.
*
* Layout: `state.json` (the whole map, replaced atomically: write a temp file, fsync it,
* rename over the old one, fsync the directory) and `omail.lock` (one process at a time).
* File mode 0600, directory 0700; a directory that is group- or world-accessible is refused.
*
* Fail closed: a state file that cannot be read and validated stops the open (it is never
* replaced by an empty state), and a file that changed since this process last wrote or read
* it stops the next write ("never run two copies of one state").
*/
var STATE_FILE = "state.json";
var LOCK_FILE = "omail.lock";
var GUARD_FILE = "omail.lock.takeover";
var FORMAT = "omail-fskv-1";
var WINDOWS = process.platform === "win32";
/** Which PID namespace and boot this process runs in: a pid number means nothing outside them. */
function processIdentity() {
	const read = (f) => {
		try {
			return f().trim() || null;
		} catch {
			return null;
		}
	};
	return {
		pidNs: read(() => readlinkSync("/proc/self/ns/pid")),
		bootId: read(() => readFileSync("/proc/sys/kernel/random/boot_id", "utf8"))
	};
}
/** True only for ENOENT; any other failure (permissions, a dangling link...) is not "missing". */
function isMissing(path) {
	try {
		lstatSync(path);
		return false;
	} catch (e) {
		if (e.code === "ENOENT") return true;
		throw e;
	}
}
function alive(pid) {
	try {
		process.kill(pid, 0);
		return true;
	} catch (e) {
		return e.code === "EPERM";
	}
}
function fsyncDir(dir) {
	if (WINDOWS) return;
	const fd = openSync(dir, constants.O_RDONLY);
	try {
		fsyncSync(fd);
	} finally {
		closeSync(fd);
	}
}
function writeFileSynced(path, data, flags) {
	const fd = openSync(path, flags, 384);
	try {
		let buf = typeof data === "string" ? Buffer.from(data) : data;
		while (buf.length > 0) {
			const n = writeSync(fd, buf);
			buf = buf.subarray(n);
		}
		fsyncSync(fd);
	} finally {
		closeSync(fd);
	}
}
var sha = (b) => createHash("sha256").update(b).digest("hex");
var byKey = ([a], [b]) => a < b ? -1 : a > b ? 1 : 0;
var FileKv = class FileKv {
	dir;
	opts;
	entries = /* @__PURE__ */ new Map();
	gen = 0;
	/** Hash of the state file as this process last read or wrote it (null: no file yet). */
	known = null;
	lock = null;
	closed = false;
	tail = Promise.resolve();
	exitHook = () => this.releaseSync();
	constructor(dir, opts) {
		this.dir = dir;
		this.opts = opts;
	}
	/** Opens (creating it, 0700, if needed) the state directory and takes its process lock. */
	static async open(dir, opts = {}) {
		const kv = new FileKv(dir, opts);
		kv.prepareDir();
		if (opts.create !== true && isMissing(kv.path(STATE_FILE))) throw new OmailError("no-state", "the state directory has no mailbox state (empty directory: a volume not mounted, or the wrong path?). Nothing was created. For a first-time set-up open with create");
		kv.acquireLock();
		try {
			kv.load();
		} catch (e) {
			kv.releaseSync();
			throw e;
		}
		process.on("exit", kv.exitHook);
		return kv;
	}
	prepareDir() {
		if (isMissing(this.dir)) {
			if (this.opts.create !== true) throw new OmailError("no-state", "the state directory does not exist. If this is a first-time set-up, open with create (the example's --init); otherwise a volume is not mounted or the path is wrong, and nothing was created");
			mkdirSync(this.dir, {
				recursive: true,
				mode: 448
			});
			if (!WINDOWS) chmodSync(this.dir, 448);
		}
		let st;
		try {
			st = statSync(this.dir);
		} catch {
			throw new OmailError("state-dir-insecure", "the state path cannot be read (a dangling link, or no permission)");
		}
		if (!st.isDirectory()) throw new OmailError("state-dir-insecure", "the state path is not a directory");
		if (!WINDOWS) {
			if ((st.mode & 63) !== 0) throw new OmailError("state-dir-insecure", `the state directory is accessible to others (mode ${(st.mode & 511).toString(8)}); it holds the mailbox's secret keys. Run: chmod 700 <dir>`);
			if (typeof process.getuid === "function" && st.uid !== process.getuid()) throw new OmailError("state-dir-insecure", "the state directory belongs to another user");
		}
	}
	path(name) {
		return join(this.dir, name);
	}
	newLockInfo() {
		return {
			pid: process.pid,
			...processIdentity(),
			host: hostname(),
			token: randomBytes$1(16).toString("hex"),
			since: (/* @__PURE__ */ new Date()).toISOString()
		};
	}
	readLock() {
		let raw;
		try {
			raw = readFileSync(this.path(LOCK_FILE), "utf8");
		} catch (e) {
			if (e.code === "ENOENT") return null;
			throw e;
		}
		try {
			const v = JSON.parse(raw);
			if (typeof v.pid === "number" && typeof v.host === "string" && typeof v.token === "string") return {
				raw,
				info: v
			};
		} catch {}
		return {
			raw,
			info: null
		};
	}
	/**
	* A lock is stale only when it is certain that its owner is gone: same host, same PID
	* namespace, same boot, and the pid is not running. Anything else (another namespace or boot,
	* unreadable identity, no /proc, a reused pid, an unreadable file) counts as held.
	*/
	isStale(info) {
		if (info.host !== hostname()) return false;
		const me = processIdentity();
		if (me.pidNs === null || me.bootId === null) return false;
		if (info.pidNs !== me.pidNs || info.bootId !== me.bootId) return false;
		return !alive(info.pid);
	}
	heldError(info) {
		return new OmailError("state-locked", `this mailbox is in use by ${info ? `process ${info.pid} on ${info.host} since ${info.since}` : "another process (its lock file is unreadable)"}. Never run two copies of one mailbox state. This check only trusts a lock from the same host, PID namespace and boot (a recreated container or a reboot looks like another machine). If you have verified that no other copy of this mailbox is running anywhere (also on other hosts and in other containers), remove the lock by hand: rm ${this.path(LOCK_FILE)}`);
	}
	acquireLock() {
		const mine = this.newLockInfo();
		const text = JSON.stringify(mine);
		const create = () => {
			try {
				writeFileSynced(this.path(LOCK_FILE), text, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL);
				return true;
			} catch (e) {
				if (e.code === "EEXIST") return false;
				throw e;
			}
		};
		if (create()) {
			this.lock = mine;
			return;
		}
		const seen = this.readLock();
		if (seen === null) {
			if (create()) {
				this.lock = mine;
				return;
			}
			throw this.heldError(null);
		}
		if (seen.info === null || !this.isStale(seen.info)) throw this.heldError(seen.info);
		try {
			writeFileSynced(this.path(GUARD_FILE), String(process.pid), constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL);
		} catch (e) {
			if (e.code === "EEXIST") throw new OmailError("state-locked", `another process is taking over this mailbox's lock; try again, or delete ${this.path(GUARD_FILE)} if it is left over`);
			throw e;
		}
		try {
			const again = this.readLock();
			if (again !== null && again.raw !== seen.raw) throw this.heldError(again.info);
			if (again !== null) unlinkSync(this.path(LOCK_FILE));
			if (!create()) throw this.heldError(null);
			this.lock = mine;
		} finally {
			try {
				unlinkSync(this.path(GUARD_FILE));
			} catch {}
		}
	}
	lockStillOurs() {
		if (this.lock === null) return false;
		const now = this.readLock();
		return now !== null && now.info !== null && now.info.token === this.lock.token;
	}
	releaseSync() {
		if (this.lock === null) return;
		try {
			if (this.lockStillOurs()) unlinkSync(this.path(LOCK_FILE));
		} catch {}
		this.lock = null;
		process.off("exit", this.exitHook);
	}
	/** Releases the process lock. The object is unusable afterwards. */
	async close() {
		await this.tail.catch(() => void 0);
		this.closed = true;
		this.releaseSync();
	}
	load() {
		for (const name of readdirSync(this.dir)) if (name.startsWith(`${STATE_FILE}.tmp-`)) try {
			unlinkSync(this.path(name));
		} catch {}
		const file = this.path(STATE_FILE);
		if (isMissing(file)) {
			this.entries = /* @__PURE__ */ new Map();
			this.gen = 0;
			this.known = null;
			return;
		}
		const st = statSync(file);
		if (!WINDOWS && (st.mode & 63) !== 0) throw new OmailError("state-dir-insecure", "the state file is accessible to others; it holds the mailbox's secret keys. Run: chmod 600 on it");
		const raw = readFileSync(file);
		const disk = this.parseDisk(raw);
		this.entries = new Map(Object.entries(disk.entries));
		this.gen = disk.gen;
		this.known = sha(raw);
	}
	/** Parses and validates the whole file through the library's validators. */
	parseDisk(raw) {
		const corrupt = (why) => {
			throw new OmailError("state-corrupt", `the state file is damaged (${why}); it was not replaced. Restore it from a backup copy; never start from empty`);
		};
		let v;
		try {
			v = JSON.parse(raw.toString("utf8"));
		} catch {
			return corrupt("not JSON");
		}
		const d = v;
		if (typeof d !== "object" || d === null || d.format !== FORMAT || !Number.isSafeInteger(d.gen) || d.gen < 0) return corrupt("unknown format");
		if (typeof d.entries !== "object" || d.entries === null || Array.isArray(d.entries)) return corrupt("entries");
		const revs = /* @__PURE__ */ new Map();
		const states = /* @__PURE__ */ new Map();
		try {
			for (const [k, val] of Object.entries(d.entries)) {
				if (typeof val !== "string") return corrupt("value");
				if (k.endsWith("/state")) states.set(k.slice(0, -5), stateOf(parse(val)).rev);
				else if (k.endsWith("/rev")) revs.set(k.slice(0, -3), Number(val));
				else if (/\/m\/[^/]+$/.test(k)) messageOf(parse(val));
			}
		} catch (e) {
			if (e instanceof MailError) return corrupt(e.message);
			throw e;
		}
		for (const [ns, rev] of states) if (revs.get(ns) !== rev) return corrupt("revision does not match state");
		for (const ns of revs.keys()) if (!states.has(ns)) return corrupt("revision without state");
		return d;
	}
	async get(key) {
		this.assertOpen();
		return this.entries.get(key) ?? null;
	}
	async list(prefix) {
		this.assertOpen();
		return [...this.entries.entries()].filter(([k]) => k.startsWith(prefix)).sort(byKey);
	}
	write(batch) {
		const run = this.tail.then(() => this.writeNow(batch));
		this.tail = run.catch(() => void 0);
		return run;
	}
	assertOpen() {
		if (this.closed) throw new OmailError("closed", "the mailbox is closed");
	}
	writeNow(batch) {
		this.assertOpen();
		if (!this.lockStillOurs()) throw new OmailError("state-changed", "the process lock of this mailbox is gone; another process may be using it. Stopped");
		this.verifyUnchanged();
		if (batch.guard && (this.entries.get(batch.guard.key) ?? null) !== batch.guard.equals) return false;
		const next = new Map(this.entries);
		for (const k of batch.del ?? []) next.delete(k);
		for (const [k, v] of batch.put ?? []) next.set(k, v);
		const disk = {
			format: FORMAT,
			gen: this.gen + 1,
			entries: Object.fromEntries([...next.entries()].sort(byKey))
		};
		const bytes = Buffer.from(JSON.stringify(disk));
		const final = this.path(STATE_FILE);
		const temp = `${final}.tmp-${process.pid}-${randomBytes$1(4).toString("hex")}`;
		const cleanup = () => {
			try {
				unlinkSync(temp);
			} catch {}
		};
		try {
			writeFileSynced(temp, bytes, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL);
		} catch (e) {
			cleanup();
			throw e;
		}
		this.opts.crashPoint?.("temp-written");
		try {
			renameSync(temp, final);
		} catch (e) {
			cleanup();
			throw e;
		}
		this.entries = next;
		this.gen = disk.gen;
		this.known = sha(bytes);
		this.opts.crashPoint?.("renamed");
		fsyncDir(this.dir);
		return true;
	}
	/** The file must be exactly what this process last read or wrote. */
	verifyUnchanged() {
		const file = this.path(STATE_FILE);
		let raw = null;
		try {
			raw = readFileSync(file);
		} catch (e) {
			if (e.code !== "ENOENT") throw e;
		}
		if ((raw === null ? null : sha(raw)) !== this.known) throw new OmailError("state-changed", "the state file was changed or replaced while this process was using it (a restored old copy, or a second process). Stopped");
	}
};
// src/rpcChain.ts
/**
* `MailChain` over plain JSON-RPC (`fetch`, no viem), for a server. Same contract as the web
* app's adapter (web/src/lib/mail/rpcChain.ts): every answer is complete or the call throws;
* registry state is read at an explicit block; the registry's `ext` is checked against the
* `extHash` the contract stores; logs come back in chain order.
*
* The RPC endpoint is the caller's: there is no default URL. Requests go out one at a time.
* Errors never contain the URL (it often carries an API key).
*/
/** Ethereum mainnet, docs/omail-format.md section 2.1. */
var MAINNET = {
	chainId: 1,
	mailbox: "0x723dEeB5003A53e465a3Ed36fCbF8dDccF4c8a01",
	registry: "0x58571DEa7E5Ad68A7f4B9d6E9F8f3b4843d9a26E",
	deploymentBlock: 26472171
};
/** The node answered with a JSON-RPC error. */
var RpcError = class extends OmailError {
	rpcCode;
	constructor(rpcCode, text) {
		super("rpc-error", `the node answered with an error (${rpcCode}): ${text.slice(0, 200)}`);
		this.rpcCode = rpcCode;
	}
};
/** True for a node's refusal that a smaller block range can fix. */
function isRangeTooLarge(code, message) {
	if (/rate|credit|throttl|too many requests|quota/i.test(message)) return false;
	if (code === -32005) return true;
	return /too (many|large|wide)|exceed|more than \d+ results|response size|range (is )?too|block range|limit/i.test(message);
}
function isStaleSocket(e) {
	const code = e?.cause?.code;
	return code === "ECONNRESET" || code === "EPIPE" || code === "UND_ERR_SOCKET";
}
var LOCAL_HOSTS = /* @__PURE__ */ new Set([
	"localhost",
	"127.0.0.1",
	"[::1]"
]);
var DEFAULT_TIMEOUT = 2e4;
var DEFAULT_MAX_RESPONSE = 16777216;
function quantity(value, what) {
	if (typeof value !== "string" || !/^0x(0|[1-9a-fA-F][0-9a-fA-F]*)$/.test(value)) throw new OmailError("rpc-bad-answer", `the node returned a malformed number (${what})`);
	const n = BigInt(value);
	if (n > BigInt(Number.MAX_SAFE_INTEGER)) throw new OmailError("rpc-bad-answer", `the node returned an implausible number (${what})`);
	return Number(n);
}
var hexQuantity = (n) => "0x" + n.toString(16);
var JsonRpcMailChain = class {
	params;
	url;
	timeoutMs;
	maxBytes;
	maxSpan;
	doFetch;
	mailbox;
	registry;
	nextId = 1;
	queue = Promise.resolve();
	chainChecked = false;
	exts = /* @__PURE__ */ new Map();
	times = /* @__PURE__ */ new Map();
	constructor(opts) {
		let u;
		try {
			u = new URL(opts.url);
		} catch {
			throw new OmailError("bad-config", "the RPC address is not a valid URL");
		}
		const local = LOCAL_HOSTS.has(u.hostname);
		if (u.protocol !== "https:" && !(u.protocol === "http:" && opts.allowHttpForLocalhost === true && local)) throw new OmailError("bad-config", "the RPC address must be https (http only for localhost, with allowHttpForLocalhost)");
		this.url = u.toString();
		this.params = opts.chain ?? MAINNET;
		this.mailbox = this.params.mailbox.toLowerCase();
		this.registry = this.params.registry.toLowerCase();
		this.timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT;
		this.maxBytes = opts.maxResponseBytes ?? DEFAULT_MAX_RESPONSE;
		this.maxSpan = opts.maxLogSpan ?? 1e4;
		this.doFetch = opts.fetch ?? fetch;
		if (!(this.timeoutMs > 0) || !(this.maxBytes > 0) || !Number.isInteger(this.maxSpan) || this.maxSpan < 1) throw new OmailError("bad-config", "bad RPC limits");
	}
	/** One JSON-RPC call, serialised behind the previous one. */
	call(method, params) {
		const run = this.queue.then(() => this.send(method, params));
		this.queue = run.catch(() => void 0);
		return run;
	}
	async send(method, params) {
		const id = this.nextId++;
		const ctrl = new AbortController();
		let tooLarge = false;
		const timer = setTimeout(() => ctrl.abort(), this.timeoutMs);
		let text;
		try {
			let res;
			const request = () => this.doFetch(this.url, {
				method: "POST",
				headers: {
					"content-type": "application/json",
					accept: "application/json"
				},
				body: JSON.stringify({
					jsonrpc: "2.0",
					id,
					method,
					params
				}),
				signal: ctrl.signal,
				redirect: "error"
			});
			try {
				try {
					res = await request();
				} catch (e) {
					if (!isStaleSocket(e) || ctrl.signal.aborted) throw e;
					res = await request();
				}
			} catch (e) {
				throw this.transportError(e, ctrl.signal.aborted);
			}
			if (!res.ok) {
				await res.body?.cancel().catch(() => void 0);
				throw new OmailError("rpc-error", `the RPC endpoint answered HTTP ${res.status}`);
			}
			if (Number(res.headers.get("content-length") ?? "0") > this.maxBytes) {
				await res.body?.cancel().catch(() => void 0);
				throw new OmailError("rpc-too-large", "the RPC answer is larger than the allowed size");
			}
			try {
				text = await this.readBody(res, () => {
					tooLarge = true;
					ctrl.abort();
				});
			} catch (e) {
				if (tooLarge) throw new OmailError("rpc-too-large", "the RPC answer is larger than the allowed size");
				throw this.transportError(e, ctrl.signal.aborted);
			}
		} finally {
			clearTimeout(timer);
		}
		let body;
		try {
			body = JSON.parse(text);
		} catch {
			throw new OmailError("rpc-bad-answer", "the RPC endpoint did not answer with JSON");
		}
		if (typeof body !== "object" || body === null || Array.isArray(body)) throw new OmailError("rpc-bad-answer", "the RPC endpoint answered with an unexpected shape");
		const r = body;
		if (r.id !== id) throw new OmailError("rpc-bad-answer", "the RPC answer does not match the request");
		if (r.error !== void 0 && r.error !== null) {
			const e = r.error;
			throw new RpcError(typeof e.code === "number" ? e.code : 0, typeof e.message === "string" ? e.message : "");
		}
		if (!("result" in r)) throw new OmailError("rpc-bad-answer", "the RPC answer has no result");
		return r.result;
	}
	async readBody(res, onTooLarge) {
		if (!res.body) return "";
		const reader = res.body.getReader();
		const chunks = [];
		let size = 0;
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			size += value.length;
			if (size > this.maxBytes) {
				onTooLarge();
				await reader.cancel().catch(() => void 0);
				throw new Error("too large");
			}
			chunks.push(value);
		}
		return new TextDecoder().decode(Buffer.concat(chunks));
	}
	/** A fetch failure, without its message: it may contain the address. */
	transportError(e, aborted) {
		if (aborted) return new OmailError("rpc-timeout", "the RPC endpoint did not answer in time");
		if (e instanceof OmailError) return e;
		const cause = e?.cause?.code;
		return new OmailError("rpc-error", `the RPC request failed${typeof cause === "string" ? ` (${cause})` : ""}`);
	}
	/** Refuses any node that is not on the expected chain. Asked once, then remembered. */
	async ensureChain(recheck = false) {
		if (this.chainChecked && !recheck) return;
		const id = quantity(await this.call("eth_chainId", []), "chain id");
		if (id !== this.params.chainId) throw new OmailError("wrong-chain", `the RPC endpoint is on chain ${id}, expected ${this.params.chainId}`);
		this.chainChecked = true;
	}
	async ethCall(to, data, atBlock) {
		const tag = atBlock === void 0 ? "latest" : hexQuantity(atBlock);
		return bytesFromRpc(await this.call("eth_call", [{
			to,
			data: hexOf(data)
		}, tag]), "eth_call result");
	}
	/** One eth_getLogs, halved while the node says the answer is too large. */
	async logsIn(address, topics, from, to) {
		let raw;
		try {
			raw = await this.call("eth_getLogs", [{
				address,
				topics,
				fromBlock: hexQuantity(from),
				toBlock: hexQuantity(to)
			}]);
		} catch (e) {
			if (e instanceof RpcError && from < to && isRangeTooLarge(e.rpcCode, e.message)) {
				const mid = Math.floor((from + to) / 2);
				return [...await this.logsIn(address, topics, from, mid), ...await this.logsIn(address, topics, mid + 1, to)];
			}
			throw e;
		}
		if (!Array.isArray(raw)) throw new OmailError("rpc-bad-answer", "eth_getLogs did not return a list");
		const out = [];
		for (const item of raw) {
			const l = item;
			if (typeof l !== "object" || l === null) throw new OmailError("rpc-bad-answer", "a log is malformed");
			if (l.removed === true) continue;
			if (typeof l.address !== "string" || l.address.toLowerCase() !== address) throw new OmailError("rpc-bad-answer", "a log from another contract was returned");
			const block = quantity(l.blockNumber, "log block");
			const index = quantity(l.logIndex, "log index");
			if (block < from || block > to) throw new OmailError("rpc-bad-answer", "a log outside the requested range was returned");
			if (!Array.isArray(l.topics) || l.topics.some((t) => typeof t !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(t))) throw new OmailError("rpc-bad-answer", "a log has malformed topics");
			out.push({
				block,
				index,
				topics: l.topics.map((t) => t.toLowerCase()),
				data: bytesFromRpc(l.data, "log data")
			});
		}
		return out;
	}
	/** Logs in [from, to], in chain order, one request at a time, at most `maxSpan` blocks each. */
	async logs(address, topics, from, to) {
		const out = [];
		for (let start = from; start <= to; start += this.maxSpan) {
			const end = Math.min(to, start + this.maxSpan - 1);
			out.push(...await this.logsIn(address, topics, start, end));
		}
		out.sort((a, b) => a.block - b.block || a.index - b.index);
		for (let i = 1; i < out.length; i++) if (out[i].block === out[i - 1].block && out[i].index === out[i - 1].index) throw new OmailError("rpc-bad-answer", "the node returned the same log twice");
		return out;
	}
	async head() {
		await this.ensureChain();
		return quantity(await this.call("eth_blockNumber", []), "block number");
	}
	async mailLogs(from, to) {
		await this.ensureChain();
		const first = Math.max(from, this.params.deploymentBlock);
		if (first > to) return [];
		return (await this.logs(this.mailbox, [`0x${TOPIC.mail}`], first, to)).map((l) => {
			if (l.topics.length !== 2 || l.topics[0] !== `0x${TOPIC.mail}`) throw new OmailError("rpc-bad-answer", "a mail log has the wrong topics");
			return {
				block: l.block,
				index: l.index,
				tag: fromHex(l.topics[1]),
				data: decodeMailData(l.data)
			};
		});
	}
	async currentKeys(address, atBlock) {
		await this.ensureChain();
		const account = address.toLowerCase();
		if (atBlock !== void 0 && atBlock < this.params.deploymentBlock) return null;
		const k = decodeKeysOf(await this.ethCall(this.registry, encodeKeysOf(account), atBlock));
		if (k === null) return null;
		if (atBlock !== void 0 && k.keysBlock > atBlock) throw new OmailError("rpc-bad-answer", "the registry answered with keys from a later block");
		const cacheKey = `${account}:${k.version}:${k.keysBlock}`;
		let ext = this.exts.get(cacheKey);
		if (ext === void 0) {
			const topics = [`0x${TOPIC.keysSet}`, "0x" + toHex(addressWord(account))];
			const found = (await this.logs(this.registry, topics, k.keysBlock, k.keysBlock)).map((l) => decodeKeysSetData(l.data)).filter((d) => d.version === k.version);
			const last = found[found.length - 1];
			if (!last) throw new OmailError("rpc-bad-answer", "oMail registry: the keys event of this address was not found");
			ext = last.ext;
		}
		if (toHex(keccak_256(ext)) !== toHex(k.extHash)) {
			this.exts.delete(cacheKey);
			throw new OmailError("rpc-bad-answer", "oMail registry: the keys event does not match the contract");
		}
		if (this.exts.size >= 512) this.exts.delete(this.exts.keys().next().value);
		this.exts.set(cacheKey, ext);
		let kemPublicKey;
		try {
			kemPublicKey = decodeExt(ext);
		} catch (e) {
			if (e instanceof MailError) return null;
			throw e;
		}
		return {
			identityKey: k.identityKey,
			signedPrekey: k.signedPrekey,
			kemPublicKey,
			version: k.version,
			keysBlock: k.keysBlock
		};
	}
	/** The identity key the registry holds for `address` at `atBlock`, whatever its key extension; null when none. */
	async rawIdentity(address, atBlock) {
		await this.ensureChain();
		if (atBlock < this.params.deploymentBlock) return null;
		return decodeKeysOf(await this.ethCall(this.registry, encodeKeysOf(address.toLowerCase()), atBlock))?.identityKey ?? null;
	}
	async keyEvents(address, upTo) {
		if (await this.head() < upTo) throw new OmailError("rpc-bad-answer", "oMail registry: the node has not reached the block asked for");
		const account = address.toLowerCase();
		if (upTo < this.params.deploymentBlock) return [];
		const topics = [[`0x${TOPIC.keysSet}`, `0x${TOPIC.keysCleared}`], "0x" + toHex(addressWord(account))];
		return (await this.logs(this.registry, topics, this.params.deploymentBlock, upTo)).map((l) => {
			if (l.topics[0] === `0x${TOPIC.keysSet}`) return {
				block: l.block,
				index: l.index,
				kind: "set",
				identityKey: decodeKeysSetData(l.data).identityKey
			};
			if (l.topics[0] === `0x${TOPIC.keysCleared}`) return {
				block: l.block,
				index: l.index,
				kind: "cleared",
				identityKey: null
			};
			throw new OmailError("rpc-bad-answer", "a registry log has unexpected topics");
		});
	}
	async blockTime(block) {
		await this.ensureChain();
		const known = this.times.get(block);
		if (known !== void 0) return known;
		const b = await this.call("eth_getBlockByNumber", [hexQuantity(block), false]);
		if (typeof b !== "object" || b === null) throw new OmailError("rpc-bad-answer", "the node does not have that block");
		if (quantity(b.number, "block number") !== block) throw new OmailError("rpc-bad-answer", "the node returned another block");
		const time = quantity(b.timestamp, "block time");
		if (this.times.size >= 512) this.times.delete(this.times.keys().next().value);
		this.times.set(block, time);
		return time;
	}
	/** The mailbox's current fee per message, in wei, as of `atBlock` (default: latest). */
	async fee(atBlock) {
		await this.ensureChain();
		return decodeUint256(await this.ethCall(this.mailbox, Uint8Array.from(Buffer.from(SELECTOR.fee, "hex")), atBlock), "fee");
	}
	/**
	* Checks, at the current head block, that the two addresses really are the mail contracts
	* (`MAX_DATA` 8192, `MAX_FEE` 1e14, `MAX_EXT` 4096; docs/omail-format.md section 2.2).
	*/
	async verifyContracts() {
		const block = await this.head();
		const sel = (hex) => Uint8Array.from(Buffer.from(hex, "hex"));
		let got;
		try {
			got = [
				decodeUint256(await this.ethCall(this.mailbox, sel(SELECTOR.maxData), block), "MAX_DATA"),
				decodeUint256(await this.ethCall(this.mailbox, sel(SELECTOR.maxFee), block), "MAX_FEE"),
				decodeUint256(await this.ethCall(this.registry, sel(SELECTOR.maxExt), block), "MAX_EXT")
			];
		} catch (e) {
			if (e instanceof RpcError && /revert|execution|invalid opcode/i.test(e.message) || e instanceof OmailError && e.code === "rpc-bad-answer") throw new OmailError("contracts-mismatch", "the configured oMail contracts do not answer as expected");
			throw e;
		}
		if (got[0] !== 8192n || got[1] !== 100000000000000n || got[2] !== 4096n) throw new OmailError("contracts-mismatch", "the configured oMail contracts do not answer as expected");
	}
};
// src/mailbox.ts
/**
* The public API: one oMail mailbox of one Ethereum address, run from a server.
*
* Thin over the shared library's `MailEngine` (the web app's own code). This package holds no
* wallet key: every transaction is returned as `{to, data, value}` for the caller to sign and
* submit. There are no timers: the caller schedules `sync()` (cron, `setInterval`, systemd).
*/
/**
* The rule by which a reply's handled mark rides along: only a batch that stores an OUTGOING
* PENDING message addressed to `peer` under `ns` matches; it returns that message's store key.
* Every other batch (a sync commit, an account-only commit, a message to someone else) is null.
* @internal exported for tests
*/
function matchReplyBatch(ns, peer, batch) {
	for (const [k, v] of batch.put ?? []) {
		if (!k.startsWith(ns + "m/")) continue;
		let m;
		try {
			m = JSON.parse(v);
		} catch {
			continue;
		}
		if (m.direction === "out" && m.status === "pending" && m.peer === peer) return k;
	}
	return null;
}
/** Wraps the file store so one extra put can ride in the engine's next guarded commit. */
/** @internal exported for tests */
var RidingKv = class {
	inner;
	hook = null;
	constructor(inner) {
		this.inner = inner;
	}
	get(key) {
		return this.inner.get(key);
	}
	list(prefix) {
		return this.inner.list(prefix);
	}
	write(batch) {
		const hook = this.hook;
		if (hook && batch.guard) {
			const extra = hook(batch);
			if (extra !== null) {
				this.hook = null;
				return this.inner.write({
					...batch,
					put: [...batch.put ?? [], ...extra]
				});
			}
		}
		return this.inner.write(batch);
	}
};
var Mailbox = class Mailbox {
	address;
	file;
	kv;
	ns;
	store;
	engine;
	chain;
	verified = false;
	ops = Promise.resolve();
	constructor(address, file, kv, ns, store, engine, chain) {
		this.address = address;
		this.file = file;
		this.kv = kv;
		this.ns = ns;
		this.store = store;
		this.engine = engine;
		this.chain = chain;
	}
	/**
	* Opens the state directory (taking its process lock: a second process on the same
	* directory fails with `state-locked`) and prepares the RPC client. Makes no network request.
	* Call `close()` when done.
	*/
	static async open(opts) {
		if (!/^0x[0-9a-fA-F]{40}$/.test(opts.address)) throw new OmailError("bad-config", "address is not an Ethereum address");
		const address = opts.address.toLowerCase();
		const params = opts.chain ?? MAINNET;
		const chain = new JsonRpcMailChain({
			url: opts.rpcUrl,
			chain: params,
			allowHttpForLocalhost: opts.allowHttpForLocalhost,
			timeoutMs: opts.requestTimeoutMs,
			maxResponseBytes: opts.maxResponseBytes,
			maxLogSpan: opts.maxLogSpan,
			fetch: opts.fetch
		});
		const context = mailContext(params.chainId, params.mailbox);
		const file = await FileKv.open(opts.stateDir, {
			...opts.fileKv,
			create: opts.create === true
		});
		const kv = new RidingKv(file);
		try {
			const ns = `mail/${toHex(context)}/${address}/`;
			if ((await file.list("mail/")).some(([k]) => !k.startsWith(ns))) throw new OmailError("state-foreign", "this state directory belongs to another address or network");
			const store = new MailStore(kv, address, context);
			const engine = new MailEngine({
				store,
				chain,
				address,
				context,
				rng: opts.rng,
				now: opts.now,
				overlap: opts.overlap,
				chunk: opts.chunk
			});
			return new Mailbox(address, file, kv, ns, store, engine, chain);
		} catch (e) {
			await file.close();
			throw e;
		}
	}
	/**
	* Restores a mailbox from a backup file made by `exportBackup` (or by the web app's
	* "Export"), into `opts.stateDir`. Every thread is marked "never send again": the next
	* message to each correspondent starts a new thread (`afterRestore`), because the live
	* threads may have moved on since the backup. Then make the registry publish keys you
	* hold: `status().keysCurrent`. If the registry holds keys this state does not, `prepareRotation()`
	* and `prepareRegistration()` refuse (`would-replace`) rather than overwrite them.
	*/
	static async importBackup(opts, file, passphrase, more = {}) {
		const mailbox = await Mailbox.open({
			...opts,
			create: true
		});
		try {
			await mailbox.engine.importBackup(file, passphrase, more);
			return mailbox;
		} catch (e) {
			await mailbox.close();
			throw e;
		}
	}
	/** Releases the process lock. */
	close() {
		return this.file.close();
	}
	get mailboxAddress() {
		return this.chain.params.mailbox;
	}
	/** Chain id check and contract sanity check, once per process, before the first network use. */
	async ready() {
		if (this.verified) return;
		await this.chain.ensureChain();
		await this.chain.verifyContracts();
		this.verified = true;
	}
	status() {
		return this.serial(async () => {
			await this.ready();
			const state = await this.store.load();
			const registration = await this.engine.registration();
			return {
				address: this.address,
				chainId: this.chain.params.chainId,
				setUp: state !== null,
				registration,
				keysCurrent: registration === "ok",
				cursor: state?.cursor ?? null,
				pendingOutgoing: (await this.engine.pending()).length,
				rotationDue: await this.engine.rotationDue()
			};
		});
	}
	/**
	* Makes the mailbox keys (once; the same keys are returned until they are published) and
	* returns the registry `setKeys` transaction. THE CALLER signs it and sends it FROM THE
	* MAILBOX ADDRESS (`tx.from`): only that account can publish its keys, and this package
	* holds no wallet key. Returns null when the registry already publishes exactly these keys.
	* Throws `would-replace` when the registry holds ANOTHER identity for this address (a wrong or
	* empty state directory would otherwise destroy the real mailbox), unless `replaceExisting`.
	*/
	prepareRegistration(opts = {}) {
		return this.serial(async () => {
			await this.ready();
			const keys = await this.engine.create();
			const registration = await this.engine.registration();
			if (registration === "ok") return null;
			await this.guardForeignIdentity(registration === "replaced", opts.replaceExisting === true);
			return this.setKeysTx(keys);
		});
	}
	/** Checks the registry against the keys held here and records the key version. Call after the `setKeys` transaction is mined. */
	confirmRegistration() {
		return this.serial(async () => {
			await this.ready();
			return this.engine.registration();
		});
	}
	/**
	* Shared by `prepareRegistration` and `prepareRotation`: a `setKeys` from this address replaces
	* whatever identity the registry holds, so it is refused (`would-replace`) when the RAW identity
	* at the head (whatever its key extension: an unreadable one still belongs to someone) is not
	* this state's, unless `replaceExisting`. A failing read is an error, never a pass.
	*/
	async guardForeignIdentity(knownReplaced, replaceExisting) {
		if (replaceExisting) return;
		const state = await this.store.load();
		const onChain = await this.chain.rawIdentity(this.address, await this.chain.head());
		const foreign = onChain !== null && (state === null || !equal(onChain, state.account.identity.publicKey));
		if (knownReplaced || foreign) throw new OmailError("would-replace", "the key registry already holds a different identity for this address; publishing these keys would overwrite it and kill that mailbox. If the state directory is the wrong or a new one (or an old backup was restored), stop. Only if you really mean to take the address over, pass { replaceExisting: true }");
	}
	setKeysTx(keys) {
		return {
			from: this.address,
			to: this.chain.params.registry,
			data: hexOf(encodeSetKeys(keys.identityKey, keys.signedPrekey, keys.ext)),
			value: 0n
		};
	}
	/** True when the newest prekeys are older than 30 days (rotation is optional; it limits what a stolen prekey exposes). */
	rotationDue() {
		return this.serial(async () => {
			return this.engine.rotationDue();
		});
	}
	/** The `setKeys` transaction with fresh prekeys, to be sent from the mailbox address. Then `confirmRegistration()`. Throws `would-replace` if the registry holds another identity (e.g. after restoring an old backup), unless `replaceExisting`. */
	prepareRotation(opts = {}) {
		return this.serial(async () => {
			await this.ready();
			if (await this.store.load() !== null) await this.guardForeignIdentity(false, opts.replaceExisting === true);
			return this.setKeysTx(await this.engine.prepareRotation());
		});
	}
	/**
	* Reads the chain from where the last run stopped and returns the new messages, oldest
	* first. Each message is stored (with its advanced keys) before it is returned, so a crash
	* after this call returns cannot lose it: see `unhandled()`.
	*
	* Fails closed: when the registry shows another identity for this address (someone else
	* enabled mail there), it throws `replaced` instead of continuing.
	*/
	sync() {
		return this.serial(async () => {
			await this.ready();
			await this.chain.ensureChain(true);
			if (await this.engine.registration() === "replaced") throw new OmailError("replaced", "the key registry holds another identity for this address; this state directory must not be used any more");
			return (await this.engine.sync()).received.map(describe);
		});
	}
	/** Every incoming message not yet marked handled, oldest first. */
	unhandled() {
		return this.serial(async () => {
			const handled = await this.handledSet();
			return (await this.engine.messages()).filter((m) => m.direction === "in" && !handled.has(m.id)).sort((a, b) => a.time - b.time || (a.id < b.id ? -1 : 1)).map(describe);
		});
	}
	/** Runs `fn` after every earlier handled-list update of this process (the note is read, changed and written back). */
	serial(fn) {
		const run = this.ops.then(fn, fn);
		this.ops = run.catch(() => void 0);
		return run;
	}
	/**
	* Marks messages as dealt with. The list is kept forever (an old message must never come
	* back as unhandled and be answered again). Prefer `prepareReply` for replies.
	*/
	markHandled(...ids) {
		return this.serial(async () => {
			for (let attempt = 0; attempt < 5; attempt++) {
				const key = this.ns + "n/handled";
				const text = await this.kv.get(key);
				const handled = parseHandled(text);
				for (const id of ids) handled.add(id);
				if (await this.kv.write({
					guard: {
						key,
						equals: text
					},
					put: [[key, JSON.stringify([...handled])]]
				})) return;
			}
			throw new OmailError("state-changed", "the list of handled messages kept changing");
		});
	}
	async handledSet() {
		return parseHandled(await this.kv.get(this.ns + "n/handled"));
	}
	/**
	* Encrypts `text` for `to` and STORES the message (with the exact bytes to submit) before
	* returning, as the protocol requires. Returns the transaction for the caller to sign and
	* submit from any funded account; `value` is the mailbox fee, read now. If submission fails
	* or the process dies, the same bytes are in `pending()`: submit those, never prepare again.
	* Costs gas plus the fee for every message. Throws if `to` has not enabled oMail.
	*/
	prepareSend(to, text) {
		return this.serial(async () => {
			await this.ready();
			if (!/^0x[0-9a-fA-F]{40}$/.test(to)) throw new MailError("bad-input", "recipient is not an Ethereum address");
			const stored = await this.engine.prepareSend(to, text);
			return {
				...await this.txFor(stored),
				id: stored.id,
				newThread: stored.newSession === true
			};
		});
	}
	/**
	* Answers the incoming message `messageId` with `text`, safely across crashes: the encrypted
	* reply (with its exact bytes) AND the "handled" mark are written in ONE atomic file write, so
	* there is never a reply without the mark or a mark without the reply. Idempotent by message
	* id: a second call returns the existing pending transaction (same bytes) instead of writing
	* another reply; once that reply has been seen on chain it throws `already-replied`.
	* Otherwise as `prepareSend`.
	*/
	async prepareReply(messageId, text) {
		await this.ready();
		return this.serial(async () => {
			const incoming = (await this.engine.messages()).find((m) => m.id === messageId && m.direction === "in");
			if (!incoming) throw new MailError("bad-input", "no incoming message with this id");
			const replyKey = this.ns + "n/reply/" + messageId;
			const prior = await this.kv.get(replyKey);
			if (prior !== null) {
				const existing = (await this.engine.pending()).find((m) => m.id === prior);
				if (!existing) throw new OmailError("already-replied", "this message was already answered, and that reply is no longer pending");
				return {
					...await this.txFor(existing),
					id: existing.id,
					newThread: existing.newSession === true
				};
			}
			const handled = await this.handledSet();
			handled.add(messageId);
			let consumed = false;
			const markKey = this.ns + "n/handled";
			this.kv.hook = (batch) => {
				const k = matchReplyBatch(this.ns, incoming.peer, batch);
				if (k === null) return null;
				consumed = true;
				return [[markKey, JSON.stringify([...handled])], [replyKey, k.slice((this.ns + "m/").length)]];
			};
			let stored;
			try {
				stored = await this.engine.prepareSend(incoming.peer, text);
			} finally {
				this.kv.hook = null;
			}
			if (!consumed) {
				const again = await this.handledSet();
				again.add(messageId);
				await this.kv.write({ put: [[markKey, JSON.stringify([...again])], [replyKey, stored.id]] });
			}
			return {
				...await this.txFor(stored),
				id: stored.id,
				newThread: stored.newSession === true
			};
		});
	}
	async txFor(m) {
		return {
			to: this.mailboxAddress,
			data: hexOf(encodeSend(m.tag, m.data)),
			value: await this.chain.fee()
		};
	}
	/** Messages prepared but not yet seen on chain, oldest first. No network. */
	pending() {
		return this.serial(async () => {
			return (await this.engine.pending()).filter((m) => m.tag && m.data).map((m) => ({
				id: m.id,
				to: m.peer,
				time: m.time,
				data: hexOf(encodeSend(m.tag, m.data))
			}));
		});
	}
	/**
	* The transaction for resubmitting a pending message: the SAME bytes, the fee read now.
	* Throws `replaced` / `no-recipient-keys` / `stale-recipient` when it should no longer go out
	* (the recipient changed keys: `discardPending` it and write it again).
	*/
	transactionFor(id) {
		return this.serial(async () => {
			await this.ready();
			return this.txFor(await this.engine.checkPending(id));
		});
	}
	/** Gives up on a message that was never submitted. */
	discardPending(id) {
		return this.serial(async () => {
			await this.engine.discardPending(id);
			const notes = (await this.kv.list(this.ns + "n/reply/")).filter(([, v]) => v === id).map(([k]) => k);
			if (notes.length > 0) await this.kv.write({ del: notes });
		});
	}
	/** The whole mailbox (keys, threads, mail) encrypted under `passphrase` (min. 8 characters). */
	exportBackup(passphrase) {
		return this.serial(() => this.engine.exportBackup(passphrase));
	}
};
function parseHandled(text) {
	if (text === null) return /* @__PURE__ */ new Set();
	let v;
	try {
		v = JSON.parse(text);
	} catch {
		throw new OmailError("state-corrupt", "the list of handled messages is damaged");
	}
	if (!Array.isArray(v) || v.some((x) => typeof x !== "string")) throw new OmailError("state-corrupt", "the list of handled messages is damaged");
	return new Set(v);
}
function describe(m) {
	const c = decodeContent(m.content);
	return {
		id: m.id,
		from: m.peer,
		text: c.kind === "text" ? c.text : null,
		unknown: c.kind === "unknown" ? { type: c.type } : null,
		time: m.time,
		block: m.block ?? 0,
		threadId: m.sessionId,
		firstContact: m.newSession === true,
		senderIsCurrentIdentity: m.staleIdentity !== true,
		identityChanged: m.identityChanged === true
	};
}
export { FileKv, JsonRpcMailChain, MAINNET, MailError, Mailbox, OmailError, RpcError };
