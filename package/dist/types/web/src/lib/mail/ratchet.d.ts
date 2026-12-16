/**
 * ONS Mail protocol, Double Ratchet with header encryption.
 *
 * Follows "The Double Ratchet Algorithm" (Signal, revision 1), section 4 "Double Ratchet with
 * header encryption", with these choices:
 *   - KDF_RK_HE: HKDF-SHA-256(salt = root key, ikm = DH output) -> root key, chain key, next
 *     header key;
 *   - KDF_CK: HMAC-SHA-256(chain key, 0x01) = message key, (chain key, 0x02) = next chain key;
 *   - header and body: XChaCha20-Poly1305 with a RANDOM 24-byte nonce carried in the message.
 *     A message key is used once in normal operation; the random nonce keeps a state that was
 *     rolled back (a restored backup) from repeating a (key, nonce) pair;
 *   - every message has a public 32-byte tag derived from the header key and the message
 *     number, so the receiver can find its mail without the chain naming a recipient.
 *
 * All functions are pure: they return a new state and never change their input, so a failed
 * decryption leaves the caller's state as it was.
 */
import { type Bytes, type KeyPair, type Rng } from "./primitives.js";
/** Most message keys skipped in one step (a larger jump is refused). */
export declare const MAX_SKIP = 256;
/** Most skipped message keys kept per session; the oldest are dropped first. */
export declare const MAX_SKIPPED_STORED = 512;
/**
 * How many upcoming message numbers per chain the receiver watches for. Smaller than MAX_SKIP
 * on purpose (tags are recomputed often): if more than this many messages in a row of one
 * chain never reach the mailbox, the rest of that chain stays unseen until the peer's next
 * chain, which starts when the peer reads any message from this side.
 */
export declare const TAG_WINDOW = 64;
export declare const HEADER_CT_LEN: number;
/** Bytes a ratchet message adds around the padded plaintext. */
export declare const RATCHET_OVERHEAD: number;
export interface SkippedKey {
    /** Header key of the chain the message belongs to. */
    hk: Bytes;
    n: number;
    mk: Bytes;
}
export interface RatchetState {
    dhs: KeyPair;
    dhr: Bytes | null;
    rk: Bytes;
    cks: Bytes | null;
    ckr: Bytes | null;
    ns: number;
    nr: number;
    pn: number;
    hks: Bytes | null;
    hkr: Bytes | null;
    nhks: Bytes;
    nhkr: Bytes;
    skipped: SkippedKey[];
}
export interface RatchetMessage {
    headerNonce: Bytes;
    headerCt: Bytes;
    bodyNonce: Bytes;
    bodyCt: Bytes;
}
/** The public tag of message number `n` in the chain with header key `hk`. */
export declare function tagFor(hk: Bytes, n: number): Bytes;
/** State of the party that starts the thread. `peerRatchetKey` is the peer's signed prekey. */
export declare function initInitiator(sk: Bytes, sharedHka: Bytes, sharedNhkb: Bytes, peerRatchetKey: Bytes, rng: Rng): RatchetState;
/** State of the party that receives the first message. `ownPrekey` is its signed prekey pair. */
export declare function initResponder(sk: Bytes, sharedHka: Bytes, sharedNhkb: Bytes, ownPrekey: KeyPair): RatchetState;
/** True once the state can encrypt (a responder can only after its first received message). */
export declare function canSend(state: RatchetState): boolean;
export interface Encrypted {
    state: RatchetState;
    message: RatchetMessage;
    /** Message number in the sending chain and that chain's public tag. */
    n: number;
    tag: Bytes;
}
export declare function ratchetEncrypt(state: RatchetState, plaintext: Bytes, ad: Bytes, rng: Rng): Encrypted;
export interface Decrypted {
    state: RatchetState;
    plaintext: Bytes;
    /** True when this message moved the ratchet forward by a new key pair of the peer. */
    dhRatchet: boolean;
}
/**
 * Decrypts one message. Throws MailError:
 *   "not-for-us"       no header key of this state opens the header;
 *   "duplicate"        the header opens but that message key was already used (or dropped);
 *   "too-many-skipped" more than MAX_SKIP messages would have to be skipped;
 *   "decrypt-failed"   the header opens but the body does not.
 */
export declare function ratchetDecrypt(state: RatchetState, message: RatchetMessage, ad: Bytes, rng: Rng): Decrypted;
export interface WatchedTag {
    tag: Bytes;
    /** Message number the tag stands for (for diagnostics; the header is authoritative). */
    n: number;
}
/** Every tag a message for this state may carry next. */
export declare function watchedTags(state: RatchetState, window?: number): WatchedTag[];
export declare function encodeRatchetMessage(m: RatchetMessage): Bytes;
export declare function decodeRatchetMessage(bytes: Bytes): RatchetMessage;
