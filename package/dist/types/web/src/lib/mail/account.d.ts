import { type Bytes, type KemKeyPair, type KeyPair, type Rng } from "./primitives.js";
import { type RatchetState } from "./ratchet.js";
export declare const WIRE_VERSION = 1;
/** Tag of every init message (first contact and everything sent before the first reply). */
export declare const INIT_TAG: Bytes;
/** Prekey generations kept (the newest is the published one). */
export declare const MAX_PREKEY_GENERATIONS = 3;
/** Sessions kept per correspondent. */
export declare const MAX_SESSIONS_PER_PEER = 4;
export interface PrekeyGeneration {
    signed: KeyPair;
    kem: KemKeyPair;
    /** Seconds. */
    createdAt: number;
    /** Seconds when this generation was first seen as the registry's current one. */
    publishedAt?: number;
    /** Ids of the sessions started with this generation (an init is accepted once). */
    seenSessions: string[];
}
/** What an initiator needs to keep sending inits until the first reply. */
export interface PendingInit {
    /** The thread's throwaway public key and secret (see the header comment). */
    ek: Bytes;
    secret: Bytes;
    /** The peer's prekeys the thread was started with. */
    peerPrekey: Bytes;
    peerKemPublicKey: Bytes;
}
export interface Session {
    id: string;
    role: "initiator" | "responder";
    /** Lower-case 0x address. */
    peer: string;
    peerIdentityKey: Bytes;
    ad: Bytes;
    ratchet: RatchetState;
    /** Initiator only, until the first reply. */
    init: PendingInit | null;
    /**
     * Order of use: set from the account's counter when the thread is started and whenever a
     * message is read on it. The highest wins when choosing where to send.
     */
    seq: number;
    createdAt: number;
    /** Seconds of the last successfully decrypted message; 0 if none yet. */
    lastReceivedAt: number;
    /**
     * Never send on this thread again (it is still read). Set on every thread of a restored
     * backup: the sending chain may already have been used past this point.
     */
    sendDisabled?: boolean;
}
export interface MailAccount {
    /** Lower-case 0x address. */
    address: string;
    /** Domain separation: chain id and mailbox contract (`mailContext`). */
    context: Bytes;
    identity: KeyPair;
    /** Version the key registry holds for these keys; 0 while unpublished. */
    keyVersion: number;
    /** Newest first. */
    prekeys: PrekeyGeneration[];
    sessions: Session[];
    /** Counter behind `Session.seq`. */
    seq: number;
    /**
     * Per correspondent, the identity key last confirmed as the registry's current one. Mail is
     * only ever encrypted to a thread with this identity.
     */
    pinned: Record<string, Bytes>;
}
/** What the key registry says about an address (after `decodeExt` of the logged `ext`). */
export interface PeerKeys {
    address: string;
    identityKey: Bytes;
    signedPrekey: Bytes;
    kemPublicKey: Bytes;
}
export interface Opts {
    rng: Rng;
    /** Seconds. */
    now: number;
}
export declare function normalizeAddress(address: string): string;
/** Binds every key to one chain and one mailbox contract. */
export declare function mailContext(chainId: number, mailbox: string): Bytes;
/** The registry's `ext` field for a post-quantum key. */
export declare function encodeExt(kemPublicKey: Bytes): Bytes;
export declare function decodeExt(ext: Bytes): Bytes;
export declare function createAccount(address: string, context: Bytes, opts: Opts): MailAccount;
/** Arguments for the registry's `setKeys` (current generation). */
export declare function publishedKeys(account: MailAccount): {
    identityKey: Bytes;
    signedPrekey: Bytes;
    ext: Bytes;
};
export declare function withKeyVersion(account: MailAccount, keyVersion: number): MailAccount;
/**
 * Adds a new prekey generation (to be published next). With `newKem: false` only the signed
 * prekey changes (registry `rotatePrekey`); otherwise both change (registry `setKeys`). Older
 * generations stay readable until `prunePrekeys` or the generation limit removes them.
 */
export declare function rotatePrekeys(account: MailAccount, opts: Opts & {
    newKem: boolean;
}): MailAccount;
/** Records that the registry now publishes the generation with this signed prekey. */
export declare function markPublished(account: MailAccount, signedPrekey: Bytes, now: number): MailAccount;
/**
 * Deletes prekey generations whose successor has been published (`markPublished`) for more
 * than `maxAge` seconds. Always kept: the newest generation, and the one whose signed prekey
 * is `keepSignedPrekey` (pass what the key registry currently holds). A rotation that never
 * reached the chain therefore deletes nothing.
 */
export declare function prunePrekeys(account: MailAccount, now: number, maxAge: number, keepSignedPrekey?: Bytes): MailAccount;
/**
 * To be applied to an account restored from a backup: every existing thread stays readable
 * but is never sent on again, so the next message to each correspondent starts a new thread.
 */
export declare function afterRestore(account: MailAccount): MailAccount;
/**
 * Starts a new thread with `peer` from its registry keys and makes it the one to send on.
 * `encryptTo` calls this when needed; call it directly only to force a fresh thread.
 */
export declare function startSession(account: MailAccount, peer: PeerKeys, opts: Opts): {
    account: MailAccount;
    sessionId: string;
};
/**
 * The session `encryptTo` would use for `peer` given the identity key last confirmed for it,
 * or null.
 */
export declare function sendSession(account: MailAccount, peer: string): Session | null;
/**
 * True when writing to `peer` (its current registry keys) starts a fresh thread: there is no
 * usable thread under that identity key, or the thread is still unanswered and the peer has
 * rotated the prekeys it was started with (the peer may no longer hold them).
 */
export declare function needsNewSession(account: MailAccount, peer: PeerKeys): boolean;
export interface Outgoing {
    account: MailAccount;
    /** Arguments for the mailbox's `send(tag, data)`. */
    tag: Bytes;
    data: Bytes;
    sessionId: string;
    /** A new thread was started for this message. */
    startedSession: boolean;
}
/**
 * Encrypts `content` (at most MAX_CONTENT bytes) for `peer`. `peer` MUST be the recipient's
 * keys as the key registry holds them now: the message is only ever encrypted to a thread
 * with exactly that identity key, and a new thread is started when there is none.
 */
export declare function encryptTo(account: MailAccount, peer: PeerKeys, content: Bytes, opts: Opts): Outgoing;
export interface Incoming {
    account: MailAccount;
    content: Bytes;
    peer: string;
    sessionId: string;
    /** A thread was created by this message. */
    newSession: boolean;
    /** The sender's identity key differs from the one earlier threads with it used. */
    identityChanged: boolean;
    /**
     * The message came on a thread whose identity key is not the one currently confirmed for
     * the sender (late mail from before a key change, or from whoever holds the old keys).
     */
    staleIdentity: boolean;
}
/**
 * Decrypts an ordinary message (any tag but INIT_TAG). With `hint` (from `watchList`) only
 * that session is tried; without, every session. Throws "not-for-us" when none matches.
 */
export declare function receive(account: MailAccount, data: Bytes, opts: Opts, hint?: {
    peer: string;
    sessionId: string;
}): Incoming;
/** An init whose outer layer opened. Holds secrets: use it at once, never store it. */
export interface OpenedInit {
    /** Claimed by the sender; the caller must confirm it in the key registry. */
    sender: string;
    senderIdentityKey: Bytes;
    /** The sender's own claim, for display only. Never use it to choose what to verify against. */
    senderKeyVersion: number;
    sessionId: string;
    /** @internal */
    _secret: {
        signedPrekey: Bytes;
        ek: Bytes;
        secret: Bytes;
        ratchetBytes: Bytes;
    };
}
/**
 * Trial-decrypts an init. Returns null when it is not addressed to this account (the normal
 * case for most inits on the chain).
 */
export declare function openInit(account: MailAccount, data: Bytes): OpenedInit | null;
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
export declare function acceptInit(account: MailAccount, opened: OpenedInit, verified: {
    address: string;
    identityKey: Bytes;
    current: boolean;
}, opts: Opts): Incoming;
export interface Watched {
    /** Hex without prefix. */
    tag: string;
    peer: string;
    sessionId: string;
}
/**
 * Every tag a message for this account may carry next, besides INIT_TAG. It changes with
 * every message read: rebuild it after each delivery, also within one batch of logs.
 */
export declare function watchList(account: MailAccount): Watched[];
