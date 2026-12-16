import { type MailChain } from "./chain.js";
import { type Bytes, type Rng } from "./primitives.js";
import { type MailStore, type StoredMessage } from "./store.js";
export declare const DAY = 86400;
/** A prekey generation is replaced after this long, and its predecessor kept this long again. */
export declare const PREKEY_LIFETIME: number;
/** Blocks re-read at every sync (about 13 minutes): deeper reorganisations do not happen in practice. */
export declare const DEFAULT_OVERLAP = 64;
export type Lock = <T>(fn: () => Promise<T>) => Promise<T>;
/** One-at-a-time within this page. The app adds a cross-tab lock on top (Web Locks). */
export declare function localLock(): Lock;
export type Registration = 
/** No mailbox on this device. */
"none"
/** Keys made here but not (yet) in the registry. */
 | "unpublished" | "ok"
/**
 * The registry publishes prekeys this device does not hold (for example after restoring an
 * older backup): new first-contact mail cannot be read until new keys are published
 * (`prepareRotation`).
 */
 | "stale-prekeys"
/** The registry holds another identity for this address: another device enabled mail. */
 | "replaced"
/** Mail was switched off for this address in the registry. */
 | "cleared";
export interface SyncProgress {
    block: number;
    head: number;
}
export interface SyncResult {
    head: number;
    /** New incoming messages, oldest first. */
    received: StoredMessage[];
    /** Ids of own messages seen on chain in this run. */
    confirmed: string[];
}
export interface EngineDeps {
    store: MailStore;
    chain: MailChain;
    /** Lower-case address of the wallet this mailbox belongs to. */
    address: string;
    /** From `mailContext(chainId, mailbox)`. */
    context: Bytes;
    rng?: Rng;
    /** Seconds. */
    now?: () => number;
    lock?: Lock;
    overlap?: number;
    chunk?: number;
    /**
     * Called after every trial decryption of a first-contact message (a few milliseconds of
     * work each). On a page, pass something that yields to the browser so it stays responsive.
     */
    pause?: () => Promise<void>;
}
export declare class MailEngine {
    private readonly store;
    private readonly chain;
    private readonly address;
    private readonly context;
    private readonly rng;
    private readonly now;
    private readonly lock;
    private readonly overlap;
    private readonly chunk;
    private readonly pause;
    constructor(deps: EngineDeps);
    private mustLoad;
    /**
     * Makes the mailbox on this device if there is none and returns the arguments for the
     * registry's `setKeys`. Safe to call again: the same keys are returned until they are
     * published.
     */
    create(): Promise<{
        identityKey: Bytes;
        signedPrekey: Bytes;
        ext: Bytes;
    }>;
    /** Compares this device's keys with the registry and records the registry's key version. */
    registration(): Promise<Registration>;
    /**
     * The opaque tags of the next messages of each existing thread (notice.ts): what the web app
     * may hand to One Browser for new-mail counts. Replies only; no key of any kind.
     */
    noticeThreads(): Promise<string[][]>;
    /** True when the newest prekeys have been in use for longer than PREKEY_LIFETIME. */
    rotationDue(): Promise<boolean>;
    /**
     * Returns the arguments for the registry's `setKeys` with fresh prekeys. New prekeys are
     * made only when the newest ones on this device are the published ones; keys made earlier
     * and never published (a cancelled or failed transaction) are offered again. However often
     * this is called without publishing, the prekeys the registry holds are never pushed out.
     */
    prepareRotation(): Promise<{
        identityKey: Bytes;
        signedPrekey: Bytes;
        ext: Bytes;
    }>;
    messages(): Promise<StoredMessage[]>;
    /**
     * Reads the mailbox contract from where the last sync stopped, decrypts what is addressed
     * to this device and stores it. Throws on a chain or storage failure without losing
     * anything: the next call continues from the last stored point.
     */
    sync(onProgress?: (p: SyncProgress) => void): Promise<SyncResult>;
    private watchMap;
    /**
     * One log: the message if it is for this mailbox; null if it is not, or was refused by the
     * protocol for good; "later" if its sender cannot be judged yet. Chain failures are thrown,
     * so the log is tried again at the next sync.
     */
    private read;
    /**
     * Encrypts `text` for `peer` and stores it as pending. Returns what to submit to the
     * mailbox's `send(tag, data)`; if the submission fails, submit the same again later (the
     * stored message keeps both until it is seen on chain).
     */
    prepareSend(peer: string, text: string): Promise<StoredMessage>;
    /**
     * To be called right before a stored pending message is submitted (possibly long after it
     * was written). Throws when it should not go out any more: "replaced" when this device no
     * longer holds the address's published identity, "stale-recipient" when the recipient has
     * changed its mail keys since the message was encrypted (it would be readable only by
     * whoever holds the old keys). Returns the message otherwise.
     */
    checkPending(id: string): Promise<StoredMessage>;
    /**
     * Gives up on an outgoing message that was never submitted. Only the local copy goes: if it
     * was submitted after all and is mined later, the recipient still gets it.
     */
    discardPending(id: string): Promise<void>;
    /** Whether `address` has mail keys in the registry right now. */
    canReceive(address: string): Promise<boolean>;
    /** Removes the mailbox from this device: keys and mail are gone for good. */
    wipe(): Promise<void>;
    /** Outgoing messages not yet seen on chain, oldest first. */
    pending(): Promise<StoredMessage[]>;
    /** The whole mailbox (keys, threads, mail) encrypted under `passphrase`. */
    exportBackup(passphrase: string, opts?: {
        logN?: number;
    }): Promise<Bytes>;
    /**
     * Replaces this device's mailbox with a backup. The backup must be of this address on this
     * chain and mailbox. Existing threads stay readable; the next message to each correspondent
     * starts a new thread, because the old ones may have moved on since the backup was made.
     * Refused when a mailbox exists here, unless `overwrite` is set.
     */
    importBackup(file: Bytes, passphrase: string, opts?: {
        overwrite?: boolean;
    }): Promise<void>;
}
