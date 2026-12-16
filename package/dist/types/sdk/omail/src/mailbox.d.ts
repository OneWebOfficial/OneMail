import { FileKv, type FileKvOptions } from "./fileKv.js";
import { type Bytes, type KvBackend, type KvBatch, type Registration, type Rng } from "./lib.js";
import { type ChainParams } from "./rpcChain.js";
export interface MailboxOptions {
    /** Directory that holds this mailbox's state, including its SECRET keys. One mailbox per directory. */
    stateDir: string;
    /** Your own Ethereum JSON-RPC endpoint. No default: this package never talks to ons.works. */
    rpcUrl: string;
    /** The mailbox's Ethereum address (a dedicated one: see README). */
    address: string;
    /**
     * First-time set-up only: create the state directory and an empty mailbox. Without it,
     * a missing directory, or a directory with no state in it (a volume that is not mounted, a
     * mistyped path), fails with `no-state` and nothing is created: an empty state would make
     * `prepareRegistration` publish a NEW identity over the real one.
     */
    create?: boolean;
    /** Allow `http://` for localhost / 127.0.0.1 only. */
    allowHttpForLocalhost?: boolean;
    requestTimeoutMs?: number;
    maxResponseBytes?: number;
    /** Test networks only: contract addresses and chain id. Default: Ethereum mainnet. */
    chain?: ChainParams;
    /** @internal for tests */
    fetch?: typeof fetch;
    /** @internal for tests */
    rng?: Rng;
    /** @internal for tests: seconds */
    now?: () => number;
    /** @internal for tests */
    overlap?: number;
    /** @internal for tests */
    chunk?: number;
    /** @internal for tests */
    maxLogSpan?: number;
    /** @internal for tests */
    fileKv?: FileKvOptions;
}
/** A transaction for the caller to sign and submit. */
export interface TxRequest {
    /** If set, the transaction MUST be sent from this address. */
    from?: string;
    to: string;
    /** 0x-prefixed call data. */
    data: string;
    /** Wei. */
    value: bigint;
}
export interface IncomingMessage {
    /** Stable id (hash of tag and data); the same on the sender's side. */
    id: string;
    /** Sender address, lower case. Proven against the key registry. */
    from: string;
    /** The text, when the message is plain text. UNTRUSTED input. */
    text: string | null;
    /** Set (and `text` is null) when the message has a content type this version does not know. */
    unknown: {
        type: number | null;
    } | null;
    /** Unix seconds (block time). */
    time: number;
    block: number;
    /** The conversation (thread) it belongs to. */
    threadId: string;
    /** This message started a new thread: the sender wrote to you first (or started afresh). */
    firstContact: boolean;
    /** False when it came on a thread of an identity key that is no longer the sender's current one. */
    senderIsCurrentIdentity: boolean;
    /** The sender's identity key differs from the one earlier threads with it used. */
    identityChanged: boolean;
}
export interface PendingMessage {
    id: string;
    /** Recipient. */
    to: string;
    /** Unix seconds when it was prepared. */
    time: number;
    /** The exact call data to (re)submit to the mailbox contract. Never re-encrypted. */
    data: string;
}
export interface MailboxStatus {
    address: string;
    chainId: number;
    /** Mail keys exist in the state directory. */
    setUp: boolean;
    registration: Registration;
    /** The registry publishes exactly the keys this state directory holds. */
    keysCurrent: boolean;
    /** Last block fully handled. */
    cursor: number | null;
    pendingOutgoing: number;
    rotationDue: boolean;
}
/**
 * The rule by which a reply's handled mark rides along: only a batch that stores an OUTGOING
 * PENDING message addressed to `peer` under `ns` matches; it returns that message's store key.
 * Every other batch (a sync commit, an account-only commit, a message to someone else) is null.
 * @internal exported for tests
 */
export declare function matchReplyBatch(ns: string, peer: string, batch: KvBatch): string | null;
/** Wraps the file store so one extra put can ride in the engine's next guarded commit. */
/** @internal exported for tests */
export declare class RidingKv implements KvBackend {
    readonly inner: FileKv;
    hook: ((batch: KvBatch) => Array<[string, string]> | null) | null;
    constructor(inner: FileKv);
    get(key: string): Promise<string | null>;
    list(prefix: string): Promise<Array<[string, string]>>;
    write(batch: KvBatch): Promise<boolean>;
}
export declare class Mailbox {
    readonly address: string;
    private readonly file;
    private readonly kv;
    private readonly ns;
    private readonly store;
    private readonly engine;
    private readonly chain;
    private verified;
    private ops;
    private constructor();
    /**
     * Opens the state directory (taking its process lock: a second process on the same
     * directory fails with `state-locked`) and prepares the RPC client. Makes no network request.
     * Call `close()` when done.
     */
    static open(opts: MailboxOptions): Promise<Mailbox>;
    /**
     * Restores a mailbox from a backup file made by `exportBackup` (or by the web app's
     * "Export"), into `opts.stateDir`. Every thread is marked "never send again": the next
     * message to each correspondent starts a new thread (`afterRestore`), because the live
     * threads may have moved on since the backup. Then make the registry publish keys you
     * hold: `status().keysCurrent`. If the registry holds keys this state does not, `prepareRotation()`
     * and `prepareRegistration()` refuse (`would-replace`) rather than overwrite them.
     */
    static importBackup(opts: MailboxOptions, file: Bytes, passphrase: string, more?: {
        overwrite?: boolean;
    }): Promise<Mailbox>;
    /** Releases the process lock. */
    close(): Promise<void>;
    private get mailboxAddress();
    /** Chain id check and contract sanity check, once per process, before the first network use. */
    private ready;
    status(): Promise<MailboxStatus>;
    /**
     * Makes the mailbox keys (once; the same keys are returned until they are published) and
     * returns the registry `setKeys` transaction. THE CALLER signs it and sends it FROM THE
     * MAILBOX ADDRESS (`tx.from`): only that account can publish its keys, and this package
     * holds no wallet key. Returns null when the registry already publishes exactly these keys.
     * Throws `would-replace` when the registry holds ANOTHER identity for this address (a wrong or
     * empty state directory would otherwise destroy the real mailbox), unless `replaceExisting`.
     */
    prepareRegistration(opts?: {
        replaceExisting?: boolean;
    }): Promise<TxRequest | null>;
    /** Checks the registry against the keys held here and records the key version. Call after the `setKeys` transaction is mined. */
    confirmRegistration(): Promise<Registration>;
    /**
     * Shared by `prepareRegistration` and `prepareRotation`: a `setKeys` from this address replaces
     * whatever identity the registry holds, so it is refused (`would-replace`) when the RAW identity
     * at the head (whatever its key extension: an unreadable one still belongs to someone) is not
     * this state's, unless `replaceExisting`. A failing read is an error, never a pass.
     */
    private guardForeignIdentity;
    private setKeysTx;
    /** True when the newest prekeys are older than 30 days (rotation is optional; it limits what a stolen prekey exposes). */
    rotationDue(): Promise<boolean>;
    /** The `setKeys` transaction with fresh prekeys, to be sent from the mailbox address. Then `confirmRegistration()`. Throws `would-replace` if the registry holds another identity (e.g. after restoring an old backup), unless `replaceExisting`. */
    prepareRotation(opts?: {
        replaceExisting?: boolean;
    }): Promise<TxRequest>;
    /**
     * Reads the chain from where the last run stopped and returns the new messages, oldest
     * first. Each message is stored (with its advanced keys) before it is returned, so a crash
     * after this call returns cannot lose it: see `unhandled()`.
     *
     * Fails closed: when the registry shows another identity for this address (someone else
     * enabled mail there), it throws `replaced` instead of continuing.
     */
    sync(): Promise<IncomingMessage[]>;
    /** Every incoming message not yet marked handled, oldest first. */
    unhandled(): Promise<IncomingMessage[]>;
    /** Runs `fn` after every earlier handled-list update of this process (the note is read, changed and written back). */
    private serial;
    /**
     * Marks messages as dealt with. The list is kept forever (an old message must never come
     * back as unhandled and be answered again). Prefer `prepareReply` for replies.
     */
    markHandled(...ids: string[]): Promise<void>;
    private handledSet;
    /**
     * Encrypts `text` for `to` and STORES the message (with the exact bytes to submit) before
     * returning, as the protocol requires. Returns the transaction for the caller to sign and
     * submit from any funded account; `value` is the mailbox fee, read now. If submission fails
     * or the process dies, the same bytes are in `pending()`: submit those, never prepare again.
     * Costs gas plus the fee for every message. Throws if `to` has not enabled oMail.
     */
    prepareSend(to: string, text: string): Promise<TxRequest & {
        id: string;
        newThread: boolean;
    }>;
    /**
     * Answers the incoming message `messageId` with `text`, safely across crashes: the encrypted
     * reply (with its exact bytes) AND the "handled" mark are written in ONE atomic file write, so
     * there is never a reply without the mark or a mark without the reply. Idempotent by message
     * id: a second call returns the existing pending transaction (same bytes) instead of writing
     * another reply; once that reply has been seen on chain it throws `already-replied`.
     * Otherwise as `prepareSend`.
     */
    prepareReply(messageId: string, text: string): Promise<TxRequest & {
        id: string;
        newThread: boolean;
    }>;
    private txFor;
    /** Messages prepared but not yet seen on chain, oldest first. No network. */
    pending(): Promise<PendingMessage[]>;
    /**
     * The transaction for resubmitting a pending message: the SAME bytes, the fee read now.
     * Throws `replaced` / `no-recipient-keys` / `stale-recipient` when it should no longer go out
     * (the recipient changed keys: `discardPending` it and write it again).
     */
    transactionFor(id: string): Promise<TxRequest>;
    /** Gives up on a message that was never submitted. */
    discardPending(id: string): Promise<void>;
    /** The whole mailbox (keys, threads, mail) encrypted under `passphrase` (min. 8 characters). */
    exportBackup(passphrase: string): Promise<Bytes>;
}
