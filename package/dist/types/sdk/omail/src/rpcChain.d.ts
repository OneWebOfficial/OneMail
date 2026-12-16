import { OmailError } from "./errors.js";
import { type Bytes, type KeyEvent, type MailChain, type MailLog, type RegistryKeys } from "./lib.js";
export interface ChainParams {
    chainId: number;
    /** OneMailbox, lower-case or checksummed. */
    mailbox: string;
    /** OneKeyRegistry. */
    registry: string;
    /** Nothing is logged before this block. */
    deploymentBlock: number;
}
/** Ethereum mainnet, docs/omail-format.md section 2.1. */
export declare const MAINNET: ChainParams;
export interface RpcOptions {
    /** The caller's own Ethereum JSON-RPC endpoint. https, unless `allowHttpForLocalhost`. */
    url: string;
    /** Lets `http://localhost`, `127.0.0.1` and `[::1]` through (tests, a local node). */
    allowHttpForLocalhost?: boolean;
    /** Per request, headers to body. Default 20 000. */
    timeoutMs?: number;
    /** Largest accepted response body. Default 16 MiB. */
    maxResponseBytes?: number;
    /** Largest block range of one eth_getLogs. Default 10 000. */
    maxLogSpan?: number;
    /** Only for tests; refused chain id is the protection, so a non-mainnet chain is explicit. */
    chain?: ChainParams;
    fetch?: typeof fetch;
}
/** The node answered with a JSON-RPC error. */
export declare class RpcError extends OmailError {
    readonly rpcCode: number;
    constructor(rpcCode: number, text: string);
}
/** True for a node's refusal that a smaller block range can fix. */
export declare function isRangeTooLarge(code: number, message: string): boolean;
export declare class JsonRpcMailChain implements MailChain {
    readonly params: ChainParams;
    private readonly url;
    private readonly timeoutMs;
    private readonly maxBytes;
    private readonly maxSpan;
    private readonly doFetch;
    private readonly mailbox;
    private readonly registry;
    private nextId;
    private queue;
    private chainChecked;
    private readonly exts;
    private readonly times;
    constructor(opts: RpcOptions);
    /** One JSON-RPC call, serialised behind the previous one. */
    private call;
    private send;
    private readBody;
    /** A fetch failure, without its message: it may contain the address. */
    private transportError;
    /** Refuses any node that is not on the expected chain. Asked once, then remembered. */
    ensureChain(recheck?: boolean): Promise<void>;
    private ethCall;
    /** One eth_getLogs, halved while the node says the answer is too large. */
    private logsIn;
    /** Logs in [from, to], in chain order, one request at a time, at most `maxSpan` blocks each. */
    private logs;
    head(): Promise<number>;
    mailLogs(from: number, to: number): Promise<MailLog[]>;
    currentKeys(address: string, atBlock?: number): Promise<RegistryKeys | null>;
    /** The identity key the registry holds for `address` at `atBlock`, whatever its key extension; null when none. */
    rawIdentity(address: string, atBlock: number): Promise<Bytes | null>;
    keyEvents(address: string, upTo: number): Promise<KeyEvent[]>;
    blockTime(block: number): Promise<number>;
    /** The mailbox's current fee per message, in wei, as of `atBlock` (default: latest). */
    fee(atBlock?: number): Promise<bigint>;
    /**
     * Checks, at the current head block, that the two addresses really are the mail contracts
     * (`MAX_DATA` 8192, `MAX_FEE` 1e14, `MAX_EXT` 4096; docs/omail-format.md section 2.2).
     */
    verifyContracts(): Promise<void>;
}
