import { type KvBackend, type KvBatch } from "./lib.js";
export interface FileKvOptions {
    /** Create the directory and an empty state. Without it, a missing directory or a directory without a state file is the error `no-state`. */
    create?: boolean;
    /** Test hook: called with a stage name during `write`; throwing simulates a crash there. */
    crashPoint?: (stage: "temp-written" | "renamed") => void;
}
/** Which PID namespace and boot this process runs in: a pid number means nothing outside them. */
export declare function processIdentity(): {
    pidNs: string | null;
    bootId: string | null;
};
export declare class FileKv implements KvBackend {
    readonly dir: string;
    private readonly opts;
    private entries;
    private gen;
    /** Hash of the state file as this process last read or wrote it (null: no file yet). */
    private known;
    private lock;
    private closed;
    private tail;
    private readonly exitHook;
    private constructor();
    /** Opens (creating it, 0700, if needed) the state directory and takes its process lock. */
    static open(dir: string, opts?: FileKvOptions): Promise<FileKv>;
    private prepareDir;
    private path;
    private newLockInfo;
    private readLock;
    /**
     * A lock is stale only when it is certain that its owner is gone: same host, same PID
     * namespace, same boot, and the pid is not running. Anything else (another namespace or boot,
     * unreadable identity, no /proc, a reused pid, an unreadable file) counts as held.
     */
    private isStale;
    private heldError;
    private acquireLock;
    private lockStillOurs;
    private releaseSync;
    /** Releases the process lock. The object is unusable afterwards. */
    close(): Promise<void>;
    private load;
    /** Parses and validates the whole file through the library's validators. */
    private parseDisk;
    get(key: string): Promise<string | null>;
    list(prefix: string): Promise<Array<[string, string]>>;
    write(batch: KvBatch): Promise<boolean>;
    private assertOpen;
    private writeNow;
    /** The file must be exactly what this process last read or wrote. */
    private verifyUnchanged;
}
