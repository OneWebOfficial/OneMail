/**
 * ONS Mail, the smallest storage contract the mail store needs: string keys and values, a
 * prefix listing, and ONE atomic write with an optional guard. Everything that must not be
 * torn apart (ratchet state and the message it produced) goes into one `write`.
 * Backends: `MemoryKv` (tests, private windows) and `IdbKv` (kv.idb.ts, the browser).
 */
export interface KvBatch {
    /** Nothing is written unless the stored value of `key` is exactly `equals` (null = absent). */
    guard?: {
        key: string;
        equals: string | null;
    };
    put?: Array<[string, string]>;
    del?: string[];
}
export interface KvBackend {
    get(key: string): Promise<string | null>;
    /** All entries whose key starts with `prefix`, sorted by key. */
    list(prefix: string): Promise<Array<[string, string]>>;
    /** Applies the whole batch or nothing. Returns false when the guard did not hold. */
    write(batch: KvBatch): Promise<boolean>;
}
export declare class MemoryKv implements KvBackend {
    private readonly map;
    /** Test hook: make the next writes fail as a full or broken disk would. */
    failWrites: number;
    get(key: string): Promise<string | null>;
    list(prefix: string): Promise<Array<[string, string]>>;
    write(batch: KvBatch): Promise<boolean>;
}
