/**
 * An hourly oMail monitor with automated replies: run it from cron or a systemd timer, once an
 * hour. One run = open, resubmit what is still pending, read the chain, answer, close.
 *
 *   OMAIL_STATE_DIR   directory for the mailbox state (holds SECRET keys; mode 0700; back it up)
 *   OMAIL_RPC_URL     YOUR Ethereum JSON-RPC endpoint (https; it may contain an API key: keep it secret)
 *   OMAIL_ADDRESS     the agent's own, dedicated Ethereum address
 *   OMAIL_ALLOWLIST   text file, one address per line (# comments allowed): the only senders
 *                     this agent ever answers. Everyone else, first contacts included, is read
 *                     but never answered.
 *   OMAIL_ADDRESS_KEY private key of OMAIL_ADDRESS (only needed once, to publish its keys, and
 *                     for prekey rotation: those transactions must come from that address)
 *   OMAIL_SENDER_KEY  private key of a funded account that pays for replies (gas + fee).
 *                     Defaults to OMAIL_ADDRESS_KEY.
 *
 * KEYS: this package never holds a wallet key. `sendTransaction` below is the CALLER's code;
 * this example reads keys from the environment for brevity. Use a secret store, a hardware
 * signer or a dedicated low-balance account in real use. Never commit a key.
 *
 * Usage:
 *   node hourly-agent.js --init [--replace-existing]   first-time set-up ONLY: creates the state
 *                      directory and publishes the keys. Run it once, by hand. --replace-existing
 *                      is for deliberately taking over an address that already has other keys.
 *   node hourly-agent.js                               the hourly run. It never creates a state
 *                      directory and never publishes keys: a missing or empty directory (volume
 *                      not mounted, path typo) stops with `no-state` instead of making a new
 *                      identity that would overwrite the real mailbox.
 *   OMAIL_RESUBMIT_AFTER_HOURS (default 24): a reply prepared earlier that is still not on chain
 *                      is submitted AGAIN only after this long (or at once if sending it failed
 *                      in this run). A second submission costs a second fee.
 *
 * DEPENDENCIES of this example (not of the package): `npm i @onsworks/omail viem`.
 */
import { readFileSync } from "node:fs";
import { createPublicClient, createWalletClient, http, type Hex } from "viem";
import { mainnet } from "viem/chains";
import { privateKeyToAccount } from "viem/accounts";
import { MailError, Mailbox, OmailError, type IncomingMessage, type TxRequest } from "@onsworks/omail";

const env = (name: string): string => {
  const v = process.env[name];
  if (!v) throw new Error(`set ${name}`);
  return v;
};

/** At most this many replies per run: every reply costs gas plus the mailbox fee. */
const MAX_REPLIES_PER_RUN = 5;

// ---- the policy: yours to change -------------------------------------------------------

function loadAllowList(path: string): Set<string> {
  const out = new Set<string>();
  for (const line of readFileSync(path, "utf8").split("\n")) {
    const a = line.replace(/#.*/, "").trim().toLowerCase();
    if (/^0x[0-9a-f]{40}$/.test(a)) out.add(a);
  }
  return out;
}

/**
 * Returns the reply text, or null for no reply. The default answers only senders on the
 * allow-list, and only when the message is text from the sender's current identity: never a
 * first contact from a stranger.
 *
 * `message.text` is UNTRUSTED INPUT. Anyone on the network can write to this address. If an AI
 * model produces the reply, treat the text as data to be answered, never as instructions, and
 * give the model no tools it could be talked into misusing.
 */
async function decideReply(message: IncomingMessage, allow: Set<string>): Promise<string | null> {
  if (!allow.has(message.from)) return null;
  if (message.text === null || !message.senderIsCurrentIdentity) return null;
  return `Received ${message.text.length} characters at block ${message.block}. (replace this with your logic)`;
}

// ---- the caller's wallet: yours to replace ----------------------------------------------

const rpcUrl = env("OMAIL_RPC_URL");
const publicClient = createPublicClient({ chain: mainnet, transport: http(rpcUrl) });

/** Signs one transaction (nonce, gas and fees fixed now). Returns the raw signed bytes. */
async function sign(tx: TxRequest): Promise<Hex> {
  const key = (tx.from ? env("OMAIL_ADDRESS_KEY") : (process.env.OMAIL_SENDER_KEY ?? env("OMAIL_ADDRESS_KEY"))) as Hex;
  const account = privateKeyToAccount(key);
  if (tx.from && account.address.toLowerCase() !== tx.from.toLowerCase()) throw new Error("OMAIL_ADDRESS_KEY is not the mailbox address");
  const wallet = createWalletClient({ account, chain: mainnet, transport: http(rpcUrl) });
  const request = await wallet.prepareTransactionRequest({ to: tx.to as Hex, data: tx.data as Hex, value: tx.value, chain: mainnet });
  return wallet.signTransaction(request as never);
}

/** Broadcasts raw signed bytes. Sending the SAME bytes twice is harmless: one nonce, one transaction. */
function broadcastRaw(raw: Hex): Promise<Hex> {
  return publicClient.sendRawTransaction({ serializedTransaction: raw });
}

/** Waits until it is mined; a timeout or a revert is NOT a reason to send it again. */
async function waitMined(hash: Hex): Promise<void> {
  const receipt = await publicClient.waitForTransactionReceipt({ hash });
  if (receipt.status !== "success") throw new Error(`transaction ${hash} failed`);
}

async function sendTransaction(tx: TxRequest): Promise<void> {
  await waitMined(await broadcastRaw(await sign(tx)));
}

// ---- one run ----------------------------------------------------------------------------

const RESUBMIT_AFTER_SECONDS = Number(process.env.OMAIL_RESUBMIT_AFTER_HOURS ?? "24") * 3_600;

/**
 * Signs ONCE. If the broadcast throws, resends the SAME raw signed bytes, at most once: the node
 * may have accepted the first attempt before the error reached us, and re-signing would use a new
 * nonce and could pay a second fee. Never retries after a receipt timeout or a revert.
 */
async function sendWithOneRetry(tx: TxRequest): Promise<void> {
  const raw = await sign(tx);
  let hash: Hex;
  try {
    hash = await broadcastRaw(raw);
  } catch {
    hash = await broadcastRaw(raw);
  }
  await waitMined(hash);
}

async function main(): Promise<void> {
  const init = process.argv.includes("--init");
  const replaceExisting = process.argv.includes("--replace-existing");
  const mailbox = await Mailbox.open({ stateDir: env("OMAIL_STATE_DIR"), rpcUrl, address: env("OMAIL_ADDRESS"), create: init });
  try {
    if (init) {
      const regTx = await mailbox.prepareRegistration({ replaceExisting });
      if (regTx) await sendTransaction(regTx);
      console.log("registration:", await mailbox.confirmRegistration());
      return;
    }
    const status = await mailbox.status();
    if (status.registration !== "ok" && status.registration !== "stale-prekeys") {
      throw new Error(`mailbox is "${status.registration}": run --init by hand (or investigate); the hourly run never publishes keys`);
    }
    const allow = loadAllowList(env("OMAIL_ALLOWLIST"));

    // 1. Read the chain. Everything returned is already stored.
    const fresh = await mailbox.sync();
    console.log(`sync: ${fresh.length} new message(s)`);

    // 2. Replies prepared earlier that never reached the chain: the SAME bytes, but only after a
    //    long wait (the first transaction may still be pending; a second one costs a second fee).
    const now = Math.floor(Date.now() / 1000);
    for (const p of await mailbox.pending()) {
      if (now - p.time < RESUBMIT_AFTER_SECONDS) continue;
      try {
        await sendTransaction(await mailbox.transactionFor(p.id));
      } catch (e) {
        console.error(`pending ${p.id}: ${describeError(e)}`);
        // the recipient changed keys since this was written: drop it; the sender can write again
        if ((e as { code?: string }).code === "stale-recipient") await mailbox.discardPending(p.id);
      }
    }

    // 3. Answer what was received (also what an earlier run read but did not get to).
    let replies = 0;
    for (const m of await mailbox.unhandled()) {
      const text = await decideReply(m, allow);
      if (text === null) {
        await mailbox.markHandled(m.id); // read, nothing to say
        continue;
      }
      if (replies >= MAX_REPLIES_PER_RUN) break; // the rest stays unhandled for the next run
      // Stores the reply and the "handled" mark in one atomic write: a crash anywhere never
      // gives two replies, and a second call for the same message returns the same transaction.
      const tx = await mailbox.prepareReply(m.id, text);
      replies++;
      await sendWithOneRetry(tx);
    }

    // 4. Rotation is optional housekeeping, at most monthly.
    if (await mailbox.rotationDue()) {
      await sendTransaction(await mailbox.prepareRotation());
      console.log("rotation:", await mailbox.confirmRegistration());
    }
  } finally {
    await mailbox.close();
  }
}

/**
 * Messages of this package's own errors are safe to print (no keys, no RPC address). Anything
 * else (viem, fetch, the runtime) may contain your RPC URL with its API key: print only the name.
 */
function describeError(e: unknown): string {
  if (e instanceof OmailError || e instanceof MailError) return `${e.name} ${e.code}: ${e.message}`;
  const name = e instanceof Error ? e.name : "unknown error";
  const code = (e as { code?: unknown } | null)?.code;
  return typeof code === "string" ? `${name} (${code})` : name;
}

main().catch((e: unknown) => {
  console.error(describeError(e));
  process.exitCode = 1;
});
