// Shared parts of the scripts: hexadecimal values, ABI encoding, JSON-RPC and transactions.

import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

export const RPC = process.env.RPC ?? 'https://testnet-rpc.elysium.kinetiq.xyz';
export const REPOSITORY = fileURLToPath(new URL('..', import.meta.url));
export const DEPLOYMENT = process.env.DEPLOYMENT ?? fileURLToPath(new URL('deployment.json', import.meta.url));

const TESTNET = 99_801n;

export const hex = (bytes) => '0x' + Buffer.from(bytes).toString('hex');
export const bytes = (value) => new Uint8Array(Buffer.from(value.replace(/^0x/, ''), 'hex'));
export const concat = (...parts) => new Uint8Array(Buffer.concat(parts));
/** A number, or an address in hexadecimal form, as 32 bytes. */
export const word = (value) => bytes(BigInt(value).toString(16).padStart(64, '0'));
/** Two numbers of 128 bits in one word, as in the gas fields of a user operation. */
export const pair = (high, low) => word((BigInt(high) << 128n) | BigInt(low));

/** ABI encoding of a list of values. A `Uint8Array` is of type `bytes`, everything else fills one word. */
export function encode(...values) {
  const tail = [];
  let offset = 32 * values.length;
  const head = values.map((value) => {
    if (!(value instanceof Uint8Array)) return word(value);
    const padded = concat(word(value.length), value, new Uint8Array(-value.length & 31));
    const position = word(offset);
    tail.push(padded);
    offset += padded.length;
    return position;
  });
  return concat(...head, ...tail);
}

/** Artifact of a contract, written by `forge build`. */
export function artifact(name) {
  try {
    return JSON.parse(readFileSync(`${REPOSITORY}/out/${name}.sol/${name}.json`, 'utf8'));
  } catch {
    fail(`The artifact of ${name} is missing. Run "forge build" first.`);
  }
}

/** Function that encodes calls of a contract by the name of the function. */
export function encoder(name) {
  const identifiers = Object.entries(artifact(name).methodIdentifiers);
  return (method, ...values) => {
    const [, selector] = identifiers.find(([signature]) => signature.startsWith(`${method}(`));
    return concat(bytes(selector), encode(...values));
  };
}

export function fail(message) {
  console.error(message);
  process.exit(1);
}

export async function rpc(method, ...params) {
  const response = await fetch(RPC, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  if (!response.ok) throw new Error(`${method}: HTTP ${response.status}`);
  const { result, error } = await response.json();
  if (error) throw new Error(`${method}: ${error.message} ${typeof error.data === 'string' ? error.data : ''}`.trim());
  return result;
}

export const call = async (to, data) => bytes(await rpc('eth_call', { to, data: hex(data) }, 'latest'));
export const hasCode = async (address) => (await rpc('eth_getCode', address, 'latest')) !== '0x';

/** The contracts have no external audit, so the scripts work on the testnet only. */
export async function requireTestnet() {
  if (BigInt(await rpc('eth_chainId')) !== TESTNET) fail('This is not Elysium testnet.');
}

/** Highest gas price that the scripts pay, 20 percent above the current one. */
export const maxFee = async () => (BigInt(await rpc('eth_gasPrice')) * 12n) / 10n;

export const hype = (wei) => `${(Number(wei) / 1e18).toFixed(6)} HYPE`;

function cast(args, input = '') {
  return execFileSync('cast', args, { encoding: 'utf8', input, stdio: ['pipe', 'pipe', 'inherit'] }).trim();
}

// The data goes through the standard input, because Windows limits the length of a command.
export const keccak = (data) => cast(['keccak'], hex(data));

function keystore() {
  const { KEYSTORE, KEYSTORE_PASSWORD_FILE } = process.env;
  if (!KEYSTORE || !KEYSTORE_PASSWORD_FILE) fail('Set KEYSTORE and KEYSTORE_PASSWORD_FILE.');
  return ['--keystore', KEYSTORE, '--password-file', KEYSTORE_PASSWORD_FILE];
}

/** Address of the wallet that pays for the transactions. */
export const sender = () => cast(['wallet', 'address', ...keystore()]).toLowerCase();

const minimal = (value) => (value ? bytes(value.toString(16).padStart(2 * Math.ceil(value.toString(16).length / 2), '0')) : new Uint8Array());

/** Recursive Length Prefix encoding of a number, a byte string or a list. */
function rlp(value) {
  if (typeof value === 'bigint') return rlp(minimal(value));
  const list = Array.isArray(value);
  const content = list ? concat(...value.map(rlp)) : value;
  if (!list && content.length === 1 && content[0] < 0x80) return content;
  const base = list ? 0xc0 : 0x80;
  if (content.length < 56) return concat(Uint8Array.of(base + content.length), content);
  const length = minimal(BigInt(content.length));
  return concat(Uint8Array.of(base + 55 + length.length), length, content);
}

/** Signs a transaction of EIP-1559 with the keystore. Only cast handles the key of the wallet. */
function signTransaction({ nonce, price, gas, to, value, data }) {
  const fields = [TESTNET, nonce, 0n, price, gas, bytes(to), value, data, []];
  const digest = keccak(concat(Uint8Array.of(2), rlp(fields)));
  const signature = cast(['wallet', 'sign', '--no-hash', ...keystore(), digest]).slice(2);
  const [r, s] = [signature.slice(0, 64), signature.slice(64, 128)].map((part) => BigInt('0x' + part));
  return concat(Uint8Array.of(2), rlp([...fields, BigInt('0x' + signature.slice(128)) - 27n, r, s]));
}

async function receiptOf(hash) {
  for (let attempt = 0; attempt < 60; ++attempt) {
    const receipt = await rpc('eth_getTransactionReceipt', hash);
    if (receipt) return receipt;
    await sleep(500);
  }
  return fail(`The transaction ${hash} is not in a block after 30 seconds. Look at it before you send it again.`);
}

/**
 * Sends a transaction, or only shows its cost without the option `--send`.
 * @returns The receipt, or nothing if the transaction was not sent.
 */
export async function transact(name, to, data, value = 0n) {
  const estimate = BigInt(
    await rpc('eth_estimateGas', { from: sender(), to, data: hex(data), value: '0x' + value.toString(16) }),
  );
  const price = await maxFee();
  if (!process.argv.includes('--send')) {
    console.log(`${name}: about ${estimate} gas, at most ${hype(estimate * price + value)}. Not sent.`);
    return undefined;
  }
  const nonce = BigInt(await rpc('eth_getTransactionCount', sender(), 'pending'));
  const raw = signTransaction({ nonce, price, gas: (estimate * 105n) / 100n, to, value, data });
  const receipt = await receiptOf(await rpc('eth_sendRawTransaction', hex(raw)));
  if (BigInt(receipt.status) !== 1n) fail(`${name}: the transaction ${receipt.transactionHash} failed.`);
  console.log(`${name}: ${BigInt(receipt.gasUsed)} gas, transaction ${receipt.transactionHash}`);
  return receipt;
}
