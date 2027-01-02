// A Quansium account on the command line, for Elysium testnet. See README.md.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, relative, resolve } from 'node:path';

import { Core, ELYSIUM_TESTNET, ENTRY_POINT_V0_9 as ENTRY_POINT } from '@quansium/core';

import {
  bytes,
  call,
  concat,
  DEPLOYMENT,
  encode,
  encoder,
  fail,
  hasCode,
  hex,
  hype,
  keccak,
  maxFee,
  pair,
  REPOSITORY,
  requireTestnet,
  rpc,
  sender,
  transact,
  word,
} from './common.mjs';

const USAGE = `Usage: node account.mjs COMMAND [VALUES] [--send]

  new                      create the keys of an account
  status                   show the address, the balance and pending changes
  fund HYPE                send HYPE from the wallet of the keystore to the account
  send ADDRESS HYPE        send HYPE from the account
  call ADDRESS DATA HYPE   call a contract from the account
  rotate                   replace the account key by the next one
  recover                  request new keys with the recovery phrase
  cancel-recovery          cancel a pending recovery request
  complete-recovery        replace the account key after the delay

Without --send, a command only shows what it would cost.`;

// Gas for the validation of an operation, and for each byte of its encoding, which the account hashes. The first
// operation also creates the account.
const VERIFICATION_GAS = 1_500_000n;
const VERIFICATION_GAS_PER_BYTE = 430n;
// Length of the encoding without `initCode` and `callData`.
const ENCODING = 161;
const CREATION_GAS = 300_000n;
// Gas of the EntryPoint that the limits of an operation do not cover, besides the calldata.
const OVERHEAD_GAS = 60_000n;

const [command, ...values] = process.argv.slice(2).filter((value) => value !== '--send');
const WALLET = process.env.WALLET && resolve(process.env.WALLET);
if (!command) fail(USAGE);
if (!WALLET) fail('Set WALLET to a file outside the repository.');
// Between two drives of Windows, the relative path is absolute.
const place = relative(REPOSITORY, WALLET);
if (!place.startsWith('..') && !isAbsolute(place)) fail('The file of the wallet must be outside the repository.');

const core = await Core.create();
const factoryCall = encoder('AccountFactory');
const accountCall = encoder('QuansiumAccount');
const number = (data) => BigInt(hex(data));
const address = (value) => (/^0x[0-9a-fA-F]{40}$/.test(value ?? '') ? value.toLowerCase() : fail(`Not an address: ${value}`));

/** Amount in HYPE as a decimal number, in the smallest unit. */
function amount(value) {
  if (!/^\d+(\.\d{1,18})?$/.test(value ?? '')) fail(`Not an amount: ${value}`);
  const [whole, fraction = ''] = value.split('.');
  return BigInt(whole + fraction.padEnd(18, '0'));
}

// Keys

function saveWallet(wallet, flag) {
  mkdirSync(dirname(WALLET), { recursive: true });
  writeFileSync(WALLET, JSON.stringify(wallet, null, 2) + '\n', { mode: 0o600, flag });
}

if (!existsSync(DEPLOYMENT)) fail('The contracts are not deployed yet. See README.md.');
if (command === 'new') {
  if (existsSync(WALLET)) fail(`${WALLET} exists.`);
  const { recoveryPhrase } = core.createRecoveryPhrase();
  saveWallet({ warning: 'Test keys. Do not use them for real assets.', backupPhrases: [core.createSession().backupPhrase], recoveryPhrase }, 'wx');
  console.log(`Keys written to ${WALLET}`);
}
if (!existsSync(WALLET)) fail('The wallet does not exist. Create it with the command "new".');

const wallet = JSON.parse(readFileSync(WALLET, 'utf8'));
const sessions = wallet.backupPhrases.map((phrase) => core.restoreSession(phrase));
const keyId = (keyIndex) => ({ chainId: ELYSIUM_TESTNET, accountIndex: 0, keyIndex });
const commitment = (session, keyIndex) => core.accountPublicKey(session, keyId(keyIndex)).commitment;

// Account

await requireTestnet();
const FACTORY = JSON.parse(readFileSync(DEPLOYMENT, 'utf8')).AccountFactory;
const initialKey = commitment(sessions[0], 0);
const recoveryKey = core.recoveryPublicKey(wallet.recoveryPhrase);
const proxyCodeHash = await call(FACTORY, factoryCall('PROXY_CODE_HASH'));
const ACCOUNT = hex(core.create2Address(bytes(FACTORY), core.accountSalt(initialKey, recoveryKey), proxyCodeHash));
const deployed = await hasCode(ACCOUNT);
const read = (method) => call(ACCOUNT, accountCall(method));

/** Session and index of the key that the account accepts now. */
async function currentKey() {
  const current = hex(deployed ? await read('accountKey') : initialKey);
  for (const session of sessions) {
    for (let keyIndex = 0; keyIndex < 20; ++keyIndex) {
      if (hex(commitment(session, keyIndex)) === current) return { session, keyIndex };
    }
  }
  fail('The wallet does not have the key of this account.');
}

// Operations

// handleOps((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)[],address) and getNonce(address,uint192)
const HANDLE_OPS = bytes('765e827f');
const GET_NONCE = bytes('35567e1a');
const OPERATION_EVENT = keccak(Buffer.from('UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)'));
const REVERT_EVENT = keccak(Buffer.from('UserOperationRevertReason(bytes32,address,uint256,bytes)'));

function handleOps(operation, signature, beneficiary) {
  const tuple = encode(
    ACCOUNT,
    number(operation.nonce),
    operation.initCode,
    operation.callData,
    number(operation.accountGasLimits),
    number(operation.preVerificationGas),
    number(operation.gasFees),
    operation.paymasterAndData,
    signature,
  );
  return concat(HANDLE_OPS, encode(64n, beneficiary), word(1), word(32), tuple);
}

/** Signs an operation of the account and sends it to the EntryPoint with a transaction of the keystore. */
async function operate(name, purpose, callData, callGas) {
  const initCode = deployed ? new Uint8Array() : concat(bytes(FACTORY), factoryCall('createAccount', number(initialKey), recoveryKey));
  const encodingGas = VERIFICATION_GAS_PER_BYTE * BigInt(ENCODING + initCode.length + callData.length);
  const operation = {
    sender: bytes(ACCOUNT),
    nonce: await call(ENTRY_POINT, concat(GET_NONCE, encode(ACCOUNT, 0n))),
    initCode,
    callData,
    accountGasLimits: pair(VERIFICATION_GAS + encodingGas + (deployed ? 0n : CREATION_GAS), callGas),
    preVerificationGas: word(0),
    gasFees: pair(0, await maxFee()),
    paymasterAndData: new Uint8Array(),
  };
  const beneficiary = sender();
  // The signature has almost no zero bytes. Its key and its size do not depend on the content.
  const { session, keyIndex } = await currentKey();
  const sign = () => core.signOperation(session, keyId(keyIndex), purpose, bytes(ENTRY_POINT), operation);
  const calldataGas = handleOps(operation, sign(), beneficiary).reduce((sum, byte) => sum + (byte ? 16 : 4), 0);
  operation.preVerificationGas = word(21_000n + BigInt(calldataGas) + OVERHEAD_GAS);

  const receipt = await transact(name, ENTRY_POINT, handleOps(operation, sign(), beneficiary));
  if (!receipt) return;
  const event = receipt.logs.find((log) => log.topics[0] === OPERATION_EVENT);
  const [, success, cost, used] = event.data.slice(2).match(/.{64}/g).map((value) => BigInt('0x' + value));
  console.log(`The account paid ${hype(cost)} for ${used} gas.`);
  if (success !== 1n) {
    const reason = receipt.logs.find((log) => log.topics[0] === REVERT_EVENT);
    fail(`The call of the account failed. ${reason ? reason.data : ''}`);
  }
}

/** Calls another contract. The estimate for a direct call covers the part of the account. */
async function execute(name, to, value, data) {
  const request = { from: ACCOUNT, to, data: hex(data), value: '0x' + value.toString(16) };
  const gas = BigInt(await rpc('eth_estimateGas', request)) + 20_000n;
  await operate(name, 'operation', accountCall('execute', to, value, data), gas);
}

async function configure(name, callData) {
  if (!deployed) fail('The account does not exist yet. Send something from it first.');
  const gas = BigInt(await rpc('eth_estimateGas', { from: ENTRY_POINT, to: ACCOUNT, data: hex(callData) }));
  await operate(name, 'configuration', callData, gas);
}

// Commands

const pending = async (method) => {
  const data = await read(method);
  return { value: hex(data.slice(0, 32)), readyAt: number(data.slice(32)) };
};

const commands = {
  async new() {
    console.log(`Address of the account: ${ACCOUNT}`);
  },

  async status() {
    console.log(`Address: ${ACCOUNT}`);
    console.log(`Balance: ${hype(BigInt(await rpc('eth_getBalance', ACCOUNT, 'latest')))}`);
    if (!deployed) return console.log('The account does not exist yet. Its first operation creates it.');
    const { session, keyIndex } = await currentKey();
    console.log(`Account key: ${hex(await read('accountKey'))}, phrase ${sessions.indexOf(session) + 1}, key ${keyIndex}`);
    console.log(`Delay: ${number(await read('delay')) / 86_400n} days`);
    for (const method of ['pendingRecovery', 'pendingUpgrade', 'pendingDelayChange']) {
      const { value, readyAt } = await pending(method);
      if (readyAt) console.log(`${method}: ${value}, ready at ${new Date(Number(readyAt) * 1000).toISOString()}`);
    }
  },

  async fund(value) {
    await transact('Transfer to the account', ACCOUNT, new Uint8Array(), amount(value));
  },

  async send(to, value) {
    await execute('Transfer', address(to), amount(value), new Uint8Array());
  },

  async call(to, data, value) {
    if (!/^0x([0-9a-fA-F]{2})*$/.test(data ?? '')) fail(`Not hexadecimal data: ${data}`);
    await execute('Call', address(to), amount(value ?? '0'), bytes(data));
  },

  async rotate() {
    const { session, keyIndex } = await currentKey();
    await configure('Rotation', accountCall('rotateAccountKey', number(commitment(session, keyIndex + 1))));
  },

  /** Uses only the recovery phrase and the state of the account, as after the loss of the account key. */
  async recover() {
    if (!deployed) fail('The account does not exist yet.');
    // An earlier attempt may have created the new phrase already.
    if (wallet.backupPhrases.length === 1) {
      const { handle, backupPhrase } = core.createSession();
      wallet.backupPhrases.push(backupPhrase);
      sessions.push(handle);
      saveWallet(wallet, 'w');
    }
    const newKey = commitment(sessions.at(-1), 0);
    const counter = number(await read('recoveryCounter'));
    console.log('Signing the recovery request, which takes some seconds.');
    const signature = core.signRecoveryRequest(wallet.recoveryPhrase, ELYSIUM_TESTNET, bytes(ACCOUNT), counter, newKey);
    await transact('Recovery request', ACCOUNT, accountCall('requestRecovery', counter, number(newKey), signature));
  },

  async 'cancel-recovery'() {
    await configure('Cancellation', accountCall('cancelRecovery'));
  },

  async 'complete-recovery'() {
    await transact('Completion', ACCOUNT, accountCall('completeRecovery'));
  },
};

if (!Object.hasOwn(commands, command)) fail(USAGE);
await commands[command](...values);
core.closeAllSessions();
