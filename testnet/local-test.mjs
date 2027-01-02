// Runs every command against a local node with the code of the EntryPoint from Elysium testnet. Nothing leaves the machine.

import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const PORT = 8648;
const HERE = fileURLToPath(new URL('.', import.meta.url));
const ENTRY_POINT = '0x433709009B8330FDa32311DF1C2AFA402eD8D009';
const SENDER_CREATOR = '0x0A630a99Df908A81115A3022927Be82f9299987e';
const RECIPIENT = '0x00000000000000000000000000000000000a11ce';

const directory = mkdtempSync(join(tmpdir(), 'quansium-'));
const environment = {
  ...process.env,
  RPC: `http://127.0.0.1:${PORT}`,
  DEPLOYMENT: join(directory, 'deployment.json'),
  WALLET: join(directory, 'wallet.json'),
  KEYSTORE: join(directory, 'keystore'),
  KEYSTORE_PASSWORD_FILE: join(directory, 'password'),
};
const node = spawn('anvil', ['--port', String(PORT), '--chain-id', '99801', '--hardfork', 'osaka', '--silent'], {
  stdio: 'inherit',
});

async function rpc(method, ...params) {
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
  const response = await fetch(environment.RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body });
  const { result, error } = await response.json();
  if (error) throw new Error(error.message);
  return result;
}

const run = (script, ...values) => {
  const output = execFileSync(process.execPath, [join(HERE, script), ...values], { env: environment, encoding: 'utf8' });
  process.stdout.write(output);
  return output;
};
const refused = (...values) =>
  assert.throws(() => execFileSync(process.execPath, [join(HERE, 'account.mjs'), ...values], { env: environment, stdio: 'pipe' }));
const balance = async (address) => BigInt(await rpc('eth_getBalance', address, 'latest'));

try {
  for (let attempt = 0; ; ++attempt) {
    try {
      await rpc('eth_chainId');
      break;
    } catch (error) {
      if (attempt === 50) throw error;
      await sleep(100);
    }
  }
  const code = JSON.parse(readFileSync(join(HERE, '../test/vectors/generated/entrypoint.json'), 'utf8'));
  await rpc('anvil_setCode', ENTRY_POINT, code.entryPoint);
  await rpc('anvil_setCode', SENDER_CREATOR, code.senderCreator);

  // A new wallet with test HYPE of the local node.
  writeFileSync(environment.KEYSTORE_PASSWORD_FILE, 'local');
  execFileSync('cast', ['wallet', 'new', directory, 'keystore', '--unsafe-password', 'local'], { stdio: 'pipe' });
  const keystore = ['--keystore', environment.KEYSTORE, '--password-file', environment.KEYSTORE_PASSWORD_FILE];
  const payer = execFileSync('cast', ['wallet', 'address', ...keystore], { encoding: 'utf8' }).trim();
  await rpc('anvil_setBalance', payer, '0x' + (10n ** 18n).toString(16));

  // Without --send, nothing is sent.
  const planned = run('deploy.mjs').match(/0x[0-9a-f]{40}/)[0];
  assert.equal(BigInt(await rpc('eth_getTransactionCount', payer, 'latest')), 0n);
  run('deploy.mjs', '--send');
  assert.equal(run('deploy.mjs', '--send').match(/already deployed/g).length, 4);

  environment.SALT = '0x01';
  assert.ok(!run('deploy.mjs').includes(planned));
  delete environment.SALT;

  const account = run('account.mjs', 'new').match(/account: (0x[0-9a-f]{40})/)[1];
  refused('new');
  run('account.mjs', 'fund', '0.1', '--send');
  assert.equal(await balance(account), 10n ** 17n);
  run('account.mjs', 'send', RECIPIENT, '0.001');
  assert.equal(await balance(RECIPIENT), 0n);
  run('account.mjs', 'send', RECIPIENT, '0.001', '--send');
  assert.equal(await balance(RECIPIENT), 10n ** 15n);
  run('account.mjs', 'send', RECIPIENT, '0.001', '--send');
  assert.equal(await balance(RECIPIENT), 2n * 10n ** 15n);
  // depositTo(address) of the EntryPoint for the account itself
  run('account.mjs', 'call', ENTRY_POINT, '0xb760faf9' + account.slice(2).padStart(64, '0'), '0.002', '--send');
  // A long operation needs more gas for its validation.
  run('account.mjs', 'call', RECIPIENT, '0x' + 'a5'.repeat(4_000), '0', '--send');
  run('account.mjs', 'rotate', '--send');
  assert.match(run('account.mjs', 'status'), /phrase 1, key 1/);
  run('account.mjs', 'send', RECIPIENT, '0.001', '--send');

  run('account.mjs', 'recover', '--send');
  assert.match(run('account.mjs', 'status'), /pendingRecovery/);
  run('account.mjs', 'cancel-recovery', '--send');
  assert.doesNotMatch(run('account.mjs', 'status'), /pendingRecovery/);
  run('account.mjs', 'recover', '--send');
  refused('complete-recovery', '--send');
  await rpc('evm_increaseTime', 7 * 86_400);
  await rpc('evm_mine');
  run('account.mjs', 'complete-recovery', '--send');
  assert.match(run('account.mjs', 'status'), /phrase 2, key 0/);
  run('account.mjs', 'send', RECIPIENT, '0.001', '--send');
  assert.equal(await balance(RECIPIENT), 4n * 10n ** 15n);

  // Another network is refused.
  await rpc('anvil_setChainId', 99_901);
  refused('status');
  console.log('All commands work.');
} finally {
  node.kill();
  rmSync(directory, { recursive: true });
}
