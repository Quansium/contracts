// Deploys the verifiers, the account and the factory. See README.md.

import { writeFileSync } from 'node:fs';

import { artifact, bytes, concat, DEPLOYMENT, encode, fail, hasCode, keccak, requireTestnet, transact, word } from './common.mjs';

// Deterministic deployment proxy. The address of a contract depends only on its code, not on who sends the transaction.
const DEPLOYER = '0x4e59b44847b379578588920ca78fbf26c0b4956c';
// With another salt, the addresses cannot be computed from this repository alone.
const SALT = process.env.SALT ? word(process.env.SALT) : new Uint8Array(32);

const addressOf = (code) => '0x' + keccak(concat(bytes('ff'), bytes(DEPLOYER), SALT, bytes(keccak(code)))).slice(-40);

await requireTestnet();
if (!(await hasCode(DEPLOYER))) fail('The deterministic deployment proxy is missing on this network.');

const deployment = {};
let complete = true;

async function deploy(name, ...constructorValues) {
  const code = concat(bytes(artifact(name).bytecode.object), encode(...constructorValues));
  const address = addressOf(code);
  deployment[name] = address;
  if (await hasCode(address)) {
    console.log(`${name}: ${address}, already deployed`);
    return address;
  }
  console.log(`${name}: ${address}`);
  // The factory checks its implementation, so its cost is known only when the implementation exists.
  if (name === 'AccountFactory' && !complete) {
    console.log('AccountFactory: the cost is shown when the account is deployed. Not sent.');
    return address;
  }
  await transact(name, DEPLOYER, concat(SALT, code));
  if (!(await hasCode(address))) complete = false;
  return address;
}

const mlDsa = await deploy('MlDsa65Verifier');
const slhDsa = await deploy('SlhDsaSha2192sVerifier');
const account = await deploy('QuansiumAccount', mlDsa, slhDsa);
await deploy('AccountFactory', account);

if (complete) {
  writeFileSync(DEPLOYMENT, JSON.stringify(deployment, null, 2) + '\n');
  console.log(`Addresses written to ${DEPLOYMENT}`);
} else if (process.argv.includes('--send')) {
  fail('Some contracts are missing.');
}
