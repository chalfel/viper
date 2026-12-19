import { keccak256, encodeFunctionData, decodeAbiParameters, encodeAbiParameters, recoverAddress, createPublicClient, http, parseAbi, toHex } from 'viem';
import { privateKeyToAccount, sign } from 'viem/accounts';
import { measure, measureAsync } from './common.mjs';

const key = '0x' + '46'.repeat(32);
const account = privateKeyToAccount(key);
const to = '0x3535353535353535353535353535353535353535';
const word = new Uint8Array(32).fill(7);
const kilobyte = new Uint8Array(1024).fill(0xab);
const hash = keccak256(toHex('viper'));
const signature = await sign({ hash, privateKey: key });
const abi = parseAbi(['function transfer(address to, uint256 value) returns (bool)']);
const types = [{ type: 'uint256[]' }, { type: 'string' }];
const returned = encodeAbiParameters(types, [Array.from({ length: 10 }, (_, i) => BigInt(1000 + i)), 'Viper Token']);

measure('keccak256_32_bytes', (i) => { word[0] = i & 255; return keccak256(word, 'bytes')[0]; });
measure('keccak256_1_kilobyte', () => keccak256(kilobyte, 'bytes')[0]);
await measureAsync('sign_transaction', async (i) => (await account.signTransaction({
  type: 'eip1559', chainId: 1, nonce: i, gas: 21000n, maxFeePerGas: 30000000000n, maxPriorityFeePerGas: 2000000000n, to, value: 1000000000000000000n,
})).length);
await measureAsync('recover_signer', async () => (await recoverAddress({ hash, signature })).length);
measure('abi_encode_call', (i) => encodeFunctionData({ abi, functionName: 'transfer', args: [to, BigInt(i)] }).length);
measure('abi_decode_result', () => decodeAbiParameters(types, returned)[0].length);

const client = createPublicClient({ transport: http(process.env.VIPER_RPC ?? 'http://127.0.0.1:8545') });
const count = 20000;
const start = process.hrtime.bigint();
for (let i = 0; i < count; i++) await client.getBlockNumber({ cacheTime: 0 });
console.log('rpc_block_number', Math.floor(count * 1e9 / Number(process.hrtime.bigint() - start)), 0);
