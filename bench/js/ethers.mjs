import { keccak256, Wallet, Interface, AbiCoder, recoverAddress, JsonRpcProvider, toUtf8Bytes, SigningKey } from 'ethers';
import { measure, measureAsync } from './common.mjs';

const key = '0x' + '46'.repeat(32);
const wallet = new Wallet(key);
const to = '0x3535353535353535353535353535353535353535';
const word = new Uint8Array(32).fill(7);
const kilobyte = new Uint8Array(1024).fill(0xab);
const hash = keccak256(toUtf8Bytes('viper'));
const signature = new SigningKey(key).sign(hash);
const iface = new Interface(['function transfer(address to, uint256 value) returns (bool)']);
const coder = AbiCoder.defaultAbiCoder();
const types = ['uint256[]', 'string'];
const returned = coder.encode(types, [Array.from({ length: 10 }, (_, i) => BigInt(1000 + i)), 'Viper Token']);

measure('keccak256_32_bytes', (i) => { word[0] = i & 255; return keccak256(word).length; });
measure('keccak256_1_kilobyte', () => keccak256(kilobyte).length);
await measureAsync('sign_transaction', async (i) => (await wallet.signTransaction({
  type: 2, chainId: 1, nonce: i, gasLimit: 21000n, maxFeePerGas: 30000000000n, maxPriorityFeePerGas: 2000000000n, to, value: 1000000000000000000n,
})).length);
measure('recover_signer', () => recoverAddress(hash, signature).length);
measure('abi_encode_call', (i) => iface.encodeFunctionData('transfer', [to, BigInt(i)]).length);
measure('abi_decode_result', () => coder.decode(types, returned)[0].length);

const provider = new JsonRpcProvider(process.env.VIPER_RPC ?? 'http://127.0.0.1:8545', 31337, { staticNetwork: true, batchMaxCount: 1, batchStallTime: 0, cacheTimeout: -1 });
const count = 20000;
const start = process.hrtime.bigint();
for (let i = 0; i < count; i++) await provider.send('eth_blockNumber', []);
console.log('rpc_block_number', Math.floor(count * 1e9 / Number(process.hrtime.bigint() - start)), 0);
