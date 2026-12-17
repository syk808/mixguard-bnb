import fs from 'node:fs';
import path from 'node:path';
import { ContractFactory, JsonRpcProvider, Wallet, parseEther } from 'ethers';
import { BSC_TESTNET_DEFAULTS } from '../src/config.ts';

function loadPrivateKey() {
  if (process.env.PRIVATE_KEY) return process.env.PRIVATE_KEY.trim();
  const localEnv = path.resolve(import.meta.dirname, '..', '.env');
  if (fs.existsSync(localEnv)) {
    const content = fs.readFileSync(localEnv, 'utf8');
    const match = content.match(/^PRIVATE_KEY=(.+)$/m);
    if (match) return match[1].trim().replace(/^['"]|['"]$/g, '');
  }
  throw new Error('PRIVATE_KEY environment variable (or repo-root .env) is required.');
}

const root = path.resolve(import.meta.dirname, '..');
const artifactPath = path.join(root, 'artifacts', 'MixGuardTreasury.json');
if (!fs.existsSync(artifactPath)) {
  throw new Error('Missing artifacts/MixGuardTreasury.json — run npm run compile first.');
}
const artifact = JSON.parse(fs.readFileSync(artifactPath, 'utf8'));

const rpcUrl = process.env.BSC_TESTNET_RPC_URL ?? BSC_TESTNET_DEFAULTS.rpcUrl;
const provider = new JsonRpcProvider(rpcUrl, BSC_TESTNET_DEFAULTS.chainId, { staticNetwork: true });
const wallet = new Wallet(loadPrivateKey(), provider);

const balanceBefore = await provider.getBalance(wallet.address);
console.log(`Deployer: ${wallet.address} | Balance: ${Number(balanceBefore) / 1e18} tBNB`);

const maxPerTxWei = parseEther('0.005');
const dailyCapWei = parseEther('0.02');
const initialFundingWei = parseEther('0.01');

const factory = new ContractFactory(artifact.abi, artifact.bytecode, wallet);
const contract = await factory.deploy(wallet.address, maxPerTxWei, dailyCapWei, {
  value: initialFundingWei,
});
const deployTx = contract.deploymentTransaction();
console.log(`Deploying MixGuardTreasury... tx=${deployTx?.hash}`);
await contract.waitForDeployment();
const address = await contract.getAddress();
console.log(`Deployed MixGuardTreasury at ${address}`);

const out = {
  network: BSC_TESTNET_DEFAULTS.chainName,
  chainId: BSC_TESTNET_DEFAULTS.chainId,
  rpcUrl,
  treasuryAddress: address,
  deployTxHash: deployTx?.hash ?? '',
  maxPerTxWei: maxPerTxWei.toString(),
  dailyCapWei: dailyCapWei.toString(),
  initialFundingWei: initialFundingWei.toString(),
  deployedAt: new Date().toISOString(),
};

fs.writeFileSync(path.join(root, 'artifacts', 'deployment.bscTestnet.json'), JSON.stringify(out, null, 2));
console.log('Saved artifacts/deployment.bscTestnet.json');
process.exit(0);
