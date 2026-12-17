import fs from 'node:fs';
import path from 'node:path';
import solc from 'solc';

const root = path.resolve(import.meta.dirname, '..');
const contractPath = path.join(root, 'contracts', 'MixGuardTreasury.sol');
const source = fs.readFileSync(contractPath, 'utf8');

const input = {
  language: 'Solidity',
  sources: {
    'MixGuardTreasury.sol': { content: source },
  },
  settings: {
    optimizer: { enabled: true, runs: 200 },
    evmVersion: 'paris',
    outputSelection: {
      '*': {
        '*': ['abi', 'evm.bytecode.object', 'evm.deployedBytecode.object'],
      },
    },
  },
};

const output = JSON.parse(solc.compile(JSON.stringify(input)));

if (output.errors) {
  const fatal = output.errors.filter((e) => e.severity === 'error');
  for (const err of output.errors) {
    console.error(err.formattedMessage);
  }
  if (fatal.length > 0) {
    process.exit(1);
  }
}

const compiled = output.contracts['MixGuardTreasury.sol']['MixGuardTreasury'];
const artifact = {
  contractName: 'MixGuardTreasury',
  compilerVersion: solc.version(),
  abi: compiled.abi,
  bytecode: `0x${compiled.evm.bytecode.object}`,
  deployedBytecodeLength: compiled.evm.deployedBytecode.object.length / 2,
};

const outDir = path.join(root, 'artifacts');
fs.mkdirSync(outDir, { recursive: true });
const outFile = path.join(outDir, 'MixGuardTreasury.json');
fs.writeFileSync(outFile, JSON.stringify(artifact, null, 2));

console.log(
  `Compiled MixGuardTreasury (${artifact.compilerVersion}) -> ${outFile} (${artifact.deployedBytecodeLength} bytes runtime)`
);
