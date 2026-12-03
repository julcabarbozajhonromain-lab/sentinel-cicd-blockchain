// Despliega ArtifactRegistry en el nodo local de Hardhat y registra una huella de ejemplo.
const hre = require('hardhat');
const crypto = require('crypto');

async function main() {
  const Registry = await hre.ethers.getContractFactory('ArtifactRegistry');
  const reg = await Registry.deploy();
  await reg.waitForDeployment();
  console.log('ArtifactRegistry en', await reg.getAddress());

  const hash = '0x' + crypto.createHash('sha256').update('artefacto-demo').digest('hex');
  await (await reg.register('commit-demo-1', hash, 'dev1')).wait();
  console.log('verify (integro):   ', await reg.verify('commit-demo-1', hash));
  console.log('verify (alterado):  ', await reg.verify('commit-demo-1', '0x' + '00'.repeat(32)));
}
main().catch((e) => { console.error(e); process.exit(1); });
