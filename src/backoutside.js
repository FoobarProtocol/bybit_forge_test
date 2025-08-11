const { utils } = require('ethers');

// === USER-SUPPLIED INPUTS ====================================================
// const encodedData = '0x1901b3ded2bdbff5db1a87f6d551fa256e9f2bd6517a3bb84f4c2ea863fb3a559622ea68fc75e93bf7286b1257680ca8e2033bfadd8e1cb8a23f3ca18f1031ecf1e0';
const v = 27; // 27 / 28 = EIP-712, 31 / 32 = eth_sign
const r = '0xd0afef78a52fd504479dc2af3dc401334762cbd05609c7ac18db9ec5abf4a07a';
const s = '0x5cc09fc86efd3489707b89b0c729faed616459189cb50084f208d03b201b001f';
const domainSeparator = '0xb3ded2bdbff5db1a87f6d551fa256e9f2bd6517a3bb84f4c2ea863fb3a559622';
// ============================================================================

// 1. structHash = keccak256( the ABI-encoded Safe tx data )
// const structHash = utils.keccak256(encodedData);
const structHash = '0xea68fc75e93bf7286b1257680ca8e2033bfadd8e1cb8a23f3ca18f1031ecf1e0'; //

// 2. dataHash according to EIP-712 (“safeTxHash” in the contract)
const dataHash = utils.keccak256(
  utils.solidityPack(
    ['bytes1','bytes1','bytes32','bytes32'],
    ['0x19','0x01', domainSeparator, structHash]
  )
);

const incorrectdataHash = utils.keccak256(structHash);

// 3. Choose the correct digest *once* based on v
let digest, vFixed;
if (v === 27 || v === 28) {
  // Signed with eth_signTypedData (proper EIP-712)
  digest = dataHash;
  vFixed = v;
} else if (v > 30) {
  // Signed with plain eth_sign – Safe subtracts 4 and prefixes the 32-byte hash
  vFixed = v - 4; // 31→27, 32→28
  digest = utils.keccak256(
    utils.solidityPack(
      ['string','bytes32'],
      ['\x19Ethereum Signed Message:\n32', dataHash]
    )
  );
} else {
  throw new Error('Signature type not supported in this helper');
}

// 4. Recover
const signer = utils.recoverAddress(digest, { v: vFixed, r, s });

console.log('Struct Hash :', structHash);
console.log('Data Hash :', dataHash);
console.log('Used Hash :', digest);
console.log('Recovered EOA:', signer);