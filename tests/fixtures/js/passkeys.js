const options = {
  challenge,
  pubKeyCredParams: [
    { type: "public-key", alg: -7 },      // expect: ECDSA-P-256
    { alg: -257, type: "public-key" },    // expect: RSA
    { type: "public-key", alg: -49 },     // expect: ML-DSA-65
    { type: "public-key", alg: -4 },
  ],
};
const simple = generateRegistrationOptions({ supportedAlgorithmIDs: [-8, -35] });   // expect: Ed25519, ECDSA-P-384
if (alg === COSEALG.ES256K) use();        // expect: ECDSA-secp256k1
// COSEALG.RS256
log("COSEALG.RS256");
const glucose = { ES: 1 };
