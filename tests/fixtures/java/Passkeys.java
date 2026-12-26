import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;
import static com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier.RS256;  // expect: RSA

class Passkeys {
    Object[] offered = {
        COSEAlgorithmIdentifier.ES256,      // expect: ECDSA-P-256
        COSEAlgorithmIdentifier.RS1,        // expect: RSA, SHA-1
        COSEAlgorithmIdentifier.EdDSA,      // expect: Ed25519
        COSEAlgorithmIdentifier.ML_DSA_87,  // expect: ML-DSA-87
    };
    COSEAlgorithmIdentifier chosen;
}
