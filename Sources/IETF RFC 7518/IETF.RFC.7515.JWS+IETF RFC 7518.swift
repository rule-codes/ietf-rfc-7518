public import IETF_RFC
public import IETF_RFC_7515

extension IETF.RFC.`7515`.JWS {

    public func signed(by signer: IETF.RFC.`7518`.Signer) throws(IETF.RFC.`7518`.Error) -> Self {
        let named = IETF.RFC.`7518`.Algorithm(rawValue: header.algorithm)
        guard named == signer.algorithm else { throw .mismatch(header: named, key: signer.algorithm) }
        return signed(try signer.signature(for: signingInput))
    }

    public func isValid(by verifier: IETF.RFC.`7518`.Verifier) -> Bool {
        isValid { header, input, signature in
            IETF.RFC.`7518`.Algorithm(rawValue: header.algorithm) == verifier.algorithm && verifier.isValid(signature, for: input)
        }
    }
}
