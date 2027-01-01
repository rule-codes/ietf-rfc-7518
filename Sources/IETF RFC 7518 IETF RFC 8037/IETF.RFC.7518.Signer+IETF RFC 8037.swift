import Byte
public import IETF_RFC
public import IETF_RFC_7517
public import IETF_RFC_7518
public import IETF_RFC_8032

extension IETF.RFC.`7518`.Signer {

    public init(
        _ key: IETF.RFC.`8032`.Ed25519.PrivateKey,
        algorithm: IETF.RFC.`7518`.Algorithm = .ed25519
    ) throws(IETF.RFC.`7518`.Error) {
        guard algorithm == .ed25519 || algorithm == .edDSA else { throw .unsupported(algorithm) }
        try self.init(algorithm) { input in
            key.signature(for: input.map(\.bitPattern)).rawRepresentation.map(Byte.init(bitPattern:))
        }
    }

    public init(
        octetKeyPair key: IETF.RFC.`7517`.Key,
        algorithm: IETF.RFC.`7518`.Algorithm? = nil
    ) throws(IETF.RFC.`7518`.Error) {
        let named = key.algorithm.map(IETF.RFC.`7518`.Algorithm.init(rawValue:))
        let algorithm = algorithm ?? (named == .edDSA ? .edDSA : .ed25519)
        try key.permit(algorithm, to: "sign")
        try self.init(IETF.RFC.`8032`.Ed25519.PrivateKey(key), algorithm: algorithm)
    }
}
