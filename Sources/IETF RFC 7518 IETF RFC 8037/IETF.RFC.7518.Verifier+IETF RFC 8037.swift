import Byte
public import IETF_RFC
public import IETF_RFC_7517
public import IETF_RFC_7518
public import IETF_RFC_8032

extension IETF.RFC.`7518`.Verifier {

    public init(
        _ key: IETF.RFC.`8032`.Ed25519.PublicKey,
        algorithm: IETF.RFC.`7518`.Algorithm? = nil
    ) throws(IETF.RFC.`7518`.Error) {
        if let algorithm, algorithm != .ed25519, algorithm != .edDSA { throw .unsupported(algorithm) }
        try self.init(algorithm ?? .ed25519) { signature, input in
            key.isValidSignature(signature.map(\.bitPattern), for: input.map(\.bitPattern))
        }
        if algorithm == nil { alternative = .edDSA }
    }

    public init(octetKeyPair key: IETF.RFC.`7517`.Key) throws(IETF.RFC.`7518`.Error) {
        let named = key.algorithm.map(IETF.RFC.`7518`.Algorithm.init(rawValue:))
        try key.permit(named == .edDSA ? .edDSA : .ed25519, to: "verify")
        try self.init(IETF.RFC.`8032`.Ed25519.PublicKey(key), algorithm: named)
    }
}
