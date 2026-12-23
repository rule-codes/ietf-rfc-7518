import Byte
public import IETF_RFC
public import IETF_RFC_7517
public import IETF_RFC_7518
public import IETF_RFC_8032

extension IETF.RFC.`7518`.Verifier {

    public init(_ key: IETF.RFC.`8032`.Ed25519.PublicKey) throws(IETF.RFC.`7518`.Error) {
        try self.init(.edDSA) { signature, input in
            key.isValidSignature(signature.map(\.bitPattern), for: input.map(\.bitPattern))
        }
    }

    public init(octetKeyPair key: IETF.RFC.`7517`.Key) throws(IETF.RFC.`7518`.Error) {
        try key.permit(.edDSA, to: "verify")
        try self.init(IETF.RFC.`8032`.Ed25519.PublicKey(key))
    }
}
