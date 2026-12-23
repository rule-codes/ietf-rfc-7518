import Byte
public import IETF_RFC
public import IETF_RFC_7517
public import IETF_RFC_7518
public import IETF_RFC_8032

extension IETF.RFC.`8032`.Ed25519.PublicKey {

    public init(_ key: IETF.RFC.`7517`.Key) throws(IETF.RFC.`7518`.Error) {
        try key.require("OKP", curve: "Ed25519")
        let x = try key.octets("x").map(\.bitPattern)
        do throws(IETF.RFC.`8032`.Ed25519.Error) {
            try self.init(rawRepresentation: x)
        } catch {
            throw .invalid("x", reason: "is no public key of Ed25519: \(error)")
        }
    }
}
