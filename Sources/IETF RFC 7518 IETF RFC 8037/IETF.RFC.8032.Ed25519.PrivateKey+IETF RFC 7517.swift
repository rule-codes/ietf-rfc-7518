import Byte
public import IETF_RFC
public import IETF_RFC_7517
public import IETF_RFC_7518
public import IETF_RFC_8032

extension IETF.RFC.`8032`.Ed25519.PrivateKey {

    public init(_ key: IETF.RFC.`7517`.Key) throws(IETF.RFC.`7518`.Error) {
        let point = try IETF.RFC.`8032`.Ed25519.PublicKey(key)
        let seed = try key.octets("d").map(\.bitPattern)
        do throws(IETF.RFC.`8032`.Ed25519.Error) {
            try self.init(rawRepresentation: seed)
        } catch {
            throw .invalid("d", reason: "is no private key of Ed25519")
        }
        guard publicKey == point else { throw .invalid("d", reason: "does not belong to 'x'") }
    }
}
