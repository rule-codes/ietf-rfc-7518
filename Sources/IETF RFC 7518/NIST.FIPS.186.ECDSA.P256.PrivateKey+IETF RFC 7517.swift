public import IETF_RFC
public import IETF_RFC_7517
public import NIST_FIPS_186

extension NIST.FIPS.`186`.ECDSA.P256.PrivateKey {

    public init(_ key: IETF.RFC.`7517`.Key) throws(IETF.RFC.`7518`.Error) {
        let point = try NIST.FIPS.`186`.ECDSA.P256.PublicKey(key)
        let scalar = try key.octets("d").map(\.bitPattern)
        do throws(NIST.FIPS.`186`.ECDSA.P256.Error) {
            try self.init(rawRepresentation: scalar)
        } catch {
            throw .invalid("d", reason: "is no private key of P-256")
        }
        guard publicKey == point else { throw .invalid("d", reason: "does not belong to 'x' and 'y'") }
    }
}
