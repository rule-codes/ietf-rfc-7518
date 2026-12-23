public import IETF_RFC
public import IETF_RFC_7517
public import NIST_FIPS_186

extension NIST.FIPS.`186`.ECDSA.P384.PublicKey {

    public init(_ key: IETF.RFC.`7517`.Key) throws(IETF.RFC.`7518`.Error) {
        try key.require("EC", curve: "P-384")
        let x = try key.octets("x").map(\.bitPattern)
        let y = try key.octets("y").map(\.bitPattern)
        do throws(NIST.FIPS.`186`.ECDSA.P384.Error) {
            try self.init(x: x, y: y)
        } catch {
            throw .invalid("x", reason: "is with 'y' no point of P-384: \(error)")
        }
    }
}
