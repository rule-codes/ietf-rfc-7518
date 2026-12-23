public import IETF_RFC
public import IETF_RFC_7517
public import IETF_RFC_8017

extension IETF.RFC.`8017`.Key {

    public init(_ key: IETF.RFC.`7517`.Key) throws(IETF.RFC.`7518`.Error) {
        try key.require("RSA")
        guard let read = try Self(modulus: key.integer("n"), exponent: key.integer("e")) else {
            throw .invalid("n", reason: "is with 'e' no RSA public key")
        }
        self = read
    }
}
