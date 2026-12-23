public import IETF_RFC
public import IETF_RFC_7517
public import IETF_RFC_8017
import IETF_RFC_8259

extension IETF.RFC.`8017`.PrivateKey {

    public init(_ key: IETF.RFC.`7517`.Key) throws(IETF.RFC.`7518`.Error) {
        try key.require("RSA")
        guard key.json["oth"] == nil else { throw .invalid("oth", reason: "gives more than two primes") }
        guard
            let read = try Self(
                modulus: key.integer("n"),
                publicExponent: key.integer("e"),
                privateExponent: key.integer("d"),
                prime1: key.integer("p"),
                prime2: key.integer("q"),
                exponent1: key.integer("dp"),
                exponent2: key.integer("dq"),
                coefficient: key.integer("qi")
            )
        else {
            throw .invalid("d", reason: "is with the other parameters no RSA private key")
        }
        self = read
    }
}
