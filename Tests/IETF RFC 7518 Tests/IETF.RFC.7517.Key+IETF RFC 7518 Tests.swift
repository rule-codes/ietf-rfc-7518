import IETF_RFC_7518
import Testing

@Suite struct `IETF.RFC.7517.Key+IETF RFC 7518 Tests` {

    static func refused<Value>(_ name: String, _ make: () throws(IETF.RFC.`7518`.Error) -> Value) -> Bool {
        do throws(IETF.RFC.`7518`.Error) {
            _ = try make()
            return false
        } catch {
            switch error {
            case .invalid(name, _), .missing(name): return true
            default: return false
            }
        }
    }

    @Test
    func `the secret of an oct key is its k`() throws {
        #expect(try Examples.key(#"{"kty":"oct","k":"AQID"}"#).secret() == [1, 2, 3].map(Byte.init(bitPattern:)))
        for text in [#"{"kty":"oct","k":""}"#, #"{"kty":"oct","k":"AQI="}"#, #"{"kty":"oct","k":1}"#, #"{"kty":"oct"}"#] {
            let key = try Examples.key(text)
            #expect(Self.refused("k") { () throws(IETF.RFC.`7518`.Error) in try key.secret() })
        }
    }

    @Test
    func `the RSA keys of a JWK are those of its parameters`() throws {
        let key = try Examples.key(Examples.rsa)
        let secret = try IETF.RFC.`8017`.PrivateKey(key)
        #expect(try secret.publicKey == IETF.RFC.`8017`.Key(key))
        #expect(secret.publicKey.bits == 2048)
        let half = try Examples.key(Examples.modulus)
        #expect(Self.refused("d") { () throws(IETF.RFC.`7518`.Error) in try IETF.RFC.`8017`.PrivateKey(half) })
    }

    @Test
    func `an RSA key with a leading zero, no odd modulus or a third prime is refused`() throws {
        let zero = try Examples.key(#"{"kty":"RSA","n":"AAEC","e":"AQAB"}"#)
        #expect(Self.refused("n") { () throws(IETF.RFC.`7518`.Error) in try IETF.RFC.`8017`.Key(zero) })
        let even = try Examples.key(#"{"kty":"RSA","n":"AQI","e":"AQAB"}"#)
        #expect(Self.refused("n") { () throws(IETF.RFC.`7518`.Error) in try IETF.RFC.`8017`.Key(even) })
        let more = try Examples.key(Examples.rsa.dropLast() + #","oth":[]}"#)
        #expect(Self.refused("oth") { () throws(IETF.RFC.`7518`.Error) in try IETF.RFC.`8017`.PrivateKey(more) })
        let swapped = try Examples.key(Examples.rsa.replacing(#""dp""#, with: #""dx""#).replacing(#""dq""#, with: #""dp""#).replacing(#""dx""#, with: #""dq""#))
        #expect(Self.refused("d") { () throws(IETF.RFC.`7518`.Error) in try IETF.RFC.`8017`.PrivateKey(swapped) })
    }

    @Test
    func `an EC point off its curve is refused`() throws {
        let p256 = try Examples.key(Examples.curve.replacing("x_FEzRu9", with: "x_FEzRu8"))
        #expect(Self.refused("x") { () throws(IETF.RFC.`7518`.Error) in try NIST.FIPS.`186`.ECDSA.P256.PublicKey(p256) })
        #expect(Self.refused("x") { () throws(IETF.RFC.`7518`.Error) in try IETF.RFC.`7518`.Verifier(.es256, key: p256) })
        let p384 = try Examples.key(Examples.p384.replacing(#""x":"7DpO"#, with: #""x":"7DpP"#))
        #expect(Self.refused("x") { () throws(IETF.RFC.`7518`.Error) in try NIST.FIPS.`186`.ECDSA.P384.PublicKey(p384) })
    }

    @Test
    func `an EC key on another curve, or with another key's d, is refused`() throws {
        let p256 = try Examples.key(Examples.curve)
        #expect(Self.refused("crv") { () throws(IETF.RFC.`7518`.Error) in try NIST.FIPS.`186`.ECDSA.P384.PublicKey(p256) })
        let other = try Examples.key(Examples.curve.replacing("jpsQnnGQ", with: "jpsQnnGR"))
        #expect(Self.refused("d") { () throws(IETF.RFC.`7518`.Error) in try NIST.FIPS.`186`.ECDSA.P256.PrivateKey(other) })
        let short = try Examples.key(Examples.curve.replacing(#""d":"jpsQ"#, with: #""d":""#))
        #expect(Self.refused("d") { () throws(IETF.RFC.`7518`.Error) in try NIST.FIPS.`186`.ECDSA.P256.PrivateKey(short) })
    }

    @Test
    func `the private EC key of a JWK has the point of its x and y`() throws {
        let key = try Examples.key(Examples.curve)
        #expect(try NIST.FIPS.`186`.ECDSA.P256.PrivateKey(key).publicKey == NIST.FIPS.`186`.ECDSA.P256.PublicKey(key))
    }

    @Test
    func `a key of another type is refused, even where its parameters fit`() throws {
        let rsa = try Examples.key(Examples.rsa.replacing(#""kty":"RSA""#, with: #""kty":"EC""#))
        #expect(throws: IETF.RFC.`7518`.Error.invalid("kty", reason: "is 'EC', not 'RSA'")) { try IETF.RFC.`8017`.Key(rsa) }
        #expect(throws: IETF.RFC.`7518`.Error.invalid("kty", reason: "is 'EC', not 'RSA'")) {
            try IETF.RFC.`8017`.PrivateKey(rsa)
        }
        let curve = try Examples.key(Examples.curve.replacing(#""kty":"EC""#, with: #""kty":"OKP""#))
        #expect(throws: IETF.RFC.`7518`.Error.invalid("kty", reason: "is 'OKP', not 'EC'")) {
            try NIST.FIPS.`186`.ECDSA.P256.PublicKey(curve)
        }
        let named = try Examples.key(Examples.curve.replacing("P-256", with: "P-384"))
        #expect(throws: IETF.RFC.`7518`.Error.invalid("crv", reason: "is 'P-384', not 'P-256'")) {
            try NIST.FIPS.`186`.ECDSA.P256.PublicKey(named)
        }
    }

    @Test
    func `an RSA exponent with a leading zero octet is refused, though its number fits`() throws {
        let key = try Examples.key(Examples.modulus.replacing(#""e":"AQAB""#, with: #""e":"AAEAAQ""#))
        #expect(throws: IETF.RFC.`7518`.Error.invalid("e", reason: "begins with a zero octet")) {
            try IETF.RFC.`8017`.Key(key)
        }
    }
}
