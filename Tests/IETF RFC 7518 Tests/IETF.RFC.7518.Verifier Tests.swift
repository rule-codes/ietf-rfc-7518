import IETF_RFC_7518
import Testing

@Suite struct `IETF.RFC.7518.Verifier Tests` {

    @Test(arguments: [
        (IETF.RFC.`7518`.Algorithm.hs256, Examples.secret, Examples.hs256),
        (.rs256, Examples.modulus, Examples.rs256),
        (.es256, Examples.curve, Examples.es256),
        (.es384, Examples.p384, Examples.es384),
    ])
    func `the examples of RFC 7515 and one of ES384 are valid, and a changed payload is not`(
        algorithm: IETF.RFC.`7518`.Algorithm,
        key: String,
        text: String
    ) throws {
        let jws = try IETF.RFC.`7515`.JWS(text)
        let verifier = try IETF.RFC.`7518`.Verifier(algorithm, key: Examples.key(key))
        #expect(jws.isValid(by: verifier))
        let other = try IETF.RFC.`7515`.JWS(header: jws.header.bytes, payload: jws.payload + [Byte(bitPattern: 1)], signature: jws.signature)
        #expect(!other.isValid(by: verifier))
    }

    @Test(arguments: Examples.tokens.indices)
    func `a token another library signed is valid under its own algorithm alone`(index: Int) throws {
        let (algorithm, text) = Examples.tokens[index]
        let jws = try IETF.RFC.`7515`.JWS(text)
        #expect(jws.isValid(by: try .init(algorithm, key: Examples.key(for: algorithm))))
        for (other, _) in Examples.tokens where other != algorithm {
            #expect(!jws.isValid(by: try .init(other, key: Examples.key(for: other))))
        }
    }

    @Test
    func `none is never accepted`() throws {
        #expect(throws: IETF.RFC.`7518`.Error.unsupported(.none)) {
            try IETF.RFC.`7518`.Verifier(.none) { _, _ in true }
        }
        #expect(throws: IETF.RFC.`7518`.Error.unsupported(.none)) {
            try IETF.RFC.`7518`.Verifier(.none, key: Examples.key(Examples.secret))
        }
        let jws = try Examples.changed(.init(Examples.hs256), to: "none")
        #expect(!jws.isValid(by: try .init(.hs256, key: Examples.key(Examples.secret))))
    }

    @Test
    func `a changed alg is refused, even where the signature is right`() throws {
        let jws = try Examples.changed(.init(Examples.es256), to: "HS256")
        let always = try IETF.RFC.`7518`.Verifier(.es256) { _, _ in true }
        #expect(!jws.isValid(by: always))
        #expect(!jws.isValid(by: try .init(.es256, key: Examples.key(Examples.curve))))
    }

    @Test
    func `a public RSA or EC key is never the secret of an HMAC`() throws {
        for (text, type) in [(Examples.modulus, "RSA"), (Examples.curve, "EC")] {
            #expect(throws: IETF.RFC.`7518`.Error.invalid("kty", reason: "is '\(type)', not 'oct'")) {
                try IETF.RFC.`7518`.Verifier(.hs256, key: Examples.key(text))
            }
        }
        let key = try IETF.RFC.`8017`.Key(Examples.key(Examples.modulus))
        #expect(throws: IETF.RFC.`7518`.Error.unsupported(.hs256)) { try IETF.RFC.`7518`.Verifier(.hs256, key: key) }
        let forger = try IETF.RFC.`7518`.Signer(.hs256, secret: key.der.map(Byte.init(bitPattern:)))
        let forged = try IETF.RFC.`7515`.JWS(header: .init(algorithm: "HS256"), payload: [Byte(bitPattern: 1)]).signed(by: forger)
        #expect(!forged.isValid(by: try .init(.rs256, key: key)))
    }

    @Test
    func `a shortened HMAC is refused`() throws {
        let jws = try IETF.RFC.`7515`.JWS(Examples.hs256)
        let verifier = try IETF.RFC.`7518`.Verifier(.hs256, key: Examples.key(Examples.secret))
        #expect(!jws.signed(Array(jws.signature.prefix(16))).isValid(by: verifier))
    }

    @Test
    func `an ECDSA signature of another length is refused`() throws {
        for (algorithm, key, text) in [
            (IETF.RFC.`7518`.Algorithm.es256, Examples.curve, Examples.es256), (.es384, Examples.p384, Examples.es384),
        ] {
            let jws = try IETF.RFC.`7515`.JWS(text)
            let verifier = try IETF.RFC.`7518`.Verifier(algorithm, key: Examples.key(key))
            #expect(!jws.signed(jws.signature + [Byte(bitPattern: 1)]).isValid(by: verifier))
        }
    }

    @Test
    func `an RSA modulus under 2048 bits is refused`() throws {
        #expect(throws: IETF.RFC.`7518`.Error.modulus(bits: 1024)) {
            try IETF.RFC.`7518`.Verifier(.rs256, key: Examples.key(Examples.small))
        }
    }

    @Test
    func `a key for another algorithm, use or operation is refused`() throws {
        let k = String(repeating: "A", count: 43)
        for (member, name) in [
            (#""alg":"HS512""#, "alg"), (#""use":"enc""#, "use"), (#""key_ops":["sign"]"#, "key_ops"),
        ] {
            let key = try Examples.key(#"{"kty":"oct","k":"\#(k)",\#(member)}"#)
            do throws(IETF.RFC.`7518`.Error) {
                _ = try IETF.RFC.`7518`.Verifier(.hs256, key: key)
                Issue.record("the key with \(member) is taken")
            } catch {
                guard case .invalid(name, _) = error else {
                    Issue.record("\(error)")
                    continue
                }
            }
        }
        let signing = try Examples.key(#"{"kty":"oct","k":"\#(k)","alg":"HS256","use":"sig","key_ops":["sign"]}"#)
        #expect(try IETF.RFC.`7518`.Signer(.hs256, key: signing).algorithm == .hs256)
    }
}
