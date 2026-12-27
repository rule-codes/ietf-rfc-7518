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

extension `IETF.RFC.7518.Verifier Tests` {

    static let listed: [String: String] = {
        let other = "the key names PS256 and the header PS384; the alg of a key binds it (RFC 7517 section 4.4)"
        let same = "the input is byte for byte the one of case 357, which the same file calls valid"
        let alphabet = "a character outside Base64URL is refused (RFC 7515 section 5.2)"
        let mixed = "RFC 7517 allows a set with keys of several types; the kid chooses one and its alg binds it"
        let twice = "RFC 7517 section 4.5 only says kid values SHOULD differ; the first key of that kid is taken"
        let roca = "no key is tested for the ROCA weakness; RFC 7517 and 7518 ask no such test"
        return [
            "json_web_signature_test.json 346": other,
            "json_web_signature_test.json 350": other,
            "json_web_signature_test.json 367": same,
            "json_web_signature_test.json 370": same,
            "json_web_signature_test.json 372": alphabet,
            "json_web_signature_test.json 373": alphabet,
            "json_web_key_test.json 1": mixed,
            "json_web_key_test.json 4": twice,
            "json_web_key_test.json 7": roca,
            "json_web_crypto_test.json 46": roca,
            "json_web_crypto_test.json 47": mixed,
        ]
    }()

    static func accepts(_ test: Wycheproof.Test) -> Bool {
        do {
            let jws = try IETF.RFC.`7515`.JWS(test.jws)
            let bytes = test.key.utf8.map(Byte.init(bitPattern:))
            let key: IETF.RFC.`7517`.Key
            if test.key.hasPrefix(#"{"keys":"#) {
                guard let identifier = jws.header.identifier,
                    let found = try IETF.RFC.`7517`.Key.Set(bytes).key(identifier: identifier)
                else { return false }
                key = found
            } else {
                key = try IETF.RFC.`7517`.Key(bytes)
            }
            let algorithm = IETF.RFC.`7518`.Algorithm(rawValue: key.algorithm ?? jws.header.algorithm)
            return jws.isValid(by: try IETF.RFC.`7518`.Verifier(algorithm, key: key))
        } catch {
            return false
        }
    }

    @Test(arguments: Wycheproof.signature + Wycheproof.keys + Wycheproof.crypto)
    func `Wycheproof JOSE vectors`(_ test: Wycheproof.Test) {
        let expected = test.result == .valid
        let isListed = Self.listed["\(test.file.rawValue) \(test.id)"] != nil
        #expect(Self.accepts(test) == (isListed ? !expected : expected))
    }
}
