import IETF_RFC_7518
import Testing

@Suite struct `IETF.RFC.7518.Signer Tests` {

    @Test(arguments: [(Examples.secret, Examples.hs256), (Examples.rsa, Examples.rs256)])
    func `signing gives the signature of the examples of RFC 7515`(key: String, text: String) throws {
        let jws = try IETF.RFC.`7515`.JWS(text)
        let algorithm = IETF.RFC.`7518`.Algorithm(rawValue: jws.header.algorithm)
        let signer = try IETF.RFC.`7518`.Signer(algorithm, key: Examples.key(key))
        #expect(try jws.signed([]).signed(by: signer).description == text)
    }

    @Test
    func `ES256 gives two numbers of 32 bytes that the public key checks`() throws {
        let key = try Examples.key(Examples.curve)
        let jws = try IETF.RFC.`7515`.JWS(Examples.es256).signed([]).signed(by: .init(.es256, key: key))
        #expect(jws.signature.count == 64)
        #expect(jws.isValid(by: try .init(.es256, key: key)))
    }

    @Test(arguments: Examples.tokens.indices)
    func `each HMAC and RSA algorithm signs what it checks`(index: Int) throws {
        let (algorithm, text) = Examples.tokens[index]
        let key = try Examples.key(for: algorithm)
        let jws = try IETF.RFC.`7515`.JWS(text).signed([]).signed(by: .init(algorithm, key: key))
        #expect(jws.isValid(by: try .init(algorithm, key: key)))
        #expect(algorithm.description.hasPrefix("PS") || jws.description == text)
    }

    @Test
    func `a secret shorter than the hash is refused`() throws {
        for (algorithm, least) in [(IETF.RFC.`7518`.Algorithm.hs256, 32), (.hs384, 48), (.hs512, 64)] {
            #expect(throws: IETF.RFC.`7518`.Error.secret(length: least - 1, least: least)) {
                try IETF.RFC.`7518`.Signer(algorithm, secret: Array(repeating: Byte(bitPattern: 1), count: least - 1))
            }
            #expect(try IETF.RFC.`7518`.Signer(algorithm, secret: Array(repeating: Byte(bitPattern: 1), count: least)).algorithm == algorithm)
        }
    }

    @Test
    func `a header that names another algorithm is not signed`() throws {
        let signer = try IETF.RFC.`7518`.Signer(.hs256, key: Examples.key(Examples.secret))
        let jws = IETF.RFC.`7515`.JWS(header: try .init(algorithm: "HS512"), payload: [Byte(bitPattern: 1)])
        #expect(throws: IETF.RFC.`7518`.Error.mismatch(header: .hs512, key: .hs256)) { try jws.signed(by: signer) }
    }

    @Test
    func `none and ES384 give no signer, and a key that fails gives no signature`() throws {
        #expect(throws: IETF.RFC.`7518`.Error.unsupported(.none)) { try IETF.RFC.`7518`.Signer(.none) { _ in [] } }
        #expect(throws: IETF.RFC.`7518`.Error.unsupported(.es384)) {
            try IETF.RFC.`7518`.Signer(.es384, key: Examples.key(Examples.p384))
        }
        let failing = try IETF.RFC.`7518`.Signer(.es256) { _ in nil }
        #expect(throws: IETF.RFC.`7518`.Error.unsigned) { try failing.signature(for: [Byte(bitPattern: 1)]) }
    }

    @Test
    func `a key for another algorithm, use or operation signs nothing`() throws {
        let secret = Examples.secret.dropLast()
        for (member, refusal) in [
            (#""alg":"HS512""#, IETF.RFC.`7518`.Error.invalid("alg", reason: "is 'HS512', not 'HS256'")),
            (#""use":"enc""#, .invalid("use", reason: "is 'enc', not 'sig'")),
            (#""key_ops":["verify"]"#, .invalid("key_ops", reason: "does not hold 'sign'")),
        ] {
            let key = try Examples.key("\(secret),\(member)}")
            #expect(throws: refusal) { try IETF.RFC.`7518`.Signer(.hs256, key: key) }
        }
    }
}
