import IETF_RFC_7518_IETF_RFC_8037
import Testing

@Suite struct `IETF.RFC.7518.Signer+IETF RFC 8037 Tests` {

    static let secret =
        #"{"kty":"OKP","crv":"Ed25519","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#

    static let point = #"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#

    static let token =
        "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc."
        + "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"

    static func key(_ text: String) throws -> IETF.RFC.`7517`.Key {
        try IETF.RFC.`7517`.Key(text.utf8.map(Byte.init(bitPattern:)))
    }

    @Test
    func `the private key of appendix A.1 has the public key of A.2`() throws {
        let secret = try IETF.RFC.`8032`.Ed25519.PrivateKey(Self.key(Self.secret))
        #expect(try secret.publicKey == IETF.RFC.`8032`.Ed25519.PublicKey(Self.key(Self.point)))
    }

    @Test
    func `signing gives the token of appendix A.4`() throws {
        let jws = IETF.RFC.`7515`.JWS(
            header: try .init(algorithm: IETF.RFC.`7518`.Algorithm.edDSA.description),
            payload: "Example of Ed25519 signing".utf8.map(Byte.init(bitPattern:))
        )
        #expect(try jws.signed(by: .init(octetKeyPair: Self.key(Self.secret), algorithm: .edDSA)).description == Self.token)
    }

    @Test
    func `the public key checks the token of appendix A.5, and no changed one`() throws {
        let verifier = try IETF.RFC.`7518`.Verifier(octetKeyPair: Self.key(Self.point))
        let jws = try IETF.RFC.`7515`.JWS(Self.token)
        #expect(jws.isValid(by: verifier))
        #expect(!IETF.RFC.`7515`.JWS(header: jws.header, payload: [Byte(bitPattern: 1)], signature: jws.signature).isValid(by: verifier))
        #expect(!IETF.RFC.`7515`.JWS(header: try .init(algorithm: "none"), payload: jws.payload, signature: jws.signature).isValid(by: verifier))
    }

    static func marked(_ text: String, _ algorithm: String) throws -> IETF.RFC.`7517`.Key {
        try key(text.dropLast() + #","alg":""# + algorithm + #""}"#)
    }

    @Test
    func `an Ed25519 key signs as Ed25519, and its token is valid under no other name`() throws {
        let signer = try IETF.RFC.`7518`.Signer(octetKeyPair: Self.key(Self.secret))
        let jws = try IETF.RFC.`7515`.JWS(
            header: .init(algorithm: "Ed25519"),
            payload: [Byte(bitPattern: 1)]
        ).signed(by: signer)
        #expect(signer.algorithm == .ed25519)
        #expect(try jws.isValid(by: .init(octetKeyPair: Self.key(Self.point))))
        #expect(try jws.isValid(by: .init(octetKeyPair: Self.marked(Self.point, "Ed25519"))))
        #expect(try !jws.isValid(by: .init(octetKeyPair: Self.marked(Self.point, "EdDSA"))))
    }

    @Test
    func `a key marked EdDSA or Ed25519 signs and checks only under that name`() throws {
        #expect(try IETF.RFC.`7518`.Signer(octetKeyPair: Self.marked(Self.secret, "EdDSA")).algorithm == .edDSA)
        #expect(try IETF.RFC.`7518`.Signer(octetKeyPair: Self.marked(Self.secret, "Ed25519")).algorithm == .ed25519)
        let old = try IETF.RFC.`7515`.JWS(Self.token)
        #expect(try old.isValid(by: .init(octetKeyPair: Self.marked(Self.point, "EdDSA"))))
        #expect(try !old.isValid(by: .init(octetKeyPair: Self.marked(Self.point, "Ed25519"))))
    }

    @Test
    func `an Ed25519 key takes no other algorithm`() throws {
        let secret = try IETF.RFC.`8032`.Ed25519.PrivateKey(Self.key(Self.secret))
        #expect(throws: IETF.RFC.`7518`.Error.unsupported(.es256)) {
            try IETF.RFC.`7518`.Signer(secret, algorithm: .es256)
        }
        #expect(throws: IETF.RFC.`7518`.Error.unsupported(.es256)) {
            try IETF.RFC.`7518`.Verifier(secret.publicKey, algorithm: .es256)
        }
        #expect(throws: IETF.RFC.`7518`.Error.invalid("alg", reason: "is 'ES256', not 'Ed25519'")) {
            try IETF.RFC.`7518`.Verifier(octetKeyPair: Self.marked(Self.point, "ES256"))
        }
    }

    @Test
    func `a key of X25519, of another length, or with another key's d is refused`() throws {
        #expect(throws: IETF.RFC.`7518`.Error.invalid("crv", reason: "is 'X25519', not 'Ed25519'")) {
            try IETF.RFC.`7518`.Verifier(octetKeyPair: Self.key(Self.point.replacing("Ed25519", with: "X25519")))
        }
        #expect(throws: IETF.RFC.`7518`.Error.self) {
            try IETF.RFC.`7518`.Verifier(octetKeyPair: Self.key(#"{"kty":"OKP","crv":"Ed25519","x":"AQID"}"#))
        }
        #expect(throws: IETF.RFC.`7518`.Error.invalid("d", reason: "does not belong to 'x'")) {
            try IETF.RFC.`7518`.Signer(octetKeyPair: Self.key(Self.secret.replacing("nWGx", with: "nWGy")))
        }
        #expect(throws: IETF.RFC.`7518`.Error.invalid("d", reason: "is no private key of Ed25519")) {
            try IETF.RFC.`7518`.Signer(octetKeyPair: Self.key(Self.point.dropLast() + #","d":"AQID"}"#))
        }
        #expect(throws: IETF.RFC.`7518`.Error.missing("d")) { try IETF.RFC.`7518`.Signer(octetKeyPair: Self.key(Self.point)) }
    }

    @Test
    func `an Ed25519 key is never the secret of an HMAC`() throws {
        #expect(throws: IETF.RFC.`7518`.Error.invalid("kty", reason: "is 'OKP', not 'oct'")) {
            try IETF.RFC.`7518`.Verifier(.hs256, key: Self.key(Self.point))
        }
    }

    @Test
    func `an Ed25519 key signs and checks only where its use and operations allow it`() throws {
        let signing = try Self.key(Self.secret.dropLast() + #","key_ops":["sign"]}"#)
        #expect(try IETF.RFC.`7518`.Signer(octetKeyPair: signing).algorithm == .ed25519)
        #expect(throws: IETF.RFC.`7518`.Error.invalid("key_ops", reason: "does not hold 'verify'")) {
            try IETF.RFC.`7518`.Verifier(octetKeyPair: signing)
        }
        let checking = try Self.key(Self.secret.dropLast() + #","key_ops":["verify"]}"#)
        #expect(try IETF.RFC.`7518`.Verifier(octetKeyPair: checking).algorithm == .ed25519)
        #expect(throws: IETF.RFC.`7518`.Error.invalid("key_ops", reason: "does not hold 'sign'")) {
            try IETF.RFC.`7518`.Signer(octetKeyPair: checking)
        }
    }
}
