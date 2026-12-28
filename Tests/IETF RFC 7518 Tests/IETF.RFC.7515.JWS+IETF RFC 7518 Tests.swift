import IETF_RFC_7518
import Testing

@Suite struct `IETF.RFC.7515.JWS+IETF RFC 7518 Tests` {

    static let differing: [(file: String, reason: String)] = [
        ("jws/4_3.ecdsa_signature.json", "P-521 is not implemented, so ES512 is refused"),
        ("jws/4_6.protecting_specific_header_fields.json", "no package reads or writes the JSON serialization of a JWS; the signature is valid through the compact parts"),
        ("jws/4_7.protecting_content_only.json", "no package reads or writes the JSON serialization of a JWS; the signature is valid over the signing input"),
        ("jws/4_8.multiple_signatures.json, RS256", "no package reads or writes the JSON serialization of a JWS; the signature is valid through the compact parts"),
        ("jws/4_8.multiple_signatures.json, ES512", "no package reads or writes the JSON serialization of a JWS; P-521 is not implemented"),
        ("jws/4_8.multiple_signatures.json, HS256", "no package reads or writes the JSON serialization of a JWS; the signature is valid through the compact parts"),
        ("jwe/5_1.key_encryption_using_rsa_v15_and_aes-hmac-sha2.json", "no package encrypts or decrypts a JWE"),
        ("jwe/5_2.key_encryption_using_rsa-oaep_with_aes-gcm.json", "no package encrypts or decrypts a JWE"),
        ("jwe/5_3.key_wrap_using_pbes2-aes-keywrap_with-aes-cbc-hmac-sha2.json", "no package encrypts or decrypts a JWE"),
        ("jwe/5_4.key_agreement_with_key_wrapping_using_ecdh-es_and_aes-keywrap_with_aes-gcm.json", "no package encrypts or decrypts a JWE"),
        ("jwe/5_5.key_agreement_using_ecdh-es_with_aes-cbc-hmac-sha2.json", "no package encrypts or decrypts a JWE"),
        ("jwe/5_6.direct_encryption_using_aes-gcm.json", "no package encrypts or decrypts a JWE"),
        ("jwe/5_7.key_wrap_using_aes-gcm_keywrap_with_aes-cbc-hmac-sha2.json", "no package encrypts or decrypts a JWE"),
        ("jwe/5_8.key_wrap_using_aes-keywrap_with_aes-gcm.json", "no package encrypts or decrypts a JWE"),
        ("jwe/5_9.compressed_content.json", "no package encrypts or decrypts a JWE"),
        ("jwe/5_10.including_additional_authentication_data.json", "no package encrypts or decrypts a JWE"),
        ("jwe/5_11.protecting_specific_header_fields.json", "no package encrypts or decrypts a JWE"),
        ("jwe/5_12.protecting_content_only.json", "no package encrypts or decrypts a JWE"),
        ("jwe/5_13.encrypting_to_multiple_recipients.json", "no package encrypts or decrypts a JWE"),
        ("curve25519/ecdh-es.json", "no package encrypts or decrypts a JWE"),
        ("6.nesting_signatures_and_encryption.json, encrypt", "no package encrypts or decrypts a JWE"),
        ("rfc7797/4.2.hmac-sha2_b64_false.json", "the unencoded payload of RFC 7797 is not implemented"),
        ("rfc7797/hmac-sha2_b64_false.json", "the unencoded payload of RFC 7797 is not implemented"),
    ]

    @Test(
        arguments: [
            (Cookbook.rsa15, nil),
            (Cookbook.hmac, nil),
        ] as [(String, String?)]
    )
    func `a deterministic signature of the JOSE cookbook is made again`(
        document: String,
        member: String?
    ) throws {
        let example = try Self.example(document, member)
        let jws = try IETF.RFC.`7515`.JWS(try #require(example["output"]?["compact"]?.string))
        let signer = try IETF.RFC.`7518`.Signer(
            .init(rawValue: jws.header.algorithm),
            key: try Self.key(try #require(example["input"]?["key"]))
        )
        #expect(try jws.signed(by: signer).signature == jws.signature)
    }

    @Test(
        arguments: [
            (Cookbook.rsa15, nil),
            (Cookbook.rsaPSS, nil),
            (Cookbook.hmac, nil),
            (Cookbook.nesting, "sign"),
        ] as [(String, String?)]
    )
    func `a compact signature of the JOSE cookbook is valid, and a changed payload is not`(
        document: String,
        member: String?
    ) throws {
        let example = try Self.example(document, member)
        let jws = try IETF.RFC.`7515`.JWS(try #require(example["output"]?["compact"]?.string))
        let key = try Self.key(try #require(example["input"]?["key"]))
        let algorithm = IETF.RFC.`7518`.Algorithm(rawValue: jws.header.algorithm)
        let verifier = try IETF.RFC.`7518`.Verifier(algorithm, key: key)
        #expect(jws.isValid(by: verifier))
        let other = IETF.RFC.`7515`.JWS(
            header: jws.header,
            payload: jws.payload + [Byte(bitPattern: 1)],
            signature: jws.signature
        )
        #expect(!other.isValid(by: verifier))
        let signer = try IETF.RFC.`7518`.Signer(algorithm, key: key)
        #expect(try jws.signed(by: signer).isValid(by: verifier))
    }

    @Test
    func `the detached signature of the JOSE cookbook is valid over its payload`() throws {
        let example = try Self.example(Cookbook.detached)
        let detached = try IETF.RFC.`7515`.JWS(try #require(example["output"]?["compact"]?.string))
        let jws = IETF.RFC.`7515`.JWS(
            header: detached.header,
            payload: Self.bytes(try #require(example["input"]?["payload"]?.string)),
            signature: detached.signature
        )
        let verifier = try IETF.RFC.`7518`.Verifier(.hs256, key: try Self.key(try #require(example["input"]?["key"])))
        #expect(jws.isValid(by: verifier))
        #expect(!detached.isValid(by: verifier))
    }

    @Test
    func `the signature beside an unprotected header is valid`() throws {
        let example = try Self.example(Cookbook.headerFields)
        let flat = try #require(example["output"]?["json_flat"])
        let jws = try IETF.RFC.`7515`.JWS(try Self.compact(flat, payload: flat))
        let verifier = try IETF.RFC.`7518`.Verifier(.hs256, key: try Self.key(try #require(example["input"]?["key"])))
        #expect(jws.isValid(by: verifier))
    }

    @Test
    func `the signature without a protected header is valid over its signing input`() throws {
        let example = try Self.example(Cookbook.contentOnly)
        let flat = try #require(example["output"]?["json_flat"])
        let carrier = try #require(flat["signature"]?.string)
        let signature = try IETF.RFC.`7515`.JWS("eyJhbGciOiJIUzI1NiJ9..\(carrier)").signature
        let input = Self.bytes(try #require(example["signing"]?["sig-input"]?.string))
        let verifier = try IETF.RFC.`7518`.Verifier(.hs256, key: try Self.key(try #require(example["input"]?["key"])))
        #expect(verifier.isValid(signature, for: input))
        #expect(!verifier.isValid(signature, for: input + [Byte(bitPattern: 1)]))
    }

    @Test
    func `each RS256 and HS256 signature of the multiple signatures example is valid`() throws {
        let example = try Self.example(Cookbook.multiple)
        let payload = try #require(example["output"]?["json"])
        let keys = try #require(example["input"]?["key"]?.array)
        var verified: [String] = []
        for (signing, member) in zip(try #require(example["signing"]?.array), keys) where signing["protected"] != nil {
            let jws = try IETF.RFC.`7515`.JWS(try Self.compact(try #require(signing["json"]), payload: payload))
            let verifier = try IETF.RFC.`7518`.Verifier(
                .init(rawValue: jws.header.algorithm),
                key: try Self.key(member)
            )
            #expect(jws.isValid(by: verifier))
            verified.append(jws.header.algorithm)
        }
        #expect(verified == ["RS256", "HS256"])
    }

    @Test
    func `the ES512 example and its P-521 key are refused, for P-521 is not implemented`() throws {
        let example = try Self.example(Cookbook.ecdsa)
        let key = try Self.key(try #require(example["input"]?["key"]))
        #expect(throws: IETF.RFC.`7518`.Error.unsupported(.es512)) {
            try IETF.RFC.`7518`.Verifier(.es512, key: key)
        }
        #expect(throws: IETF.RFC.`7518`.Error.unsupported(.es512)) {
            try IETF.RFC.`7518`.Signer(.es512, key: try Self.key(try Self.example(Cookbook.ecPrivate)))
        }
    }

    @Test
    func `the RSA keys of the JOSE cookbook sign and verify as a pair`() throws {
        let signer = try IETF.RFC.`7518`.Signer(.ps256, key: try Self.key(try Self.example(Cookbook.rsaPrivate)))
        let verifier = try IETF.RFC.`7518`.Verifier(.ps256, key: try Self.key(try Self.example(Cookbook.rsaPublic)))
        let input = Self.bytes(Cookbook.commit)
        #expect(verifier.isValid(try signer.signature(for: input), for: input))
    }

    @Test
    func `the symmetric keys of the JOSE cookbook are secrets, and the encryption key does not sign`() throws {
        let mac = try Self.key(try Self.example(Cookbook.macKey))
        #expect(try mac.secret().count == 32)
        let encryption = try Self.key(try Self.example(Cookbook.encryptionKey))
        #expect(try encryption.secret().count == 32)
        #expect(throws: IETF.RFC.`7518`.Error.invalid("alg", reason: "is 'A256GCM', not 'HS256'")) {
            try IETF.RFC.`7518`.Signer(.hs256, key: encryption)
        }
    }

    private static func example(
        _ document: String,
        _ member: String? = nil
    ) throws -> IETF.RFC.`8259`.Value {
        let value = try IETF.RFC.`8259`.Decode.parse(bytes(document))
        guard let member else { return value }
        return try #require(value[member])
    }

    private static func key(_ value: IETF.RFC.`8259`.Value) throws -> IETF.RFC.`7517`.Key {
        try IETF.RFC.`7517`.Key(json: try #require(value.object))
    }

    private static func bytes(_ text: String) -> [Byte] {
        text.utf8.map(Byte.init(bitPattern:))
    }

    private static func compact(
        _ signature: IETF.RFC.`8259`.Value,
        payload: IETF.RFC.`8259`.Value
    ) throws -> String {
        let header = try #require(signature["protected"]?.string)
        let body = try #require(payload["payload"]?.string)
        let tail = try #require(signature["signature"]?.string)
        return "\(header).\(body).\(tail)"
    }
}
