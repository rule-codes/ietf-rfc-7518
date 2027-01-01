import IETF_RFC_7518_IETF_RFC_8037
import Testing

@Suite struct `IETF.RFC.7515.JWS+IETF RFC 8037 Tests` {

    @Test
    func `the Ed25519 signature of the JOSE cookbook is made again and is valid`() throws {
        let document = try IETF.RFC.`8259`.Decode.parse(Cookbook.ed25519.utf8.map(Byte.init(bitPattern:)))
        let jws = try IETF.RFC.`7515`.JWS(try #require(document["output"]?["compact"]?.string))
        let key = try IETF.RFC.`7517`.Key(json: try #require(document["input"]?["key"]?.object))
        #expect(jws.isValid(by: try .init(octetKeyPair: key)))
        #expect(try jws.signed(by: .init(octetKeyPair: key, algorithm: .edDSA)).signature == jws.signature)
    }
}
