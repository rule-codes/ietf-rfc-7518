import IETF_RFC_7518
import Testing

@Suite struct `IETF.RFC.7518.Error Tests` {

    @Test(arguments: [
        (IETF.RFC.`7518`.Error.unsupported(.none), "No operation for the algorithm 'none' with this key"),
        (.mismatch(header: .hs256, key: .rs256), "The header names the algorithm 'HS256', and the key is for 'RS256'"),
        (.secret(length: 3, least: 32), "The secret has 3 bytes, fewer than 32"),
        (.modulus(bits: 1024), "The RSA modulus has 1024 bits, fewer than 2048"),
        (.missing("n"), "The key has no 'n'"),
        (.invalid("x", reason: "is empty"), "The key parameter 'x' is empty"),
        (.unsigned, "The key gives no signature"),
    ])
    func `an error says what is wrong`(error: IETF.RFC.`7518`.Error, text: String) {
        #expect(error.description == text)
    }
}
