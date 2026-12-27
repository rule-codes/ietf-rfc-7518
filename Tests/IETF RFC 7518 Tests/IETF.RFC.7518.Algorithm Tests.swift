import IETF_RFC_7518
import Testing

@Suite struct `IETF.RFC.7518.Algorithm Tests` {

    @Test
    func `an unknown name is kept and has no operation`() throws {
        let unknown = IETF.RFC.`7518`.Algorithm(rawValue: "XS256")
        #expect(unknown.description == "XS256")
        #expect(throws: IETF.RFC.`7518`.Error.unsupported(unknown)) {
            try IETF.RFC.`7518`.Verifier(unknown, key: Examples.key(Examples.secret))
        }
    }

    @Test
    func `ES512 is a name without an operation`() throws {
        #expect(throws: IETF.RFC.`7518`.Error.unsupported(.es512)) {
            try IETF.RFC.`7518`.Verifier(.es512, key: Examples.key(Examples.curve))
        }
    }

    @Test
    func `an RSA or EC algorithm takes no secret`() throws {
        let secret = Array(repeating: Byte(bitPattern: 1), count: 64)
        for algorithm in [IETF.RFC.`7518`.Algorithm.rs256, .ps512, .es256] {
            #expect(throws: IETF.RFC.`7518`.Error.unsupported(algorithm)) {
                try IETF.RFC.`7518`.Signer(algorithm, secret: secret)
            }
            #expect(throws: IETF.RFC.`7518`.Error.unsupported(algorithm)) {
                try IETF.RFC.`7518`.Verifier(algorithm, secret: secret)
            }
        }
    }
}
