public import Byte
import CPU
public import IETF_RFC
import IETF_RFC_2104
public import IETF_RFC_7517
public import IETF_RFC_8017
public import NIST_FIPS_186

extension IETF.RFC.`7518` {

    @frozen public struct Signer {

        public let algorithm: Algorithm

        let function: @Sendable (_ input: [Byte]) -> [Byte]?

        public init(
            _ algorithm: Algorithm,
            by function: @escaping @Sendable (_ input: [Byte]) -> [Byte]?
        ) throws(IETF.RFC.`7518`.Error) {
            guard algorithm != .none else { throw .unsupported(algorithm) }
            self.algorithm = algorithm
            self.function = function
        }
    }
}

extension IETF.RFC.`7518`.Signer {

    public init(_ algorithm: IETF.RFC.`7518`.Algorithm, secret: [Byte]) throws(IETF.RFC.`7518`.Error) {
        let hmac = try algorithm.hmac(secret: secret)
        let secret = secret.map(\.bitPattern)
        try self.init(algorithm) { input in
            CPU.Secret.mark(secret.span.bytes)
            let code = hmac.code(for: input.map(\.bitPattern), key: secret)
            CPU.Secret.release(code.span.bytes)
            return code.map(Byte.init(bitPattern:))
        }
    }

    public init(
        _ algorithm: IETF.RFC.`7518`.Algorithm,
        key: IETF.RFC.`8017`.PrivateKey
    ) throws(IETF.RFC.`7518`.Error) {
        switch try algorithm.rsa(key.publicKey) {
        case .pkcs1(let scheme):
            try self.init(algorithm) { input in
                scheme.sign(input.map(\.bitPattern), key: key)?.map(Byte.init(bitPattern:))
            }

        case .pss(let scheme):
            try self.init(algorithm) { input in
                scheme.sign(input.map(\.bitPattern), key: key)?.map(Byte.init(bitPattern:))
            }
        }
    }

    public init(_ key: NIST.FIPS.`186`.ECDSA.P256.PrivateKey) {
        self.algorithm = .es256
        self.function = { input in
            key.signature(for: input.map(\.bitPattern)).rawRepresentation.map(Byte.init(bitPattern:))
        }
    }

    public init(
        _ algorithm: IETF.RFC.`7518`.Algorithm,
        key: IETF.RFC.`7517`.Key
    ) throws(IETF.RFC.`7518`.Error) {
        try key.permit(algorithm, to: "sign")
        switch algorithm {
        case .hs256, .hs384, .hs512:
            try self.init(algorithm, secret: key.secret())

        case .rs256, .rs384, .rs512, .ps256, .ps384, .ps512:
            try self.init(algorithm, key: IETF.RFC.`8017`.PrivateKey(key))

        case .es256:
            try self.init(NIST.FIPS.`186`.ECDSA.P256.PrivateKey(key))

        default:
            throw .unsupported(algorithm)
        }
    }

    public func signature(for input: [Byte]) throws(IETF.RFC.`7518`.Error) -> [Byte] {
        guard let signature = function(input) else { throw .unsigned }
        return signature
    }
}
