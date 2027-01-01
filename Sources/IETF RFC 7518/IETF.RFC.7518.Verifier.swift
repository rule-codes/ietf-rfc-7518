public import Byte
import CPU
public import IETF_RFC
import IETF_RFC_2104
public import IETF_RFC_7517
public import IETF_RFC_8017
public import NIST_FIPS_186

extension IETF.RFC.`7518` {

    @frozen public struct Verifier {

        public let algorithm: Algorithm

        package var alternative: Algorithm?

        let function: @Sendable (_ signature: [Byte], _ input: [Byte]) -> Bool

        public init(
            _ algorithm: Algorithm,
            by function: @escaping @Sendable (_ signature: [Byte], _ input: [Byte]) -> Bool
        ) throws(IETF.RFC.`7518`.Error) {
            guard algorithm != .none else { throw .unsupported(algorithm) }
            self.algorithm = algorithm
            self.function = function
        }
    }
}

extension IETF.RFC.`7518`.Verifier {

    public init(_ algorithm: IETF.RFC.`7518`.Algorithm, secret: [Byte]) throws(IETF.RFC.`7518`.Error) {
        let hmac = try algorithm.hmac(secret: secret)
        let secret = secret.map(\.bitPattern)
        try self.init(algorithm) { signature, input in
            CPU.Secret.mark(secret.span.bytes)
            return signature.count == hmac.hash.outputLength
                && hmac.verify(signature.map(\.bitPattern), for: input.map(\.bitPattern), key: secret)
        }
    }

    public init(
        _ algorithm: IETF.RFC.`7518`.Algorithm,
        key: IETF.RFC.`8017`.Key
    ) throws(IETF.RFC.`7518`.Error) {
        switch try algorithm.rsa(key) {
        case .pkcs1(let scheme):
            try self.init(algorithm) { signature, input in
                scheme.verify(signature.map(\.bitPattern), for: input.map(\.bitPattern), key: key)
            }

        case .pss(let scheme):
            try self.init(algorithm) { signature, input in
                scheme.verify(signature.map(\.bitPattern), for: input.map(\.bitPattern), key: key)
            }
        }
    }

    public init(_ key: NIST.FIPS.`186`.ECDSA.P256.PublicKey) {
        self.algorithm = .es256
        self.function = { signature, input in
            do throws(NIST.FIPS.`186`.ECDSA.P256.Error) {
                let signature = try NIST.FIPS.`186`.ECDSA.P256.Signature(rawRepresentation: signature.map(\.bitPattern))
                return key.isValidSignature(signature, for: input.map(\.bitPattern))
            } catch {
                return false
            }
        }
    }

    public init(_ key: NIST.FIPS.`186`.ECDSA.P384.PublicKey) {
        self.algorithm = .es384
        self.function = { signature, input in
            do throws(NIST.FIPS.`186`.ECDSA.P384.Error) {
                let signature = try NIST.FIPS.`186`.ECDSA.P384.Signature(rawRepresentation: signature.map(\.bitPattern))
                return key.isValidSignature(signature, for: input.map(\.bitPattern))
            } catch {
                return false
            }
        }
    }

    public init(
        _ algorithm: IETF.RFC.`7518`.Algorithm,
        key: IETF.RFC.`7517`.Key
    ) throws(IETF.RFC.`7518`.Error) {
        try key.permit(algorithm, to: "verify")
        switch algorithm {
        case .hs256, .hs384, .hs512:
            try self.init(algorithm, secret: key.secret())

        case .rs256, .rs384, .rs512, .ps256, .ps384, .ps512:
            try self.init(algorithm, key: IETF.RFC.`8017`.Key(key))

        case .es256:
            try self.init(NIST.FIPS.`186`.ECDSA.P256.PublicKey(key))

        case .es384:
            try self.init(NIST.FIPS.`186`.ECDSA.P384.PublicKey(key))

        default:
            throw .unsupported(algorithm)
        }
    }

    public func accepts(_ algorithm: IETF.RFC.`7518`.Algorithm) -> Bool {
        algorithm == self.algorithm || algorithm == alternative
    }

    public func isValid(_ signature: [Byte], for input: [Byte]) -> Bool {
        function(signature, input)
    }
}
