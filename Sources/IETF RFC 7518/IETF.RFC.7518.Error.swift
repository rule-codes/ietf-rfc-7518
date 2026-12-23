public import IETF_RFC

extension IETF.RFC.`7518` {

    @frozen public enum Error: Swift.Error, Hashable {

        case unsupported(Algorithm)

        case mismatch(header: Algorithm, key: Algorithm)

        case secret(length: Int, least: Int)

        case modulus(bits: Int)

        case missing(String)

        case invalid(String, reason: String)

        case unsigned
    }
}

extension IETF.RFC.`7518`.Error: CustomStringConvertible {
    public var description: String {
        switch self {
        case .unsupported(let algorithm):
            return "No operation for the algorithm '\(algorithm)' with this key"

        case .mismatch(let header, let key):
            return "The header names the algorithm '\(header)', and the key is for '\(key)'"

        case .secret(let length, let least):
            return "The secret has \(length) bytes, fewer than \(least)"

        case .modulus(let bits):
            return "The RSA modulus has \(bits) bits, fewer than 2048"

        case .missing(let name):
            return "The key has no '\(name)'"

        case .invalid(let name, let reason):
            return "The key parameter '\(name)' \(reason)"

        case .unsigned:
            return "The key gives no signature"
        }
    }
}
