public import IETF_RFC

extension IETF.RFC.`7518` {

    @frozen public struct Algorithm: RawRepresentable, Hashable {

        public let rawValue: String

        public init(rawValue: String) {
            self.rawValue = rawValue
        }
    }
}

extension IETF.RFC.`7518`.Algorithm {

    public static let hs256 = Self(rawValue: "HS256")

    public static let hs384 = Self(rawValue: "HS384")

    public static let hs512 = Self(rawValue: "HS512")

    public static let rs256 = Self(rawValue: "RS256")

    public static let rs384 = Self(rawValue: "RS384")

    public static let rs512 = Self(rawValue: "RS512")

    public static let es256 = Self(rawValue: "ES256")

    public static let es384 = Self(rawValue: "ES384")

    public static let es512 = Self(rawValue: "ES512")

    public static let ps256 = Self(rawValue: "PS256")

    public static let ps384 = Self(rawValue: "PS384")

    public static let ps512 = Self(rawValue: "PS512")

    public static let none = Self(rawValue: "none")
}

extension IETF.RFC.`7518`.Algorithm: CustomStringConvertible {

    public var description: String { rawValue }
}
