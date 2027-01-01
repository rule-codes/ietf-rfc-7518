public import IETF_RFC
public import IETF_RFC_7518

extension IETF.RFC.`7518`.Algorithm {

    public static let edDSA = Self(rawValue: "EdDSA")

    public static let ed25519 = Self(rawValue: "Ed25519")
}
