import IETF_RFC
import IETF_RFC_2104
import IETF_RFC_8017

extension IETF.RFC.`7518`.Algorithm {

    enum RSA {

        case pkcs1(IETF.RFC.`8017`.RSASSA.PKCS1)

        case pss(IETF.RFC.`8017`.RSASSA.PSS)
    }

    var hmac: IETF.RFC.`2104`.HMAC? {
        switch self {
        case .hs256: .init(.sha256)
        case .hs384: .init(.sha384)
        case .hs512: .init(.sha512)
        default: nil
        }
    }

    var rsa: RSA? {
        switch self {
        case .rs256: .pkcs1(.init(.sha256))
        case .rs384: .pkcs1(.init(.sha384))
        case .rs512: .pkcs1(.init(.sha512))
        case .ps256: .pss(.init(.sha256))
        case .ps384: .pss(.init(.sha384))
        case .ps512: .pss(.init(.sha512))
        default: nil
        }
    }

    func hmac(secret: [Byte]) throws(IETF.RFC.`7518`.Error) -> IETF.RFC.`2104`.HMAC {
        guard let hmac else { throw .unsupported(self) }
        guard secret.count >= hmac.hash.outputLength else {
            throw .secret(length: secret.count, least: hmac.hash.outputLength)
        }
        return hmac
    }

    func rsa(_ key: IETF.RFC.`8017`.Key) throws(IETF.RFC.`7518`.Error) -> RSA {
        guard let rsa else { throw .unsupported(self) }
        guard key.bits >= 2048 else { throw .modulus(bits: key.bits) }
        return rsa
    }
}
