public import Byte
public import IETF_RFC
import IETF_RFC_4648
public import IETF_RFC_7517
import IETF_RFC_8259

extension IETF.RFC.`7517`.Key {

    public func secret() throws(IETF.RFC.`7518`.Error) -> [Byte] {
        try require("oct")
        return try octets("k")
    }

    package func require(_ type: String) throws(IETF.RFC.`7518`.Error) {
        guard self.type == type else {
            throw .invalid("kty", reason: "is '\(self.type)', not '\(type)'")
        }
    }

    package func require(_ type: String, curve: String) throws(IETF.RFC.`7518`.Error) {
        try require(type)
        let named = try string("crv")
        guard named == curve else {
            throw .invalid("crv", reason: "is '\(named)', not '\(curve)'")
        }
    }

    package func permit(
        _ algorithm: IETF.RFC.`7518`.Algorithm,
        to operation: String
    ) throws(IETF.RFC.`7518`.Error) {
        if let named = self.algorithm, IETF.RFC.`7518`.Algorithm(rawValue: named) != algorithm {
            throw .invalid("alg", reason: "is '\(named)', not '\(algorithm)'")
        }
        if let use, use != "sig" {
            throw .invalid("use", reason: "is '\(use)', not 'sig'")
        }
        if let operations, !operations.contains(operation) {
            throw .invalid("key_ops", reason: "does not hold '\(operation)'")
        }
    }

    func string(_ name: String) throws(IETF.RFC.`7518`.Error) -> String {
        guard let value = json[name] else { throw .missing(name) }
        guard let string = value.string else { throw .invalid(name, reason: "is not a string") }
        return string
    }

    package func octets(_ name: String) throws(IETF.RFC.`7518`.Error) -> [Byte] {
        let text = try string(name)
        guard !text.utf8.contains(UInt8(ascii: "=")),
            let bytes = IETF.RFC.`4648`.Base64.URL.decode(text, strictness: .strict)
        else {
            throw .invalid(name, reason: "is not unpadded Base64URL")
        }
        guard !bytes.isEmpty else { throw .invalid(name, reason: "is empty") }
        return bytes
    }

    func integer(_ name: String) throws(IETF.RFC.`7518`.Error) -> [UInt8] {
        let bytes = try octets(name).map(\.bitPattern)
        guard bytes.count == 1 || bytes.first != 0 else {
            throw .invalid(name, reason: "begins with a zero octet")
        }
        return bytes
    }
}
