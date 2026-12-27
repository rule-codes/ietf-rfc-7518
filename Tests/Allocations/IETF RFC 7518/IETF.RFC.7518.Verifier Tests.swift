#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import IETF_RFC_7518
    import Testing

    extension Allocations {
        @Test
        func `IETF.RFC.7518.Verifier.init(_:key:) of an RSA key`() throws {
            let text =
                #"{"kty":"RSA","n":"ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPM"#
                + #"EzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5"#
                + #"rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-D"#
                + #"WNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ","e":"AQAB"}"#
            let key = try IETF.RFC.`8017`.Key(IETF.RFC.`7517`.Key(text.utf8.map(Byte.init(bitPattern:))))
            Self.record("IETF.RFC.`7518`.Verifier.init(_: IETF.RFC.`7518`.Algorithm, key: IETF.RFC.`8017`.Key)", expected: 1) {
                do { Benchmark.consume(try IETF.RFC.`7518`.Verifier(.rs256, key: key)) } catch {}
            }
        }
    }
#endif
