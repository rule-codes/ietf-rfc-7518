# ietf-rfc-7518

An independent implementation of IETF RFC 7518. Not affiliated with, endorsed by or certified by the IETF.

Use this package when you sign or check a JSON Web Signature with one of the algorithms of RFC 7518 (HS256 to PS512, ES256, ES384) or with EdDSA of RFC 8037, or need the key that a JSON Web Key holds.

Class: standard.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €2,000 a year.

Besides its own tests, this package is covered by the public test data of Wycheproof.

## Install

- `.package(url: "https://github.com/rule-codes/ietf-rfc-7518", branch: "main")`
- `.product(name: "IETF RFC 7518", package: "ietf-rfc-7518")`
- `.product(name: "IETF RFC 7518 IETF RFC 8037", package: "ietf-rfc-7518")`

Module `Either` here has the same name as the one of pointfreeco/swift-prelude; to use both, write:

`.product(name: "Either", package: "swift-prelude", moduleAliases: ["Either": "PointFreeEither"])`

Module `Storage` here has the same name as the one of supabase/supabase-swift; to use both, write:

`.product(name: "Storage", package: "supabase-swift", moduleAliases: ["Storage": "SupabaseStorage"])`

Module `Tagged` here has the same name as the one of pointfreeco/swift-tagged; to use both, write:

`.product(name: "Tagged", package: "swift-tagged", moduleAliases: ["Tagged": "PointFreeTagged"])`

## Products

- `IETF RFC 7518` (library)
- `IETF RFC 7518 IETF RFC 8037` (library)

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### IETF_RFC_7518

- `IETF.RFC.7518` (enum)
- `IETF.RFC.7518.Algorithm` (struct)
- `IETF.RFC.7518.Error` (enum)
- `IETF.RFC.7518.Signer` (struct)
- `IETF.RFC.7518.Verifier` (struct)

## Later documents

- Follows RFC 9864: Sections 2.2 and 4.1: Ed25519 tokens are signed as Ed25519; the deprecated EdDSA (section 4.1.2) is still verified.

## Notice

The notices of third-party material are in [NOTICE.md](NOTICE.md).
