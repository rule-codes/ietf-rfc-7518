# ietf-rfc-7518

An independent implementation of IETF RFC 7518. Not affiliated with, endorsed by or certified by the IETF.

RFC 7518: the algorithms of JSON Web Signature and Encryption.

Class: standard.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €2,000 a year.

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
