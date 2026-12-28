// swift-tools-version: 6.4

import PackageDescription

let package = Package(
    name: "ietf-rfc-7518",
    platforms: [
        .macOS(.v27),
        .iOS(.v27),
        .tvOS(.v27),
        .watchOS(.v27),
        .visionOS(.v27),
    ],
    products: [
        .library(name: "IETF RFC 7518", targets: ["IETF RFC 7518"]),
        .library(name: "IETF RFC 7518 IETF RFC 8037", targets: ["IETF RFC 7518 IETF RFC 8037"]),
    ],
    dependencies: [
        .package(url: "https://github.com/rule-codes/cpu", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-2104", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-4648", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-7515", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-7517", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-8017", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-8032", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-8259", branch: "main"),
        .package(url: "https://github.com/rule-codes/nist-fips-186", branch: "main"),
        .package(url: "https://github.com/rule-codes/byte", branch: "main"),
    ],
    targets: [
        .target(
            name: "IETF RFC 7518",
            dependencies: [
                .product(name: "CPU", package: "cpu"),
                .product(name: "IETF RFC", package: "ietf-rfc"),
                .product(name: "IETF RFC 2104", package: "ietf-rfc-2104"),
                .product(name: "IETF RFC 4648", package: "ietf-rfc-4648"),
                .product(name: "IETF RFC 7515", package: "ietf-rfc-7515"),
                .product(name: "IETF RFC 7517", package: "ietf-rfc-7517"),
                .product(name: "IETF RFC 8017", package: "ietf-rfc-8017"),
                .product(name: "IETF RFC 8259", package: "ietf-rfc-8259"),
                .product(name: "NIST FIPS 186", package: "nist-fips-186"),
                .product(name: "Byte", package: "byte"),
            ]
        ),
        .target(
            name: "IETF RFC 7518 IETF RFC 8037",
            dependencies: [
                .target(name: "IETF RFC 7518"),
                .product(name: "IETF RFC", package: "ietf-rfc"),
                .product(name: "IETF RFC 7517", package: "ietf-rfc-7517"),
                .product(name: "IETF RFC 8032", package: "ietf-rfc-8032"),
                .product(name: "Byte", package: "byte"),
            ]
        ),
        .testTarget(
            name: "IETF RFC 7518 Tests",
            dependencies: [
                .target(name: "IETF RFC 7518")
            ],
            exclude: ["Fixtures"]
        ),
        .testTarget(
            name: "IETF RFC 7518 IETF RFC 8037 Tests",
            dependencies: [
                .target(name: "IETF RFC 7518 IETF RFC 8037")
            ],
            exclude: ["Fixtures"]
        ),
    ],
    swiftLanguageModes: [.v6]
)

for target in package.targets where ![.system, .binary, .plugin, .macro].contains(target.type) {
    target.swiftSettings =
        (target.swiftSettings ?? []) + [
            .strictMemorySafety(),
            .enableUpcomingFeature("ExistentialAny"),
            .enableUpcomingFeature("InternalImportsByDefault"),
            .enableUpcomingFeature("MemberImportVisibility"),
            .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
            .enableUpcomingFeature("InferIsolatedConformances"),
            .enableExperimentalFeature("Lifetimes"),
            .treatAllWarnings(as: .error),
        ]
}
