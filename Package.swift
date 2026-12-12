// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "FoxLogin",
    platforms: [
        .iOS(.v15),
        .macOS(.v12),
    ],
    products: [
        .library(name: "FoxLogin", targets: ["FoxLogin"]),
        // Server side only (Vapor, Hummingbird, ...): session-token verification.
        .library(name: "FoxLoginServer", targets: ["FoxLoginServer"]),
    ],
    dependencies: [
        // SHA-256 for PKCE and Ed25519 for token verification: CryptoKit's API on Apple
        // platforms and on Linux.
        .package(url: "https://github.com/apple/swift-crypto.git", "1.0.0" ..< "6.0.0"),
    ],
    targets: [
        .target(name: "FoxLogin", dependencies: [.product(name: "Crypto", package: "swift-crypto")]),
        // Vendored mldsa-native (ML-DSA-44, portable C); see Sources/CFoxMLDSA/mldsa-native/VENDORED.md.
        // CryptoKit and swift-crypto offer only ML-DSA-65 and ML-DSA-87.
        .target(
            name: "CFoxMLDSA",
            exclude: ["mldsa-native/LICENSE", "mldsa-native/VENDORED.md", "mldsa-native/mldsa"],
            sources: ["foxlogin_mldsa44.c"],
            cSettings: [.headerSearchPath("mldsa-native/mldsa")]
        ),
        .target(
            name: "FoxLoginServer",
            dependencies: ["FoxLogin", "CFoxMLDSA", .product(name: "Crypto", package: "swift-crypto")]
        ),
        .testTarget(
            name: "FoxLoginTests",
            dependencies: ["FoxLogin", "FoxLoginServer", "CFoxMLDSA", .product(name: "Crypto", package: "swift-crypto")],
            resources: [.copy("Fixtures")]
        ),
    ]
)
