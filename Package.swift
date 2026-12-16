// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "FoxLogin",
    platforms: [
        .iOS(.v15),
        .macOS(.v12),
    ],
    products: [
        // Frontend (publishable key; iPhone, iPad, Mac apps): the core client
        // `FoxLoginFrontend`, and one product per feature. A feature that is not
        // imported is not linked into the app.
        .library(name: "FoxLoginFrontend", targets: ["FoxLoginFrontend"]),
        .library(name: "FoxLoginSocial", targets: ["FoxLoginSocial"]),
        .library(name: "FoxLoginMagicLink", targets: ["FoxLoginMagicLink"]),
        .library(name: "FoxLoginPasskeys", targets: ["FoxLoginPasskeys"]),
        .library(name: "FoxLoginMfa", targets: ["FoxLoginMfa"]),
        .library(name: "FoxLoginSms", targets: ["FoxLoginSms"]),
        .library(name: "FoxLoginHosted", targets: ["FoxLoginHosted"]),
        .library(name: "FoxLoginInvitations", targets: ["FoxLoginInvitations"]),
        // All-in-one frontend, as in earlier versions: the core and every feature
        // (`FoxLoginClient`, `handleRedirect`).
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
        // The frontend core: no swift-crypto (FoxLoginHosted and FoxLoginSocial need SHA-256).
        .target(name: "FoxLoginFrontend"),
        .target(name: "FoxLoginSocial", dependencies: ["FoxLoginFrontend", .product(name: "Crypto", package: "swift-crypto")]),
        .target(name: "FoxLoginMagicLink", dependencies: ["FoxLoginFrontend"]),
        .target(name: "FoxLoginPasskeys", dependencies: ["FoxLoginFrontend"]),
        .target(name: "FoxLoginMfa", dependencies: ["FoxLoginFrontend"]),
        .target(name: "FoxLoginSms", dependencies: ["FoxLoginFrontend"]),
        .target(name: "FoxLoginHosted", dependencies: ["FoxLoginFrontend", .product(name: "Crypto", package: "swift-crypto")]),
        .target(name: "FoxLoginInvitations", dependencies: ["FoxLoginFrontend"]),
        .target(
            name: "FoxLogin",
            dependencies: [
                "FoxLoginFrontend", "FoxLoginSocial", "FoxLoginMagicLink", "FoxLoginPasskeys",
                "FoxLoginMfa", "FoxLoginSms", "FoxLoginHosted", "FoxLoginInvitations",
            ]
        ),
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
            dependencies: ["FoxLoginFrontend", "CFoxMLDSA", .product(name: "Crypto", package: "swift-crypto")]
        ),
        .testTarget(
            name: "FoxLoginTests",
            dependencies: ["FoxLogin", "FoxLoginFrontend", "FoxLoginServer", "CFoxMLDSA", .product(name: "Crypto", package: "swift-crypto")],
            resources: [.copy("Fixtures")]
        ),
        // The core with only some feature products (no FoxLogin): each part works alone.
        .testTarget(
            name: "FoxLoginSplitTests",
            dependencies: ["FoxLoginFrontend", "FoxLoginSocial", "FoxLoginMagicLink", "FoxLoginPasskeys"]
        ),
    ]
)
