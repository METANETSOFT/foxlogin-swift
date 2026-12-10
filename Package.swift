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
    ],
    dependencies: [
        // SHA-256 for PKCE: CryptoKit's API on Apple platforms and on Linux.
        .package(url: "https://github.com/apple/swift-crypto.git", "1.0.0" ..< "6.0.0"),
    ],
    targets: [
        .target(name: "FoxLogin", dependencies: [.product(name: "Crypto", package: "swift-crypto")]),
        .testTarget(name: "FoxLoginTests", dependencies: ["FoxLogin", .product(name: "Crypto", package: "swift-crypto")]),
    ]
)
