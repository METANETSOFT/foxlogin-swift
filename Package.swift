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
    targets: [
        .target(name: "FoxLogin"),
        .testTarget(name: "FoxLoginTests", dependencies: ["FoxLogin"]),
    ]
)
