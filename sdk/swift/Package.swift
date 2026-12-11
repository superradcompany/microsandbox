// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "Microsandbox",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "Microsandbox",
            targets: ["Microsandbox"]
        ),
    ],
    targets: [
        .target(
            name: "Microsandbox",
            path: "Sources/Microsandbox"
        ),
        .testTarget(
            name: "MicrosandboxTests",
            dependencies: ["Microsandbox"],
            path: "Tests/MicrosandboxTests"
        ),
    ]
)
