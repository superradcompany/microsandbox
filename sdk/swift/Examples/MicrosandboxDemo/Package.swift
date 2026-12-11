// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "MicrosandboxDemo",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .executable(name: "MicrosandboxDemo", targets: ["MicrosandboxDemo"]),
    ],
    dependencies: [
        .package(name: "Microsandbox", path: "../.."),
    ],
    targets: [
        .executableTarget(
            name: "MicrosandboxDemo",
            dependencies: [
                .product(name: "Microsandbox", package: "Microsandbox"),
            ],
            path: "Sources/MicrosandboxDemo"
        ),
    ]
)
