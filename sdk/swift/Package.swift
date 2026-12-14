// swift-tools-version: 6.0

import Foundation
import PackageDescription

let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let xcframeworkURL = packageDir.appendingPathComponent("MicrosandboxFFI.xcframework")
let useXCFramework = FileManager.default.fileExists(atPath: xcframeworkURL.path)

let repoRoot = packageDir.deletingLastPathComponent().deletingLastPathComponent()
let rustStaticLib = repoRoot.appendingPathComponent("target/release-small/libmicrosandbox_uniffi.a").path

let ffiTarget: Target = useXCFramework
    ? .binaryTarget(name: "microsandbox_uniffiFFI", path: "MicrosandboxFFI.xcframework")
    : .target(
        name: "microsandbox_uniffiFFI",
        path: "Sources/microsandbox_uniffiFFI",
        publicHeadersPath: "include"
    )

let localLinkerSettings: [LinkerSetting] = useXCFramework
    ? [
        .linkedFramework("Security", .when(platforms: [.macOS])),
        .linkedFramework("SystemConfiguration", .when(platforms: [.macOS])),
        .linkedFramework("Hypervisor", .when(platforms: [.macOS])),
    ]
    : [
        .unsafeFlags([rustStaticLib]),
        .linkedFramework("Security", .when(platforms: [.macOS])),
        .linkedFramework("SystemConfiguration", .when(platforms: [.macOS])),
        .linkedFramework("Hypervisor", .when(platforms: [.macOS])),
    ]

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
        ffiTarget,
        .target(
            name: "MicrosandboxUniFFI",
            dependencies: ["microsandbox_uniffiFFI"],
            path: "Sources/MicrosandboxUniFFI",
            swiftSettings: [
                .swiftLanguageMode(.v5),
            ]
        ),
        .target(
            name: "Microsandbox",
            dependencies: ["MicrosandboxUniFFI"],
            path: "Sources/Microsandbox",
            linkerSettings: localLinkerSettings
        ),
        .testTarget(
            name: "MicrosandboxTests",
            dependencies: ["Microsandbox"],
            path: "Tests/MicrosandboxTests",
            linkerSettings: localLinkerSettings
        ),
    ]
)
