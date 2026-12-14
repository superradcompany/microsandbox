// swift-tools-version: 5.9

import PackageDescription

let package = Package(
    name: "microsandbox_flutter",
    platforms: [
        .iOS("16.0"),
    ],
    products: [
        .library(
            name: "microsandbox-flutter",
            targets: ["microsandbox_flutter"]
        ),
    ],
    dependencies: [
        .package(path: "../../../swift"),
    ],
    targets: [
        .target(
            name: "microsandbox_flutter",
            dependencies: [
                .product(name: "Microsandbox", package: "swift"),
            ]
        ),
    ]
)
