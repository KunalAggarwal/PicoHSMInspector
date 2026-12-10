// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "PicoHSMInspector",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "PicoHSMInspector", targets: ["PicoHSMInspector"]),
        .library(name: "InspectorCore", targets: ["InspectorCore"])
    ],
    targets: [
        .target(name: "Cryptoki", linkerSettings: [.linkedFramework("IOKit"), .linkedFramework("PCSC")]),
        .target(name: "InspectorCore", dependencies: ["Cryptoki"]),
        .executableTarget(name: "PicoHSMInspector", dependencies: ["InspectorCore"]),
        .testTarget(name: "InspectorCoreTests", dependencies: ["InspectorCore", "Cryptoki"])
    ]
)
