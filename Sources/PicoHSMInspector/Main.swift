import InspectorCore
import SwiftUI

@main
struct PicoHSMInspectorApp: App {
    var body: some Scene {
        Window("Pico HSM Inspector", id: "inspector") {
            InspectorView()
                .frame(minWidth: 875, minHeight: 580)
        }
        .defaultSize(width: 1060, height: 680)
        .windowToolbarStyle(.unified(showsTitle: false))
        .commands {
            CommandGroup(replacing: .newItem) {}
        }
    }
}
