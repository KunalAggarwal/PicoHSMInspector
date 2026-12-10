import Cryptoki
import Foundation

public enum BOOTSELWait: Sendable {
    case idle
    case waiting(seconds: Int)
    case unavailable
    case unsupported

    public static func read(deviceID: UInt64) async -> Self {
        await Task.detached(priority: .userInitiated) {
            switch inspector_bootsel_wait(deviceID) {
            case 0: return Self.idle
            case -2: return Self.unsupported
            case let milliseconds where milliseconds > 0:
                return Self.waiting(seconds: (Int(milliseconds) + 999) / 1_000)
            default: return Self.unavailable
            }
        }.value
    }
}
