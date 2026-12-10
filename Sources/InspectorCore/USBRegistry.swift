import Foundation
import IOKit

public enum USBRegistry {
    public static func devices() -> [USBDevice] {
        var iterator: io_iterator_t = 0
        guard IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOUSBHostDevice"),
                                           &iterator) == KERN_SUCCESS else { return [] }
        defer { IOObjectRelease(iterator) }
        var devices: [USBDevice] = []
        while case let entry = IOIteratorNext(iterator), entry != 0 {
            defer { IOObjectRelease(entry) }
            var id: UInt64 = 0
            guard IORegistryEntryGetRegistryEntryID(entry, &id) == KERN_SUCCESS,
                  let vendor = property("idVendor", entry) as? NSNumber,
                  let product = property("idProduct", entry) as? NSNumber else { continue }
            if let device = USBDevice(id: id, vendor: vendor.uint16Value, product: product.uint16Value,
                                      productName: property("USB Product Name", entry) as? String ?? "",
                                      manufacturer: property("USB Vendor Name", entry) as? String ?? "",
                                      serial: property("USB Serial Number", entry) as? String ?? "",
                                      location: (property("locationID", entry) as? NSNumber)?.uint32Value) {
                devices.append(device)
            }
        }
        return devices.sorted { $0.id < $1.id }
    }

    private static func property(_ name: String, _ entry: io_registry_entry_t) -> Any? {
        IORegistryEntryCreateCFProperty(entry, name as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue()
    }
}

public final class USBMonitor {
    private var port: IONotificationPortRef?
    private var iterators: [io_iterator_t] = []
    private let didChange: () -> Void

    public init(didChange: @escaping () -> Void) {
        self.didChange = didChange
    }

    // Register and drain both iterators on the main queue before taking the first snapshot.
    public func start() -> Bool {
        guard let port = IONotificationPortCreate(kIOMainPortDefault) else { return false }
        self.port = port
        for event in [kIOFirstMatchNotification, kIOTerminatedNotification] {
            var iterator: io_iterator_t = 0
            let result = IOServiceAddMatchingNotification(
                port, event, IOServiceMatching("IOUSBHostDevice"),
                { context, iterator in
                    USBMonitor.drain(iterator)
                    guard let context else { return }
                    Unmanaged<USBMonitor>.fromOpaque(context).takeUnretainedValue().didChange()
                }, Unmanaged.passUnretained(self).toOpaque(), &iterator
            )
            guard result == KERN_SUCCESS else {
                stop()
                return false
            }
            iterators.append(iterator)
            USBMonitor.drain(iterator)
        }
        IONotificationPortSetDispatchQueue(port, .main)
        return true
    }

    private static func drain(_ iterator: io_iterator_t) {
        while case let entry = IOIteratorNext(iterator), entry != 0 { IOObjectRelease(entry) }
    }

    private func stop() {
        if let port {
            IONotificationPortSetDispatchQueue(port, nil)
            IONotificationPortDestroy(port)
        }
        for iterator in iterators { IOObjectRelease(iterator) }
        iterators.removeAll()
        port = nil
    }

    deinit { stop() }
}
