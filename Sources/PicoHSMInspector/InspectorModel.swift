import Foundation
import InspectorCore
import SwiftUI

@MainActor
final class InspectorModel: ObservableObject {
    enum Phase: Equatable {
        case idle, connecting, chooseReader, unsupported, needsSetup, ready, readingProtected, unavailable(String)
    }

    @Published private(set) var devices: [USBDevice] = []
    @Published private(set) var selection: USBDevice.ID?
    @Published private(set) var token: Token?
    @Published private(set) var candidates: [Token] = []
    @Published private(set) var entries: [InventoryEntry] = []
    @Published private(set) var phase = Phase.idle
    @Published private(set) var showingProtected = false
    @Published private(set) var pinNotice: String?
    @Published private(set) var pinState: PINState?
    @Published private(set) var capabilities = TokenCapabilities.empty
    @Published private(set) var isPerformingAction = false
    @Published private(set) var setup: PicoTokenSetup?
    @Published private(set) var setupDiagnostic: String?

    private var publicEntries: [InventoryEntry] = []
    private var monitor: USBMonitor?
    private var fallbackTimer: Timer?
    private var task: Task<Void, Never>?
    private var request = ConnectionRequest()
    private let worker = DispatchQueue(label: "local.picohsminspector.opensc", qos: .default)
    private let openSC = OpenSC()

    var device: USBDevice? { devices.first { $0.id == selection } }

    var canReinitialize: Bool {
        guard device?.family == .hsm || (device?.family == .legacy && token?.identity.isHSM == true) else { return false }
        return phase == .ready || (phase == .needsSetup && setup?.mode.isNewToken == false)
    }

    func canEnterBOOTSEL(_ target: USBDevice) -> Bool {
        device == target && target.family.canHaveHSM && !target.serial.isEmpty &&
            token?.identity.isHSM == true && phase == .ready && !isPerformingAction
    }

    func enterBOOTSEL(_ target: USBDevice) async throws {
        guard canEnterBOOTSEL(target), let token else { throw FlashError.connection }
        let flashedDevices = devices
        let request = nextRequest()
        isPerformingAction = true
        defer {
            if self.request === request { isPerformingAction = false }
        }
        try await perform {
            try PicoFlasher.enterBOOTSEL(device: target, devices: flashedDevices, token: token) {
                request.accepts(flashedDevices)
            }
        }
    }

    func start() {
        guard monitor == nil, fallbackTimer == nil else { return }
        let monitor = USBMonitor { [weak self] in
            Task { @MainActor in self?.syncUSB() }
        }
        if monitor.start() {
            self.monitor = monitor
        } else {
            fallbackTimer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
                Task { @MainActor in self?.syncUSB() }
            }
        }
        syncUSB()
    }

    func select(_ id: USBDevice.ID?) {
        guard selection != id, devices.contains(where: { $0.id == id }) else { return }
        selection = id
        beginScan()
    }

    func refresh() {
        let current = USBRegistry.devices()
        if current != devices {
            applyUSB(current)
        } else {
            beginScan(preferredReader: token)
        }
    }

    func choose(_ candidate: Token) {
        guard phase == .chooseReader, candidates.contains(candidate), let device else { return }
        clearInventory()
        phase = .connecting
        let request = nextRequest()
        let expectedUSB = devices
        task = Task {
            await readPublic(candidate, for: device, expectedUSB: expectedUSB, request: request)
        }
    }

    func showProtected(_ pin: PINInput) {
        guard phase == .ready, !showingProtected, !isPerformingAction,
              let token, pinState?.permitsEntry == true else {
            pin.clear()
            return
        }
        phase = .readingProtected
        pinNotice = nil
        let request = nextRequest()
        let expectedUSB = devices
        let openSC = self.openSC
        let consentedToken = tokenWithCurrentPINStatus(token)
        task = Task {
            do {
                let result = try await perform {
                    try openSC.readInventory(token: consentedToken, pin: pin) {
                        request.accepts(expectedUSB)
                    }
                }
                guard isCurrent(request) else { return }
                update(result.token)
                capabilities = result.capabilities
                entries = result.entries
                showingProtected = true
                phase = .ready
            } catch {
                guard isCurrent(request) else { return }
                handlePINError(error)
            }
        }
    }

    func hideProtected() {
        entries = publicEntries
        showingProtected = false
    }

    func isVisibleWithoutPIN(_ entry: InventoryEntry) -> Bool {
        publicEntries.contains { $0.kind == entry.kind && $0.objectID == entry.objectID && $0.label == entry.label }
    }

    func canRenameKey(_ entry: InventoryEntry) -> Bool {
        guard phase == .ready, capabilities.writable, pinState?.permitsEntry == true,
              !isPerformingAction, !entry.objectID.isEmpty else { return false }
        switch entry.kind {
        case .publicKey, .privateKey: return true
        case .secretKey: return token?.identity.isHSM != true && token?.identity.isPicoReader != true
        case .certificate, .data: return false
        }
    }

    func initialize(officerPIN: PINInput, userPIN: PINInput) async throws {
        guard phase == .needsSetup, !isPerformingAction, let setup else {
            officerPIN.clear()
            userPIN.clear()
            throw PicoSetupError.stateChanged
        }
        let request = nextRequest()
        let expectedUSB = devices
        isPerformingAction = true
        defer {
            if self.request === request { isPerformingAction = false }
        }
        try await perform {
            try setup.apply(officerPIN: officerPIN, userPIN: userPIN) { request.accepts(expectedUSB) }
        }
        guard isCurrent(request) else { throw PicoSetupError.outcomeUnknown }
    }

    func inspectReset() async throws -> PicoTokenReset {
        try await withSelectedPico { device, devices, token, connected in
            guard connected() else { throw InspectorError.deviceChanged }
            return try PicoTokenReset.inspect(device: device, devices: devices, token: token)
        }
    }

    func reinitialize(_ target: PicoTokenReset, authorization: PicoTokenReset.Authorization,
                      currentPIN: PINInput, officerPIN: PINInput, userPIN: PINInput) async throws {
        defer {
            currentPIN.clear()
            officerPIN.clear()
            userPIN.clear()
        }
        try await withSelectedPico { device, _, _, connected in
            guard device == target.device else { throw InspectorError.deviceChanged }
            try target.reinitialize(authorization: authorization, currentPIN: currentPIN, officerPIN: officerPIN,
                                    userPIN: userPIN, connectionIsCurrent: connected)
        }
    }

    private func withSelectedPico<T: Sendable>(_ operation: @escaping @Sendable
        (USBDevice, [USBDevice], Token?, () -> Bool) throws -> T) async throws -> T {
        guard canReinitialize, !isPerformingAction, let device else { throw InspectorError.deviceChanged }
        let request = nextRequest()
        let expectedUSB = devices
        let selectedToken = token
        isPerformingAction = true
        defer {
            if self.request === request { isPerformingAction = false }
        }
        let result = try await perform {
            try operation(device, expectedUSB, selectedToken) { request.accepts(expectedUSB) }
        }
        guard isCurrent(request) else { throw InspectorError.deviceChanged }
        return result
    }

    func run<T: Sendable>(pin: PINInput? = nil, _ operation: @escaping @Sendable
                         (OpenSC, Token, PINInput?, () -> Bool) throws -> T) async throws -> T {
        guard phase == .ready, !isPerformingAction, let token else {
            pin?.clear()
            throw InspectorError.deviceChanged
        }
        if pin != nil, pinState?.permitsEntry != true {
            pin?.clear()
            throw InspectorError.pinUnavailable(pinState?.message ?? "PIN entry is unavailable.")
        }
        let request = nextRequest()
        let expectedUSB = devices
        let openSC = self.openSC
        let selected = tokenWithCurrentPINStatus(token)
        isPerformingAction = true
        defer {
            if self.request === request { isPerformingAction = false }
        }
        do {
            let result = try await perform {
                defer { pin?.clear() }
                return try operation(openSC, selected, pin) { request.accepts(expectedUSB) }
            }
            guard isCurrent(request) else { throw InspectorError.deviceChanged }
            pinNotice = nil
            return result
        } catch {
            if isCurrent(request) { handlePINError(error, showNotice: false) }
            throw error
        }
    }

    private func tokenWithCurrentPINStatus(_ token: Token) -> Token {
        Token(slot: token.slot, identity: token.identity, firmware: token.firmware,
              pinState: pinState ?? token.pinState, pinMin: token.pinMin, pinMax: token.pinMax)
    }

    private func syncUSB() {
        let current = USBRegistry.devices()
        if current != devices { applyUSB(current) }
    }

    private func applyUSB(_ current: [USBDevice]) {
        devices = current
        if !current.contains(where: { $0.id == selection }) {
            selection = current.first { $0.family == .hsm }?.id ?? current.first?.id
        }
        beginScan()
    }

    private func beginScan(preferredReader: Token? = nil) {
        let request = nextRequest()
        clearInventory()
        guard let device else {
            phase = .idle
            return
        }
        guard device.family.canHaveHSM else {
            phase = .unsupported
            return
        }

        phase = .connecting
        let expectedUSB = devices
        let openSC = self.openSC
        task = Task {
            do {
                var setupError: String?
                // A fresh USB connection can become visible before its CCID reader.
                for delay in [0, 500, 1500, 2500] {
                    try await Task.sleep(for: .milliseconds(delay))
                    let tokens = try await perform {
                        guard request.accepts(expectedUSB) else { throw InspectorError.deviceChanged }
                        return try openSC.tokens()
                    }
                    guard isCurrent(request) else { return }
                    let candidates = TokenMatching.candidates(for: device, tokens: tokens)
                    let automatic = TokenMatching.automatic(for: device, devices: expectedUSB, tokens: tokens)
                    let preferred = preferredReader.flatMap { TokenMatching.revalidate($0, in: candidates) }
                    if let match = preferred ?? automatic {
                        await readPublic(match, for: device, expectedUSB: expectedUSB, request: request)
                        return
                    }
                    let blankCandidate = candidates.count == 1 && candidates.first?.pinState.initialized == false
                    if device.family == .hsm, candidates.isEmpty || blankCandidate {
                        let hint = blankCandidate ? candidates.first : nil
                        do {
                            let blankSetup = try await perform {
                                guard request.accepts(expectedUSB) else { throw InspectorError.deviceChanged }
                                return try PicoTokenSetup.inspect(device: device, devices: expectedUSB, token: hint)
                            }
                            guard isCurrent(request) else { return }
                            if let blankSetup {
                                if let hint { update(hint) }
                                setup = blankSetup
                                phase = .needsSetup
                                return
                            }
                        } catch {
                            guard isCurrent(request) else { return }
                            setupError = error.localizedDescription
                        }
                    }
                    if !candidates.isEmpty {
                        self.candidates = candidates
                        phase = .chooseReader
                        return
                    }
                }
                if isCurrent(request) {
                    setupDiagnostic = setupError
                    phase = .unavailable("macOS sees this USB device, but OpenSC could not find a matching HSM token. Check the smart-card connection, then refresh.")
                }
            } catch {
                if isCurrent(request) { phase = .unavailable(error.localizedDescription) }
            }
        }
    }

    private func readPublic(_ token: Token, for device: USBDevice, expectedUSB: [USBDevice],
                            request: ConnectionRequest) async {
        update(token)
        if !token.pinState.initialized, !token.pinState.locked {
            do {
                let pendingSetup = try await perform {
                    guard request.accepts(expectedUSB) else { throw InspectorError.deviceChanged }
                    return try PicoTokenSetup.inspect(device: device, devices: expectedUSB, token: token)
                }
                guard isCurrent(request) else { return }
                if let pendingSetup {
                    setup = pendingSetup
                    phase = .needsSetup
                    return
                }
            } catch {
                guard isCurrent(request) else { return }
                setupDiagnostic = error.localizedDescription
            }
        }
        do {
            let openSC = self.openSC
            let result = try await perform {
                try openSC.readInventory(token: token) { request.accepts(expectedUSB) }
            }
            guard isCurrent(request), selection == device.id else { return }
            update(result.token)
            capabilities = result.capabilities
            publicEntries = result.entries
            entries = result.entries
            phase = .ready
        } catch {
            if isCurrent(request) {
                if case InspectorError.deviceChanged = error { clearInventory() }
                phase = .unavailable(error.localizedDescription)
            }
        }
    }

    private func update(_ token: Token) {
        self.token = token
        pinState = token.pinState
    }

    private func handlePINError(_ error: Error, showNotice: Bool = true) {
        switch error {
        case InspectorError.deviceChanged:
            refresh()
            return
        case InspectorError.pinStatusChanged(let state):
            pinState = state
        case InspectorError.wrongPIN(let state):
            if let state { pinState = state }
        case InspectorError.lockedPIN:
            pinState = PINState(initialized: true, locked: true)
        case InspectorError.pinUnavailable:
            pinState = PINState(initialized: false)
        default:
            break
        }
        if showNotice { pinNotice = error.localizedDescription }
        phase = .ready
    }

    private func clearInventory() {
        token = nil
        candidates = []
        entries = []
        publicEntries = []
        showingProtected = false
        pinNotice = nil
        pinState = nil
        capabilities = .empty
        isPerformingAction = false
        setup = nil
        setupDiagnostic = nil
    }

    private func nextRequest() -> ConnectionRequest {
        request.cancel()
        task?.cancel()
        let newRequest = ConnectionRequest()
        request = newRequest
        return newRequest
    }

    private func isCurrent(_ request: ConnectionRequest) -> Bool {
        guard self.request === request, !Task.isCancelled else { return false }
        let current = USBRegistry.devices()
        if current != devices {
            applyUSB(current)
            return false
        }
        return true
    }

    private func perform<T: Sendable>(_ operation: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            // PC/SC waits on a system service at default QoS. Keep that priority even
            // when a button action on the main actor submits the work.
            worker.async(qos: .default, flags: .enforceQoS) {
                continuation.resume(with: Result { try operation() })
            }
        }
    }

    deinit {
        request.cancel()
        task?.cancel()
        fallbackTimer?.invalidate()
    }
}

private final class ConnectionRequest: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false

    func cancel() { lock.withLock { cancelled = true } }

    func accepts(_ expectedUSB: [USBDevice]) -> Bool {
        guard !lock.withLock({ cancelled }), USBRegistry.devices() == expectedUSB else { return false }
        return !lock.withLock { cancelled }
    }
}
