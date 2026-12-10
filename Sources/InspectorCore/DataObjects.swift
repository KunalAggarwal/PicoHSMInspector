import Cryptoki
import Foundation

struct DataObjectIdentity: Equatable, Sendable {
    let label: [UInt8]
    let objectID: [UInt8]
    let application: [UInt8]?
    let uniqueID: [UInt8]?
    let isPrivate: Bool?
}

public enum DataObjectError: LocalizedError, Sendable {
    case unavailable
    case contentsUnavailable
    case authenticationRequired
    case deletionProhibited
    case deletionUnconfirmed(UInt?)

    public var errorDescription: String? {
        switch self {
        case .unavailable: "The data object could not be uniquely identified. Refresh the inventory."
        case .contentsUnavailable: "The token did not expose readable contents for this data object."
        case .authenticationRequired: "Enter the User PIN to read this data object."
        case .deletionProhibited: "The token does not allow this data object to be deleted."
        case .deletionUnconfirmed(let code):
            if let code {
                String(format: "Deletion could not be verified (PKCS#11 0x%lX). Refresh the inventory before trying again.", code)
            } else {
                "Deletion could not be verified. Refresh the inventory before trying again."
            }
        }
    }
}

extension InventoryEntry {
    public var dataContentsRequirePIN: Bool { dataObject?.isPrivate != false }
    public var canDeleteDataObject: Bool { kind == .data && dataObject != nil && destroyable != false }
}

extension OpenSC {
    public func readDataObject(token: Token, pin: PINInput? = nil, entry: InventoryEntry,
                               connectionIsCurrent: () -> Bool) throws -> Data {
        defer { pin?.clear() }
        guard entry.kind == .data, let identity = entry.dataObject else { throw DataObjectError.unavailable }
        guard !entry.dataContentsRequirePIN || pin != nil else { throw DataObjectError.authenticationRequired }

        return try withSession(token: token, pin: pin, writing: false, connectionIsCurrent: connectionIsCurrent) {
            module, current, session in
            let matches = try module.dataObjects(matching: identity, in: session)
            guard matches.count == 1, let handle = matches.first else { throw DataObjectError.unavailable }
            guard connectionIsCurrent() else { throw InspectorError.deviceChanged }
            guard let value = try module.attribute(CKA_VALUE, of: handle, in: session, maximumLength: 65_536) else {
                throw DataObjectError.contentsUnavailable
            }
            guard try module.token(at: current.slot).identity == current.identity, connectionIsCurrent() else {
                throw InspectorError.deviceChanged
            }
            return Data(value)
        }
    }

    public func deleteDataObject(token: Token, pin: PINInput, confirmed entry: InventoryEntry,
                                 connectionIsCurrent: () -> Bool) throws {
        defer { pin.clear() }
        guard entry.kind == .data, let identity = entry.dataObject else { throw DataObjectError.unavailable }
        guard entry.canDeleteDataObject else { throw DataObjectError.deletionProhibited }

        try withSession(token: token, pin: pin, writing: true, connectionIsCurrent: connectionIsCurrent) {
            module, _, session in
            guard let destroy = module.api.C_DestroyObject else { throw HSMError.unsupported }
            let matches = try module.dataObjects(matching: identity, in: session)
            guard matches.count == 1, let handle = matches.first else { throw DataObjectError.unavailable }
            if try module.optionalAttribute(CKA_DESTROYABLE, of: handle, in: session)?.first == 0 {
                throw DataObjectError.deletionProhibited
            }
            guard connectionIsCurrent() else { throw InspectorError.deviceChanged }

            let result = destroy(session, handle)
            switch result {
            case CKR_OK: break
            case CKR_ACTION_PROHIBITED, CKR_TOKEN_WRITE_PROTECTED: throw DataObjectError.deletionProhibited
            case CKR_FUNCTION_NOT_SUPPORTED: throw HSMError.unsupported
            case CKR_OBJECT_HANDLE_INVALID: throw DataObjectError.unavailable
            default: throw DataObjectError.deletionUnconfirmed(result)
            }

            guard connectionIsCurrent(),
                  let remaining = try? module.dataObjects(matching: identity, in: session),
                  remaining.isEmpty else { throw DataObjectError.deletionUnconfirmed(nil) }
        }
    }
}

extension Module {
    func dataObjects(matching identity: DataObjectIdentity, in session: CK_SESSION_HANDLE) throws -> [CK_OBJECT_HANDLE] {
        let objects = try storedObjects(in: session, matching: [.number(CKA_CLASS, CKO_DATA)])
        return try objects.filter { handle in
            let label = try attribute(CKA_LABEL, of: handle, in: session) ?? []
            let objectID = try attribute(CKA_OBJECT_ID, of: handle, in: session) ?? []
            guard label == identity.label, objectID == identity.objectID else { return false }
            return try dataObjectIdentity(of: handle, label: label, objectID: objectID, in: session) == identity
        }
    }

    func dataObjectIdentity(of handle: CK_OBJECT_HANDLE, label: [UInt8], objectID: [UInt8],
                            in session: CK_SESSION_HANDLE) throws -> DataObjectIdentity {
        try DataObjectIdentity(label: label, objectID: objectID,
                               application: optionalAttribute(CKA_APPLICATION, of: handle, in: session),
                               uniqueID: optionalAttribute(CKA_UNIQUE_ID, of: handle, in: session),
                               isPrivate: optionalAttribute(CKA_PRIVATE, of: handle, in: session)?.first.map { $0 != 0 })
    }
}
