import Cryptoki
import Foundation

public struct KeyDeletion: Sendable {
    public let kind: ObjectKind
    public let label: String
    public let objectID: String
    public let algorithm: String

    private let keyType: CK_KEY_TYPE
    private let uniqueID: [UInt8]?
    private let matchingPublicKey: PublicKeyContents?
    private let certificateLabels: [String]

    public init?(entry: InventoryEntry, inventory: [InventoryEntry]) {
        guard [.privateKey, .secretKey].contains(entry.kind), !entry.objectID.isEmpty,
              let keyType = entry.keyType, entry.destroyable != false,
              inventory.filter({ $0.kind == entry.kind && $0.objectID == entry.objectID }).count == 1 else { return nil }
        kind = entry.kind
        label = entry.label
        objectID = entry.objectID
        algorithm = entry.algorithm
        self.keyType = keyType
        uniqueID = entry.uniqueID
        matchingPublicKey = entry.publicKeyDetails(in: inventory)
        certificateLabels = Self.certificateLabels(for: entry, in: inventory)
    }

    fileprivate func revalidate(in inventory: [InventoryEntry]) throws -> InventoryEntry {
        let candidates = inventory.filter { $0.kind == kind && $0.objectID == objectID }
        guard candidates.count == 1, let current = candidates.first, current.label == label,
              current.keyType == keyType, current.uniqueID == uniqueID,
              current.publicKeyDetails(in: inventory) == matchingPublicKey,
              Self.certificateLabels(for: current, in: inventory) == certificateLabels else {
            throw KeyDeletionError.keyChanged
        }
        guard current.destroyable != false else { throw KeyDeletionError.protected }
        return current
    }

    private static func certificateLabels(for entry: InventoryEntry, in inventory: [InventoryEntry]) -> [String] {
        guard entry.kind == .privateKey else { return [] }
        return inventory.filter { $0.kind == .certificate && $0.objectID == entry.objectID }.map(\.label).sorted()
    }
}

public enum KeyDeletionError: LocalizedError, Sendable {
    case keyChanged
    case protected
    case outcomeUnconfirmed(UInt?)

    public var errorDescription: String? {
        switch self {
        case .keyChanged: return "The selected key or its linked entries changed. Refresh and review the key again."
        case .protected: return "The token does not allow this key to be deleted."
        case .outcomeUnconfirmed(let code):
            if let code {
                return String(format: "Deletion could not be verified (PKCS#11 0x%lX). Refresh before trying again.", code)
            }
            return "Deletion could not be verified. Refresh before trying again."
        }
    }
}

extension OpenSC {
    public func deleteKey(token: Token, pin: PINInput, confirmed: KeyDeletion,
                          connectionIsCurrent: () -> Bool) throws {
        try withSession(token: token, pin: pin, writing: true, connectionIsCurrent: connectionIsCurrent) {
            module, _, session in
            guard let destroy = module.api.C_DestroyObject else { throw HSMError.unsupported }
            let key = try confirmed.revalidate(in: module.entries(in: session))
            let handle = try module.resolveKey(key, in: session)
            guard connectionIsCurrent() else { throw InspectorError.deviceChanged }

            let result = destroy(session, handle)
            switch result {
            case CKR_OK: break
            case CKR_ACTION_PROHIBITED, CKR_TOKEN_WRITE_PROTECTED: throw KeyDeletionError.protected
            case CKR_FUNCTION_NOT_SUPPORTED: throw HSMError.unsupported
            case CKR_OBJECT_HANDLE_INVALID: throw KeyDeletionError.keyChanged
            default: throw KeyDeletionError.outcomeUnconfirmed(result)
            }

            // Some modules remove the key file and directory record in separate steps.
            // Never retry a destroy call whose outcome is uncertain.
            let filter: [Attribute] = [
                .number(CKA_CLASS, key.kind == .privateKey ? CKO_PRIVATE_KEY : CKO_SECRET_KEY),
                .init(type: CKA_ID, bytes: try objectIdentifier(key.objectID))
            ]
            guard connectionIsCurrent(),
                  let remaining = try? module.storedObjects(in: session, matching: filter),
                  remaining.isEmpty else { throw KeyDeletionError.outcomeUnconfirmed(nil) }
        }
    }
}
