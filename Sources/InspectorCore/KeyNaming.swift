import Cryptoki
import Foundation

public enum KeyNamingError: LocalizedError, Sendable {
    case readOnly
    case unverified

    public var errorDescription: String? {
        switch self {
        case .readOnly: "This token does not support renaming the selected key."
        case .unverified: "The new name could not be verified. Refresh the inventory before trying again."
        }
    }
}

extension OpenSC {
    public func renameKey(token: Token, pin: PINInput, entry: InventoryEntry, name: String,
                          connectionIsCurrent: () -> Bool) throws {
        defer { pin.clear() }
        let label = try normalizedLabel(name)
        guard [.privateKey, .publicKey, .secretKey].contains(entry.kind), !entry.objectID.isEmpty else {
            throw HSMError.keyUnavailable
        }

        let expectedPublicKey = try withSession(token: token, pin: pin, writing: true,
                                                connectionIsCurrent: connectionIsCurrent) { module, current, session -> InventoryEntry? in
            let inventory = try module.entries(in: session)
            let matchingKeys = inventory.filter { $0.kind == entry.kind && $0.objectID == entry.objectID }
            guard matchingKeys.count == 1, let selected = matchingKeys.first,
                  selected.label == entry.label, selected.keyType == entry.keyType,
                  selected.uniqueID == entry.uniqueID, selected.publicKey == entry.publicKey else {
                throw HSMError.keyUnavailable
            }

            let target: InventoryEntry
            var expectedPublicKey: InventoryEntry?
            if current.identity.isHSM || current.identity.isPicoReader {
                // SmartCard-HSM stores the pair's label in the private-key directory entry.
                let pair = inventory.filter { $0.objectID == selected.objectID && $0.keyType == selected.keyType }
                let privateKeys = pair.filter { $0.kind == .privateKey }
                guard privateKeys.count == 1, let privateKey = privateKeys.first else { throw KeyNamingError.readOnly }
                let publicKeys = pair.filter { $0.kind == .publicKey }
                guard publicKeys.count <= 1 else { throw HSMError.keyUnavailable }
                target = privateKey
                expectedPublicKey = publicKeys.first
            } else {
                target = selected
            }

            let handle = try module.resolveKey(target, in: session)
            guard connectionIsCurrent() else { throw InspectorError.deviceChanged }
            try module.setKeyLabel(label, of: handle, in: session)
            guard connectionIsCurrent(),
                  (try? module.attribute(CKA_LABEL, of: handle, in: session)) == Array(label.utf8) else {
                throw KeyNamingError.unverified
            }
            return expectedPublicKey
        }

        if let expectedPublicKey {
            // Reopening OpenSC reloads the public entry from the token's updated directory.
            guard let fresh = try? readInventory(token: token, connectionIsCurrent: connectionIsCurrent),
                  fresh.entries.contains(where: {
                      $0.kind == .publicKey && $0.objectID == expectedPublicKey.objectID &&
                      $0.keyType == expectedPublicKey.keyType && $0.publicKey == expectedPublicKey.publicKey && $0.label == label
                  }) else { throw KeyNamingError.unverified }
        }
    }
}

extension Module {
    fileprivate func setKeyLabel(_ label: String, of handle: CK_OBJECT_HANDLE, in session: CK_SESSION_HANDLE) throws {
        guard let set = api.C_SetAttributeValue else { throw KeyNamingError.readOnly }
        let bytes = Array(label.utf8)
        // OpenSC's PKCS#15 attribute setter also reads its ID structure from this buffer.
        var buffer = [UInt8](repeating: 0, count: 272)
        buffer.replaceSubrange(0..<bytes.count, with: bytes)
        let result = buffer.withUnsafeMutableBytes {
            var attribute = CK_ATTRIBUTE(type: CKA_LABEL, pValue: $0.baseAddress, ulValueLen: UInt(bytes.count))
            return set(session, handle, &attribute, 1)
        }
        switch result {
        case CKR_OK: break
        case CKR_ATTRIBUTE_READ_ONLY, CKR_FUNCTION_NOT_SUPPORTED, CKR_ACTION_PROHIBITED, CKR_TOKEN_WRITE_PROTECTED:
            throw KeyNamingError.readOnly
        default:
            try check(result, "Renaming the key")
        }
    }
}
