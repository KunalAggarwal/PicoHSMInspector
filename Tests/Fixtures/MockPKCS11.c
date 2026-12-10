#include <string.h>
#include "Cryptoki.h"

static unsigned attempts;
static int authenticated;
static int sessionOpen;
static int searching;
static int invalidKeyRead;
static CK_ULONG nextObject;

static CK_RV initialize(CK_VOID_PTR args) {
    attempts = 0;
    authenticated = 0;
    sessionOpen = 0;
    searching = 0;
    invalidKeyRead = 0;
    return CKR_OK;
}

static CK_RV finalize(CK_VOID_PTR reserved) {
    return sessionOpen || authenticated || searching ? CKR_GENERAL_ERROR : CKR_OK;
}

static CK_RV slots(CK_BBOOL present, CK_SLOT_ID_PTR ids, CK_ULONG_PTR count) {
    if (ids && *count < 1) { *count = 1; return CKR_BUFFER_TOO_SMALL; }
    if (ids) ids[0] = 19;
    *count = 1;
    return CKR_OK;
}

static CK_RV slotInfo(CK_SLOT_ID slot, CK_SLOT_INFO_PTR info) {
    if (slot != 19) return CKR_SLOT_ID_INVALID;
    memset(info, 0, sizeof(*info));
    memcpy(info->slotDescription, "Pol Henarejos Pico Key", 22);
    return CKR_OK;
}

static CK_RV tokenInfo(CK_SLOT_ID slot, CK_TOKEN_INFO_PTR info) {
    if (slot != 19) return CKR_SLOT_ID_INVALID;
    if (invalidKeyRead) return CKR_GENERAL_ERROR;
    memset(info, 0, sizeof(*info));
    memcpy(info->label, "Pico-HSM", 8);
    memcpy(info->serialNumber, "TEST-TOKEN", 10);
    info->flags = CKF_USER_PIN_INITIALIZED | CKF_TOKEN_INITIALIZED | CKF_LOGIN_REQUIRED;
    if (attempts == 1) info->flags |= CKF_USER_PIN_FINAL_TRY;
    if (attempts > 1) info->flags |= CKF_USER_PIN_LOCKED;
    info->firmwareVersion.major = 6;
    info->firmwareVersion.minor = 6;
    info->ulMinPinLen = 6;
    info->ulMaxPinLen = 15;
    return CKR_OK;
}

static CK_RV openSession(CK_SLOT_ID slot, CK_FLAGS flags, CK_VOID_PTR app, CK_NOTIFY notify,
                         CK_SESSION_HANDLE_PTR session) {
    if (slot != 19 || flags != CKF_SERIAL_SESSION || sessionOpen) return CKR_ARGUMENTS_BAD;
    sessionOpen = 1;
    *session = 13;
    return CKR_OK;
}

static CK_RV closeSession(CK_SESSION_HANDLE session) {
    if (session != 13 || authenticated || searching) return CKR_GENERAL_ERROR;
    sessionOpen = 0;
    return CKR_OK;
}

static CK_RV login(CK_SESSION_HANDLE session, CK_USER_TYPE user, CK_UTF8CHAR_PTR pin, CK_ULONG count) {
    if (session != 13 || !sessionOpen || user != CKU_USER) return CKR_ARGUMENTS_BAD;
    if (count == 6 && memcmp(pin, "123456", 6) == 0) {
        authenticated = 1;
        return CKR_OK;
    }
    if (count == 6 && memcmp(pin, "654321", 6) == 0) {
        attempts = 2;
        return CKR_PIN_LOCKED;
    }
    attempts++;
    return attempts == 1 ? CKR_PIN_INCORRECT : CKR_PIN_LOCKED;
}

static CK_RV logout(CK_SESSION_HANDLE session) {
    if (session != 13 || !authenticated) return CKR_ARGUMENTS_BAD;
    authenticated = 0;
    return CKR_OK;
}

static CK_RV findInit(CK_SESSION_HANDLE session, CK_ATTRIBUTE_PTR filter, CK_ULONG count) {
    if (session != 13 || !sessionOpen || count != 1 || filter[0].type != CKA_TOKEN ||
        filter[0].ulValueLen != sizeof(CK_BBOOL) || *(CK_BBOOL *)filter[0].pValue != CK_TRUE) {
        return CKR_ARGUMENTS_BAD;
    }
    searching = 1;
    nextObject = 1;
    return CKR_OK;
}

static CK_RV find(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE_PTR handles, CK_ULONG capacity,
                  CK_ULONG_PTR count) {
    if (session != 13 || !searching) return CKR_ARGUMENTS_BAD;
    const CK_ULONG lastObject = authenticated ? 5 : 2;
    *count = 0;
    while (*count < capacity && nextObject <= lastObject) {
        handles[*count] = nextObject++;
        (*count)++;
    }
    return CKR_OK;
}

static CK_RV findFinal(CK_SESSION_HANDLE session) {
    if (session != 13 || !searching) return CKR_ARGUMENTS_BAD;
    searching = 0;
    return CKR_OK;
}

static CK_RV getAttribute(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE handle, CK_ATTRIBUTE_PTR attr,
                          CK_ULONG count) {
    const CK_ULONG classes[] = {CKO_CERTIFICATE, CKO_PUBLIC_KEY, CKO_PRIVATE_KEY, CKO_SECRET_KEY, CKO_DATA};
    const char *labels[] = {"Test certificate", "Test RSA", "Test RSA", "Test AES", "Test data"};
    const CK_ULONG keyType = handle == 4 ? CKK_AES : CKK_RSA;
    const CK_ULONG certType = CKC_X_509;
    const CK_BYTE id[] = {0x01, 0x2A};
    const CK_BYTE modulus[] = {0x00, 0xA1, 0x02, 0xCB};
    const CK_BYTE exponent[] = {0x01, 0x00, 0x01};

    if (session != 13 || !sessionOpen || searching || count != 1 ||
        handle < 1 || handle > (authenticated ? 5 : 2)) return CKR_ARGUMENTS_BAD;

    if (attr->type == CKA_VALUE || (handle != 2 &&
        (attr->type == CKA_PUBLIC_KEY_INFO || attr->type == CKA_MODULUS ||
         attr->type == CKA_PUBLIC_EXPONENT || attr->type == CKA_EC_PARAMS || attr->type == CKA_EC_POINT))) {
        invalidKeyRead = 1;
        return CKR_ATTRIBUTE_SENSITIVE;
    }

    const void *value;
    size_t size;
    switch (attr->type) {
        case CKA_CLASS: value = &classes[handle - 1]; size = sizeof(CK_ULONG); break;
        case CKA_LABEL: value = labels[handle - 1]; size = strlen(value); break;
        case CKA_ID:
        case CKA_OBJECT_ID: value = id; size = sizeof(id); break;
        case CKA_KEY_TYPE: value = &keyType; size = sizeof(keyType); break;
        case CKA_CERTIFICATE_TYPE: value = &certType; size = sizeof(certType); break;
        case CKA_MODULUS: value = modulus; size = sizeof(modulus); break;
        case CKA_PUBLIC_EXPONENT: value = exponent; size = sizeof(exponent); break;
        case CKA_PUBLIC_KEY_INFO: return CKR_ATTRIBUTE_TYPE_INVALID;
        default: return CKR_GENERAL_ERROR;
    }
    if (attr->pValue && attr->ulValueLen < size) return CKR_BUFFER_TOO_SMALL;
    attr->ulValueLen = size;
    if (attr->pValue) memcpy(attr->pValue, value, size);
    return CKR_OK;
}

static CK_FUNCTION_LIST api = {
    .version = {2, 40},
    .C_Initialize = initialize,
    .C_Finalize = finalize,
    .C_GetSlotList = slots,
    .C_GetSlotInfo = slotInfo,
    .C_GetTokenInfo = tokenInfo,
    .C_OpenSession = openSession,
    .C_CloseSession = closeSession,
    .C_Login = login,
    .C_Logout = logout,
    .C_FindObjectsInit = findInit,
    .C_FindObjects = find,
    .C_FindObjectsFinal = findFinal,
    .C_GetAttributeValue = getAttribute,
};

CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR functions) {
    *functions = &api;
    return CKR_OK;
}
