#include <stddef.h>
#include <dlfcn.h>
#include <string.h>
#include "Cryptoki.h"

CK_RV inspector_load_functions(void *module, CK_FUNCTION_LIST_PTR_PTR functions) {
    CK_C_GetFunctionList get_functions = (CK_C_GetFunctionList)dlsym(module, "C_GetFunctionList");
    if (!get_functions) return CKR_FUNCTION_NOT_SUPPORTED;
    CK_RV result = get_functions(functions);
    if (result != CKR_OK) return result;

    CK_FUNCTION_LIST_PTR api = *functions;
    if (!api || !api->C_Initialize || !api->C_Finalize || !api->C_GetSlotList ||
        !api->C_GetSlotInfo || !api->C_GetTokenInfo || !api->C_OpenSession ||
        !api->C_CloseSession || !api->C_Login || !api->C_Logout ||
        !api->C_FindObjectsInit || !api->C_FindObjects || !api->C_FindObjectsFinal ||
        !api->C_GetAttributeValue) {
        return CKR_FUNCTION_NOT_SUPPORTED;
    }
    return CKR_OK;
}

void inspector_clear_bytes(void *bytes, size_t size) {
    if (size != 0) {
        memset_s(bytes, size, 0, size);
    }
}
