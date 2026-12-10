#ifndef INSPECTOR_CRYPTOKI_H
#define INSPECTOR_CRYPTOKI_H

#include <stddef.h>
#include <stdint.h>

#define CK_SPEC
#include "pd-pkcs11.h"

CK_RV inspector_load_functions(void *module, CK_FUNCTION_LIST_PTR_PTR functions);
void inspector_clear_bytes(void *bytes, size_t size);

typedef struct {
    int32_t context;
    int32_t handle;
    uint32_t protocol;
    int transaction;
} InspectorCard;

int32_t inspector_list_readers(char *readers, uint32_t *length);
int32_t inspector_open_card(const char *reader, int exclusive, InspectorCard *card);
int32_t inspector_transmit(InspectorCard *card, const uint8_t *command, uint32_t command_length,
                           uint8_t *response, uint32_t *response_length);
void inspector_close_card(InspectorCard *card, int reset);

/* Milliseconds remaining, zero when idle, -1 if unavailable, -2 if unsupported. */
int32_t inspector_bootsel_wait(uint64_t registry_id);

#endif
