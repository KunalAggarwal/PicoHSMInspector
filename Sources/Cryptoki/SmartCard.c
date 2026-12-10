#include "Cryptoki.h"
#include <PCSC/winscard.h>

int32_t inspector_list_readers(char *readers, uint32_t *length) {
    SCARDCONTEXT context;
    int32_t result = SCardEstablishContext(SCARD_SCOPE_SYSTEM, NULL, NULL, &context);
    if (result != SCARD_S_SUCCESS) return result;
    result = SCardListReaders(context, NULL, readers, length);
    SCardReleaseContext(context);
    return result;
}

int32_t inspector_open_card(const char *reader, int exclusive, InspectorCard *card) {
    card->transaction = 0;
    int32_t result = SCardEstablishContext(SCARD_SCOPE_SYSTEM, NULL, NULL, &card->context);
    if (result != SCARD_S_SUCCESS) return result;
    result = SCardConnect(card->context, reader, exclusive ? SCARD_SHARE_EXCLUSIVE : SCARD_SHARE_SHARED,
                          SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1, &card->handle, &card->protocol);
    if (result != SCARD_S_SUCCESS) {
        SCardReleaseContext(card->context);
        return result;
    }
    if (!exclusive) {
        result = SCardBeginTransaction(card->handle);
        if (result != SCARD_S_SUCCESS) inspector_close_card(card, 0);
        else card->transaction = 1;
    }
    return result;
}

int32_t inspector_transmit(InspectorCard *card, const uint8_t *command, uint32_t command_length,
                           uint8_t *response, uint32_t *response_length) {
    const SCARD_IO_REQUEST request = {card->protocol, sizeof(SCARD_IO_REQUEST)};
    return SCardTransmit(card->handle, &request, command, command_length, NULL, response, response_length);
}

void inspector_close_card(InspectorCard *card, int reset) {
    if (card->transaction) SCardEndTransaction(card->handle, SCARD_LEAVE_CARD);
    SCardDisconnect(card->handle, reset ? SCARD_RESET_CARD : SCARD_LEAVE_CARD);
    SCardReleaseContext(card->context);
}
