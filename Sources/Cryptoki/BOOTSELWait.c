#include "Cryptoki.h"
#include <IOKit/IOCFPlugIn.h>
#include <IOKit/usb/IOUSBLib.h>
#include <string.h>

int32_t inspector_bootsel_wait(uint64_t registry_id) {
    io_service_t service = IOServiceGetMatchingService(kIOMainPortDefault, IORegistryEntryIDMatching(registry_id));
    if (!service) return -1;

    IOCFPlugInInterface **plugin = NULL;
    SInt32 score = 0;
    IOReturn status = IOCreatePlugInInterfaceForService(service, kIOUSBDeviceUserClientTypeID,
                                                        kIOCFPlugInInterfaceID, &plugin, &score);
    IOObjectRelease(service);
    if (status != kIOReturnSuccess || !plugin) return -1;

    IOUSBDeviceInterface320 **device = NULL;
    HRESULT query = (*plugin)->QueryInterface(plugin, CFUUIDGetUUIDBytes(kIOUSBDeviceInterfaceID320), (LPVOID *)&device);
    IODestroyPlugInInterface(plugin);
    if (query != S_OK || !device) return -1;

    uint8_t response[8] = {0};
    IOUSBDevRequestTO request = {
        .bmRequestType = 0xC0, .bRequest = 0x51, .wValue = 0x5353, .wIndex = 0,
        .wLength = sizeof(response), .pData = response,
        .noDataTimeout = 150, .completionTimeout = 250,
    };
    // Endpoint zero works without opening the USB device or claiming the CCID interface.
    status = (*device)->DeviceRequestTO(device, &request);
    (*device)->Release(device);
    if (status == kIOUSBPipeStalled) return -2;
    if (status != kIOReturnSuccess) return -1;
    if (request.wLenDone != sizeof(response) || memcmp(response, "SSB\x01", 4) != 0) return -2;

    uint32_t remaining = (uint32_t)response[4] | (uint32_t)response[5] << 8 |
                         (uint32_t)response[6] << 16 | (uint32_t)response[7] << 24;
    return remaining <= INT32_MAX ? (int32_t)remaining : -2;
}
