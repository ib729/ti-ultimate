/* Transport selection: one vtable out of the backends compiled into this
 * build. The usb backend lives in another translation unit and is reached only
 * through dev/transport.h; it returns NULL when libusb support is missing, and
 * that case is a clean error here rather than a NULL dereference later.
 */
#include <string.h>

#include "common/err.h"
#include "dev/transport.h"

static const tiu_transport_ops *g_active;

static int usable(const tiu_transport_ops *ops) {
    return ops && ops->name && ops->open && ops->close && ops->write && ops->read;
}

/* Choose the backend the device stack will use. On any failure the selection
 * is cleared, so a caller that ignores the error sees "no transport" instead of
 * a stale backend. */
int tiu_transport_select(const char *name) {
    const tiu_transport_ops *ops;

    g_active = NULL;
    if (!name) {
        tiu_error_set(TIU_E_USAGE, "transport: no name given (want usb or mock)");
        return TIU_E_USAGE;
    }
    if (strcmp(name, "mock") == 0) {
        ops = tiu_transport_mock();
    } else if (strcmp(name, "usb") == 0) {
        ops = tiu_transport_usb();
        if (!ops) {
            tiu_error_set(TIU_E_DEVICE, "transport: usb is not available in this build");
            return TIU_E_DEVICE;
        }
    } else {
        tiu_error_set(TIU_E_USAGE, "transport: unknown backend '%s' (want usb or mock)", name);
        return TIU_E_USAGE;
    }
    if (!usable(ops)) {
        tiu_error_set(TIU_E_DEVICE, "transport: backend '%s' is incomplete", name);
        return TIU_E_DEVICE;
    }
    g_active = ops;
    return TIU_OK;
}

const tiu_transport_ops *tiu_transport_active(void) {
    return g_active;
}
