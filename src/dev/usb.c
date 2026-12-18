/* libusb transport backend. The only file in the tree that knows libusb.
   Built only when the build system found <libusb-1.0/libusb.h>; otherwise the
   transport simply does not exist and callers report that hardware support was
   not compiled in. */
#include "dev/transport.h"
#include "dev/cx2.h"

#ifdef TI_HAVE_LIBUSB

#include "cli.h"
#include "common/err.h"
#include "common/alloc.h"

#include <sys/types.h>
#include <libusb-1.0/libusb.h>

#include <limits.h>
#include <stddef.h>
#include <stdint.h>

/* USB identity: Texas Instruments vendor ID, and the product ID that splits the
   two protocol families. A pre-CX-II unit (classic Link) is 0xE012; a CX II /
   CX II-T (NavNet SE underneath) enumerates as 0xE022. Nothing else tells them
   apart before the first byte is exchanged, so both are opened here and the
   session layer decides which wire runs on top of the bytes. */
#define TI_USB_VID         0x0451
#define TI_USB_PID_CLASSIC 0xE012
#define TI_USB_PID_CX2     TI_NN_PID_CX2

/* The device offers one configuration (bus powered, 100 mA) so its value is a
   format fact. The interface is *not* a format fact: recovery firmware may
   enumerate differently, so the interface and both endpoints are discovered
   from the descriptors on every open. */
#define TI_USB_CONFIG 1

/* The device answers a fresh command within a second or two, but it can be busy
   finishing a previous transfer, so the first bulk read of a request gets a
   generous window.  Chunks that continue an already-started transfer only have
   to prove the device has not stalled, and a short read is harmless: every
   caller loops, so a tight window costs extra reads instead of lost bytes and
   keeps a one-second wait off the end of every message. */
#define TI_USB_FIRST_READ_MS 10000u
#define TI_USB_CHUNK_MS      50u
#define TI_USB_WRITE_MS      10000u

typedef struct {
    libusb_context       *lctx;
    libusb_device_handle *dev;
    uint8_t               ep_in;
    uint8_t               ep_out;
    int                   iface;
    uint16_t              vid;
    uint16_t              pid;
} ti_usb_dev;

/* One place to turn a libusb return code into a device error plus a readable
   message. libusb_error_name() never returns NULL. */
static int usb_fail(const char *what, int rc) {
    ti_error_set(TI_E_DEVICE, "%s: %s", what, libusb_error_name(rc));
    return TI_E_DEVICE;
}

/* Pick the first bulk IN and the first bulk OUT endpoint of the first alternate
   setting that carries both. The Nspire interface has two bulk OUT endpoints
   and the wire protocol does not say which one is the link, so descriptor order
   decides; the addresses are never assumed. */
static int usb_find_bulk_pair(const struct libusb_config_descriptor *cfg,
                              int *iface, uint8_t *ep_in, uint8_t *ep_out) {
    int i;

    for (i = 0; i < cfg->bNumInterfaces; i++) {
        const struct libusb_interface *ifd = &cfg->interface[i];
        int j;

        for (j = 0; j < ifd->num_altsetting; j++) {
            const struct libusb_interface_descriptor *alt = &ifd->altsetting[j];
            uint8_t in = 0;
            uint8_t out = 0;
            int k;

            for (k = 0; k < alt->bNumEndpoints; k++) {
                const struct libusb_endpoint_descriptor *ep = &alt->endpoint[k];

                if ((ep->bmAttributes & LIBUSB_TRANSFER_TYPE_MASK) != LIBUSB_TRANSFER_TYPE_BULK) {
                    continue;
                }
                if ((ep->bEndpointAddress & LIBUSB_ENDPOINT_IN) != 0) {
                    if (in == 0) {
                        in = ep->bEndpointAddress;
                    }
                } else if (out == 0) {
                    out = ep->bEndpointAddress;
                }
            }
            if (in != 0 && out != 0) {
                *iface = alt->bInterfaceNumber;
                *ep_in = in;
                *ep_out = out;
                return TI_OK;
            }
        }
    }
    return TI_E_DEVICE;
}

static int usb_discover(libusb_device_handle *dev, int *iface,
                        uint8_t *ep_in, uint8_t *ep_out) {
    libusb_device *owner = libusb_get_device(dev);
    struct libusb_config_descriptor *cfg = NULL;
    int rc;

    rc = libusb_get_active_config_descriptor(owner, &cfg);
    if (rc != 0) {
        /* No configuration is active yet; the raw descriptor still describes
           the endpoints we are about to use. */
        rc = libusb_get_config_descriptor(owner, 0, &cfg);
        if (rc != 0) {
            return usb_fail("cannot read USB configuration descriptor", rc);
        }
    }
    rc = usb_find_bulk_pair(cfg, iface, ep_in, ep_out);
    libusb_free_config_descriptor(cfg);
    if (rc != TI_OK) {
        ti_error_set(TI_E_DEVICE, "USB interface has no bulk endpoint pair");
        return TI_E_DEVICE;
    }
    return TI_OK;
}

/* Walk the bus for 0451:e012 or 0451:e022 and open the first match. Bus order
   decides when two calculators are attached; the CLI drives one at a time. */
static int usb_open_matching(ti_usb_dev *h) {
    libusb_device **list = NULL;
    ssize_t count;
    ssize_t i;
    int denied = 0;
    int opened = 0;

    count = libusb_get_device_list(h->lctx, &list);
    if (count < 0) {
        return usb_fail("cannot list USB devices", (int)count);
    }
    for (i = 0; i < count && !opened; i++) {
        struct libusb_device_descriptor dd;
        libusb_device_handle *dev = NULL;
        int rc;

        if (libusb_get_device_descriptor(list[i], &dd) != 0) {
            continue;
        }
        if (dd.idVendor != TI_USB_VID) {
            continue;
        }
        if (dd.idProduct != TI_USB_PID_CLASSIC && dd.idProduct != TI_USB_PID_CX2) {
            continue;
        }
        rc = libusb_open(list[i], &dev);
        if (rc != 0) {
            denied++;
            continue;
        }
        h->dev = dev;
        h->vid = dd.idVendor;
        h->pid = dd.idProduct;
        opened = 1;
    }
    libusb_free_device_list(list, 1);

    if (!opened) {
        if (denied > 0) {
            ti_error_set(TI_E_DEVICE,
                          "TI-Nspire is attached but cannot be opened (permissions, or in use)");
        } else {
            ti_error_set(TI_E_DEVICE, "no TI-Nspire found (USB 0451:e012 or 0451:e022)");
        }
        return TI_E_DEVICE;
    }
    return TI_OK;
}

static int usb_claim(ti_usb_dev *h) {
    int cfg = 0;
    int rc;

    if (libusb_get_configuration(h->dev, &cfg) == 0 && cfg != TI_USB_CONFIG) {
        rc = libusb_set_configuration(h->dev, TI_USB_CONFIG);
        if (rc != 0) {
            return usb_fail("cannot select USB configuration", rc);
        }
    }
    /* A port reset is what makes the calculator announce itself: after one it
       sends an address request unprompted, and that is how a link session
       starts. It also clears a transfer abandoned by an earlier host. */
    rc = libusb_reset_device(h->dev);
    if (rc != 0) {
        return usb_fail("cannot reset USB device", rc);
    }
    rc = usb_discover(h->dev, &h->iface, &h->ep_in, &h->ep_out);
    if (rc != TI_OK) {
        return rc;
    }
    /* A kernel driver on the interface (usb-storage style) has to go before the
       claim; platforms without that concept report NOT_SUPPORTED, which is not
       an error here. */
    if (libusb_kernel_driver_active(h->dev, h->iface) == 1) {
        (void)libusb_detach_kernel_driver(h->dev, h->iface);
    }
    rc = libusb_claim_interface(h->dev, h->iface);
    if (rc != 0) {
        return usb_fail("cannot claim USB interface (permissions, or in use)", rc);
    }
    return TI_OK;
}

static void usb_destroy(ti_usb_dev *h) {
    if (h == NULL) {
        return;
    }
    if (h->dev != NULL) {
        if (h->iface >= 0) {
            (void)libusb_release_interface(h->dev, h->iface);
        }
        libusb_close(h->dev);
    }
    if (h->lctx != NULL) {
        libusb_exit(h->lctx);
    }
    ti_free(h);
}

static int usb_open(void **ctx) {
    ti_usb_dev *h;
    int rc;

    if (ctx == NULL) {
        ti_error_set(TI_E_USAGE, "usb open: no context pointer");
        return TI_E_USAGE;
    }
    *ctx = NULL;
    h = ti_zalloc(sizeof *h);
    if (h == NULL) {
        return TI_E_IO;        /* ti_zalloc already described the failure */
    }
    h->iface = -1;

    rc = libusb_init(&h->lctx);
    if (rc != 0) {
        ti_free(h);
        return usb_fail("cannot initialise libusb", rc);
    }
    rc = usb_open_matching(h);
    if (rc == TI_OK) {
        rc = usb_claim(h);
    }
    if (rc != TI_OK) {
        usb_destroy(h);
        return rc;
    }
    *ctx = h;
    return TI_OK;
}

static void usb_close(void *ctx) {
    usb_destroy(ctx);
}

static int usb_write(void *ctx, const void *buf, size_t len, size_t *done) {
    ti_usb_dev *h = ctx;
    const uint8_t *src = buf;
    size_t sent = 0;

    if (done != NULL) {
        *done = 0;
    }
    if (h == NULL) {
        ti_error_set(TI_E_DEVICE, "usb write: device is not open");
        return TI_E_DEVICE;
    }
    if (buf == NULL && len > 0) {
        ti_error_set(TI_E_USAGE, "usb write of %zu bytes with no buffer", len);
        return TI_E_USAGE;
    }
    while (sent < len) {
        size_t left = len - sent;
        int want = left > (size_t)INT_MAX ? INT_MAX : (int)left;
        int moved = 0;
        int rc;

        /* libusb wants a writable pointer even for an OUT transfer, which it
           only reads from. */
        rc = libusb_bulk_transfer(h->dev, h->ep_out, (unsigned char *)(src + sent),
                                  want, &moved, TI_USB_WRITE_MS);
        if (rc != 0) {
            if (done != NULL) {
                *done = sent;
            }
            return usb_fail("USB write failed", rc);
        }
        if (moved <= 0) {
            if (done != NULL) {
                *done = sent;
            }
            ti_error_set(TI_E_DEVICE, "USB write stalled at byte %zu", sent);
            return TI_E_DEVICE;
        }
        sent += (size_t)moved;
    }
    if (done != NULL) {
        *done = sent;
    }
    return TI_OK;
}

static int usb_read(void *ctx, void *buf, size_t len, size_t *got) {
    ti_usb_dev *h = ctx;
    uint8_t *dst = buf;
    size_t have = 0;
    unsigned int timeout = TI_USB_FIRST_READ_MS;

    if (got != NULL) {
        *got = 0;
    }
    if (h == NULL) {
        ti_error_set(TI_E_DEVICE, "usb read: device is not open");
        return TI_E_DEVICE;
    }
    if (buf == NULL && len > 0) {
        ti_error_set(TI_E_USAGE, "usb read of %zu bytes with no buffer", len);
        return TI_E_USAGE;
    }
    while (have < len) {
        size_t left = len - have;
        int want = left > (size_t)INT_MAX ? INT_MAX : (int)left;
        int moved = 0;
        int rc;

        rc = libusb_bulk_transfer(h->dev, h->ep_in, dst + have, want, &moved, timeout);
        if (rc == 0) {
            if (moved <= 0) {
                break;                      /* zero-length packet ends the burst */
            }
            have += (size_t)moved;
            /* One USB burst can be shorter than the frame being read, so keep
               asking for the rest, but only with the continuation window. */
            timeout = TI_USB_CHUNK_MS;
            continue;
        }
        if (rc == LIBUSB_ERROR_TIMEOUT) {
            if (have > 0) {
                break;                      /* keep the bytes that did arrive */
            }
            /* A quiet wire is not a failure: the calculator speaks when it is
               ready, and a caller that wants to poll needs to tell silence from
               a broken cable. */
            break;
        }
        if (rc == LIBUSB_ERROR_NO_DEVICE) {
            ti_error_set(TI_E_DEVICE, "device was unplugged");
            return TI_E_DEVICE;
        }
        return usb_fail("USB read failed", rc);
    }
    if (got != NULL) {
        *got = have;
    }
    return TI_OK;
}

static int usb_ids(void *ctx, uint16_t *vid, uint16_t *pid) {
    ti_usb_dev *h = ctx;

    if (h == NULL) {
        ti_error_set(TI_E_DEVICE, "usb: device is not open");
        return TI_E_DEVICE;
    }
    if (vid != NULL) {
        *vid = h->vid;
    }
    if (pid != NULL) {
        *pid = h->pid;
    }
    return TI_OK;
}

static const ti_transport_ops usb_ops = {
    "usb",
    usb_open,
    usb_close,
    usb_write,
    usb_read,
    usb_ids
};

const ti_transport_ops *ti_transport_usb(void) {
    return &usb_ops;
}

#else /* !TI_HAVE_LIBUSB */

/* No libusb headers at build time: no backend, no half-working backend. */
const ti_transport_ops *ti_transport_usb(void) {
    return NULL;
}

#endif /* TI_HAVE_LIBUSB */
