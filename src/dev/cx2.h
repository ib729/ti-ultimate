#ifndef TIU_DEV_CX2_H
#define TIU_DEV_CX2_H
#include <stddef.h>
#include <stdint.h>
#include "dev/transport.h"

/* The CX II side of the wire: a NavNet SE server that tunnels Link frames.
 *
 * The host answers rather than initiates.  The calculator asks for an address,
 * the host hands one out, the calculator asks for the time, and from then on
 * the link is up; a Link frame the host sends rides in a Stream message and
 * the host waits for the calculator to ack it.
 *
 * Two habits of the firmware are load bearing: the address reply is sent
 * twice, because after a reconnect the calculator ignores the first packet,
 * and the address handed out is 0x80, not the calculator's own 0x01.
 */

typedef struct tiu_cx2 tiu_cx2;

/* USB product id of a CX II; the classic TI-Nspire and CX are 0xE012.  It lives
   here so the bus walk and the session read one value: if the two ever disagree
   a CX II silently gets the classic byte layer and the first symptom is a frame
   magic error nowhere near the product id. */
#define TIU_NN_PID_CX2 0xE022

/* Wraps an already opened transport.  Does not talk to the device. */
int  tiu_cx2_open(tiu_cx2 **out, const tiu_transport_ops *ops, void *ctx);
void tiu_cx2_close(tiu_cx2 *c);

/* Answers the calculator until it has asked for the time, which is the last
   step of its own bring-up.  Returns TIU_OK once the tunnel is live. */
int  tiu_cx2_ready(tiu_cx2 *c);

/* Sends buf as one Stream message and waits for its ack.  An ack can be lost on
   the way back, so a wire that stays quiet instead of acknowledging gets the
   very same message again on the very same sequence number, at most twice.
   Bytes the calculator sends while the host waits are queued for a later
   tiu_cx2_read, not dropped.  Fails when buf does not fit one message. */
int  tiu_cx2_write(tiu_cx2 *c, const void *buf, size_t n);

/* How many tunnelled bytes are already queued.  A read on a non-zero count comes
   back without waiting for the wire, so this is how a caller decides whether
   the calculator has said anything yet without spending a transport timeout on
   the question. */
size_t tiu_cx2_queued(const tiu_cx2 *c);

/* Hands back the next tunnelled bytes, waiting for them if it has to and
   answering whatever the calculator asks meanwhile.  Contract matches a
   transport read: TIU_OK with *got == 0 means the wire was idle. */
int  tiu_cx2_read(tiu_cx2 *c, void *buf, size_t cap, size_t *got);

#endif
