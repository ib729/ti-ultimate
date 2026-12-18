#ifndef TIU_IMGW_H
#define TIU_IMGW_H

#include "common/buf.h"
#include <stdint.h>

/* The two container-mutating image verbs, `ti img add` and `ti img rm`.
 *
 * An image resource is an archive member named N.bmp: add encodes the PNG
 * argument into the TI BMP layout of src/img/img.h and appends that member;
 * rm rewrites the archive without it. Both keep every other member byte for
 * byte (order, method, DOS timestamp, CRC-32, declared sizes, container
 * version) and publish through the temp-and-rename write. Membership only:
 * ScriptApp bindings in Document.xml are a separate, evidence-gated change.
 *
 * Called with the argv shape main.c produces: argv[0] is the first real
 * argument after the verb.
 */
int tiu_cmd_img_add(int argc, char **argv);
int tiu_cmd_img_rm(int argc, char **argv);

/* Read a standalone PNG or TI BMP file ("-" for stdin) and return a valid
   TI BMP payload in `bmp_out`. Outputs pixel dimensions when non-NULL. */
int tiu_img_read_to_tibmp(const char *path, tiu_buf *bmp_out,
                          uint32_t *w_out, uint32_t *h_out);

#endif
