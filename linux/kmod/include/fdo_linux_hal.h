/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Linux-side opaque bridge between linux/kmod/ and freestanding core/
 * (avoids struct/header collisions between <linux/fsl/fdo_substrate.h>
 * and freestanding core/include/fdo_core/fdo_abi.h).
 */
#ifndef FDO_LINUX_HAL_H
#define FDO_LINUX_HAL_H

#include <linux/types.h>

struct fman;
struct fdo_linux_core;

struct fdo_linux_core *fdo_linux_core_create(struct fman *fman);
void fdo_linux_core_destroy(struct fdo_linux_core *lc);

/* FMPL hardware policer bridge backed by freestanding core/src/common/fdo_plcr.c */
int fdo_linux_core_plcr_install(struct fdo_linux_core *lc, u8 port_id,
				u8 profile_id, u64 cir, u64 pir,
				u32 cbs, u32 pbs, u32 next_nia,
				bool trtcm, bool color_aware,
				bool drop_yellow, bool pkt_mode,
				bool no_pmr);
int fdo_linux_core_plcr_read_counters(struct fdo_linux_core *lc,
				      u8 profile_id, u32 *green,
				      u32 *yellow, u32 *red);
int fdo_linux_core_plcr_destroy(struct fdo_linux_core *lc, u8 port_id,
				u8 profile_id, bool has_pmr);

#endif /* FDO_LINUX_HAL_H */
