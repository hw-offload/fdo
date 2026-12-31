// SPDX-License-Identifier: GPL-2.0-only
/*
 * FMan Policer (FMPL) adapter inside fdo.ko: delegates ALL policer hardware
 * register programming, rate math, PAR commit/readback, PMR window setup,
 * live NIA updates, and counter reads to freestanding core/src/common/fdo_plcr.c.
 */
#include <linux/errno.h>
#include <linux/io.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/spinlock.h>

#include "fdo_fman_compat.h"
#include "fman_pcd_internal.h"
#include "fdo_core/fdo_plcr_ceetm.h"
#include "fdo_core/fdo_hal.h"

#define FDO_PLCR_PUNT_BASE   FMAN_PCD_PLCR_PUNT_PROFILE_BASE
#define FDO_PLCR_PUNT_COUNT  FMAN_PCD_PLCR_PUNT_PROFILE_COUNT

struct fdo_plcr_rec {
	struct list_head node;
	u8   port_id;
	u8   profile_id;
	bool pmr_mapped;
	bool punt_slot;
};

static DEFINE_SPINLOCK(fdo_plcr_hw_lock);

static uint32_t plcr_ccsr_rd(void *os_ctx, uint32_t offset)
{
	return ioread32be((void __iomem *)os_ctx + offset);
}

static void plcr_ccsr_wr(void *os_ctx, uint32_t offset, uint32_t val)
{
	iowrite32be(val, (void __iomem *)os_ctx + offset);
}

static void plcr_lock_irqsave(void *os_ctx, uint32_t lock_id, uint64_t *flags)
{
	unsigned long irqflags;
	(void)os_ctx;
	(void)lock_id;
	spin_lock_irqsave(&fdo_plcr_hw_lock, irqflags);
	if (flags)
		*flags = (uint64_t)irqflags;
}

static void plcr_unlock_irqrestore(void *os_ctx, uint32_t lock_id,
				   uint64_t flags)
{
	(void)os_ctx;
	(void)lock_id;
	spin_unlock_irqrestore(&fdo_plcr_hw_lock, (unsigned long)flags);
}

static int plcr_build_hal(struct fman_pcd *pcd, struct fdo_hal_ops *hal)
{
	struct fman *fm = pcd ? fman_pcd_get_fman(pcd) : NULL;
	void __iomem *ccsr = fm ? fdo_substrate_get_ccsr_base(fm) : NULL;

	if (!ccsr)
		return -ENODEV;
	memset(hal, 0, sizeof(*hal));
	hal->os_ctx            = (void __force *)ccsr;
	hal->ccsr_read32       = plcr_ccsr_rd;
	hal->ccsr_write32      = plcr_ccsr_wr;
	hal->lock_irqsave      = plcr_lock_irqsave;
	hal->unlock_irqrestore = plcr_unlock_irqrestore;
	return 0;
}

static bool plcr_is_punt_slot(u8 profile_id)
{
	return profile_id >= FDO_PLCR_PUNT_BASE &&
	       profile_id < FDO_PLCR_PUNT_BASE + FDO_PLCR_PUNT_COUNT;
}

static struct fdo_plcr_rec *plcr_find_locked(struct fman_pcd *pcd,
					     u8 profile_id)
{
	struct list_head *head = fman_pcd_get_plcr_list(pcd);
	struct fdo_plcr_rec *r;

	if (!head)
		return NULL;
	list_for_each_entry(r, head, node) {
		if (r->profile_id == profile_id)
			return r;
	}
	return NULL;
}

static int plcr_install_common(struct fman_pcd *pcd, u8 port_id,
			       u8 profile_id,
			       const struct fman_pcd_plcr_hw_profile *hw,
			       bool allow_punt)
{
	struct fdo_hal_ops hal;
	struct fdo_plcr_hw_spec spec;
	struct fdo_plcr_rec *rec;
	struct mutex *lock;
	int err;

	if (!pcd || !hw)
		return -EINVAL;
	if (plcr_is_punt_slot(profile_id) && !allow_punt)
		return -EINVAL;

	err = plcr_build_hal(pcd, &hal);
	if (err)
		return err;

	memset(&spec, 0, sizeof(spec));
	spec.cir_rate    = hw->cir_bps;
	spec.pir_rate    = hw->pir_bps;
	spec.cbs         = hw->cbs_bytes;
	spec.pbs         = hw->pbs_bytes;
	spec.next_nia    = hw->next_nia;
	spec.trtcm       = hw->trtcm;
	spec.color_aware = hw->color_aware;
	spec.drop_yellow = hw->drop_yellow;
	spec.pkt_mode    = hw->pkt_mode;
	spec.no_pmr      = hw->no_pmr;

	lock = fman_pcd_get_lock(pcd);
	mutex_lock(lock);
	rec = plcr_find_locked(pcd, profile_id);
	if (rec && allow_punt) {
		mutex_unlock(lock);
		return -EADDRINUSE;
	}

	err = fdo_plcr_hw_install(&hal, port_id, profile_id, &spec);
	if (err) {
		mutex_unlock(lock);
		return err;
	}

	if (!rec) {
		rec = kzalloc(sizeof(*rec), GFP_KERNEL);
		if (!rec) {
			(void)fdo_plcr_hw_destroy(&hal, port_id, profile_id,
						  !hw->no_pmr);
			mutex_unlock(lock);
			return -ENOMEM;
		}
		list_add_tail(&rec->node, fman_pcd_get_plcr_list(pcd));
	}
	rec->port_id    = port_id;
	rec->profile_id = profile_id;
	rec->pmr_mapped = !hw->no_pmr;
	rec->punt_slot  = allow_punt;
	mutex_unlock(lock);
	return 0;
}

int fman_pcd_plcr_install(struct fman_pcd *pcd, u8 port_id, u8 profile_id,
			  const struct fman_pcd_plcr_hw_profile *hw)
{
	return plcr_install_common(pcd, port_id, profile_id, hw, false);
}

int fman_pcd_plcr_alloc_punt(struct fman_pcd *pcd, u8 port_id,
			     const struct fman_pcd_plcr_hw_profile *hw, u8 *id)
{
	unsigned int slot;
	int err;

	if (!id || !hw || !hw->pkt_mode || !hw->no_pmr)
		return -EINVAL;
	*id = 0;

	for (slot = FDO_PLCR_PUNT_BASE;
	     slot < FDO_PLCR_PUNT_BASE + FDO_PLCR_PUNT_COUNT; slot++) {
		err = plcr_install_common(pcd, port_id, (u8)slot, hw, true);
		if (err == -EADDRINUSE)
			continue;
		if (!err)
			*id = (u8)slot;
		return err;
	}
	return -ENOSPC;
}

static int plcr_destroy_common(struct fman_pcd *pcd, u8 port_id, u8 profile_id)
{
	struct fdo_hal_ops hal;
	struct fdo_plcr_rec *rec;
	struct mutex *lock;
	bool has_pmr = false;
	int err;

	if (!pcd)
		return -EINVAL;
	err = plcr_build_hal(pcd, &hal);
	if (err)
		return err;

	lock = fman_pcd_get_lock(pcd);
	mutex_lock(lock);
	rec = plcr_find_locked(pcd, profile_id);
	if (rec)
		has_pmr = rec->pmr_mapped;
	err = fdo_plcr_hw_destroy(&hal, port_id, profile_id, has_pmr);
	if (!err && rec) {
		list_del(&rec->node);
		kfree(rec);
	}
	mutex_unlock(lock);
	return err;
}

void fman_pcd_plcr_destroy(struct fman_pcd *pcd, u8 port_id, u8 profile_id)
{
	if (!pcd || plcr_is_punt_slot(profile_id))
		return;
	(void)plcr_destroy_common(pcd, port_id, profile_id);
}

int fman_pcd_plcr_destroy_punt(struct fman_pcd *pcd, u8 port_id, u8 profile_id)
{
	if (!plcr_is_punt_slot(profile_id))
		return -EINVAL;
	return plcr_destroy_common(pcd, port_id, profile_id);
}

void fman_pcd_plcr_destroy_all(struct fman_pcd *pcd)
{
	struct fdo_hal_ops hal;
	struct fdo_plcr_rec *rec, *tmp;
	struct list_head *head;
	struct mutex *lock;

	if (!pcd || plcr_build_hal(pcd, &hal) != 0)
		return;

	lock = fman_pcd_get_lock(pcd);
	mutex_lock(lock);
	head = fman_pcd_get_plcr_list(pcd);
	if (head) {
		list_for_each_entry_safe(rec, tmp, head, node) {
			if (!fdo_plcr_hw_destroy(&hal, rec->port_id,
						 rec->profile_id,
						 rec->pmr_mapped)) {
				list_del(&rec->node);
				kfree(rec);
			}
		}
	}
	mutex_unlock(lock);
}

int fman_pcd_plcr_update_next_nia(struct fman_pcd *pcd, u8 port_id,
				  u8 profile_id, u32 next_nia)
{
	struct fdo_hal_ops hal;
	struct fdo_plcr_rec *rec;
	struct mutex *lock;
	int err;

	(void)port_id;
	if (!pcd)
		return -EINVAL;
	err = plcr_build_hal(pcd, &hal);
	if (err)
		return err;

	lock = fman_pcd_get_lock(pcd);
	mutex_lock(lock);
	rec = plcr_find_locked(pcd, profile_id);
	if (!rec) {
		mutex_unlock(lock);
		return -ENOENT;
	}
	err = fdo_plcr_hw_update_next_nia(&hal, profile_id, next_nia, true);
	mutex_unlock(lock);
	return err;
}

int fman_pcd_plcr_read_nias(struct fman_pcd *pcd, u8 port_id,
			    u8 profile_id, u32 *gnia, u32 *ynia)
{
	struct fdo_hal_ops hal;
	int err;

	(void)port_id;
	if (!pcd)
		return -EINVAL;
	err = plcr_build_hal(pcd, &hal);
	if (err)
		return err;
	return fdo_plcr_hw_read_nias(&hal, profile_id, gnia, ynia);
}

int fman_pcd_plcr_read_counters(struct fman_pcd *pcd, u8 port_id,
				u8 profile_id, u32 *green, u32 *yellow,
				u32 *red)
{
	struct fdo_hal_ops hal;
	int err;

	(void)port_id;
	if (!pcd)
		return -EINVAL;
	err = plcr_build_hal(pcd, &hal);
	if (err)
		return err;
	return fdo_plcr_hw_read_counters(&hal, profile_id, green, yellow, red);
}
