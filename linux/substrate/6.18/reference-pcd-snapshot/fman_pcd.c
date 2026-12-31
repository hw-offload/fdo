// SPDX-License-Identifier: GPL-2.0
/*
 * FMan Parse / Classify / Distribute (PCD) subsystem - orchestration layer.
 *
 * Authoritative reference: LS1046A Reference Manual chapter 8 (RM 8.7-8.10).
 *
 * Architectural role
 * ------------------
 * Top-level entry point for the FMan PCD hardware-programming layer that
 * lets a consumer install exact-match flow rules into the FMan
 * KeyGen/Classifier/Manipulator/Policer pipeline at line rate. Mainline
 * 6.18 ships only the parser+RSS subset of PCD; this subsystem resurrects
 * the exact-match path that the legacy NXP SDK provided through its
 * fm_pcd_*.c tree, but does so written from RM 8.7-8.10 and the existing
 * in-tree fman_keygen.c/fman_port.c register layouts only. No SDK code
 * was read while authoring.
 *
 * What this file delivers
 * -----------------------
 * Orchestration scaffolding only: per-FMan PCD state struct, lifecycle
 * (fman_pcd_init / fman_pcd_release), MURAM-budget tracking + accessor,
 * internal list-head registries that the KG/CC/manip/plcr/parser/replic
 * modules attach to, plus a debugfs muram_budget node. No silicon-side
 * state machine is touched here.
 */

#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/dma-mapping.h>
#include <linux/dmapool.h>
#include <linux/unaligned.h>	/* F-269: node pointers */
#include <linux/err.h>
#include <linux/genalloc.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/atomic.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/rtnetlink.h>	/* F-356 */
#include <linux/mutex.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/bitmap.h>	/* F-107: DECLARE_BITMAP for fe_port_armed */
#include <linux/io.h>
#include <linux/uaccess.h>

#include <linux/fsl/fman_pcd.h>
#include <linux/fsl/fman_pcd_mc.h>	/* F-355 */
#include <soc/fsl/bman.h>	/* F-262: fragmentation buffer pool */
#include "fman_pcd_internal.h"

#include "fman.h"
#include "fman_muram.h"
#include "fman_port.h"
#include "fman_keygen_internal.h"

/* F-210(v6-enable-gate): IPv6 FE offload master switch. 2026-08-21:
 * DEFAULT ON. IPv6 now uses the SAME dual-lane match-all scheme + per-
 * port 46-byte table as IPv4 (F-224/F-225); the old v6-only machinery
 * this gate once armed (gro+16 node, CCOBASE=1 second scheme, parser
 * LCV split) is dead code via F-226, so enabling v6 is safe and makes
 * v6 behave exactly like v4 (offloaded whenever ASK is engaged and the
 * frame is routed TCP/UDP). Kept as a param only so an operator can
 * force v6 OFF for debugging.
 */
static bool fman_pcd_v6_enable = true;
/* 0644: runtime-writable via
 * /sys/module/fsl_dpaa_fman/parameters/v6_enable (fman_pcd.c compiles
 * into the built-in fsl_dpaa_fman module — the cmdline form is
 * fsl_dpaa_fman.v6_enable=0 to disable, NOT fman_pcd.v6_enable). Read
 * at each engage/disengage, so a change takes effect on the next
 * re-arm.
 */
module_param_named(v6_enable, fman_pcd_v6_enable, bool, 0644);
MODULE_PARM_DESC(v6_enable,
		 "IPv6 FE offload (default 1, same as IPv4; set 0 to force "
		 "v6 flows to software for debugging, then re-engage ASK)");

bool fman_pcd_v6_enabled(void)
{
	return fman_pcd_v6_enable;
}
EXPORT_SYMBOL_GPL(fman_pcd_v6_enabled);

/* F-219: per-port IPv6 arm intent, keyed by hw_port_id (file-scope so
 * no struct fman_pcd deref is needed at this point in the file). One
 * FMan on this board; hw_port_id is unique within it. */
static DECLARE_BITMAP(fman_pcd_fe_port_v6, 64);

/* Set/clear one RX port's v6-arm intent. ask.ko calls this immediately
 * before fman_pcd_fe_engage(); no hardware is touched. */
void fman_pcd_fe_set_port_v6(struct fman *fm, u8 hw_port_id, bool enable)
{
	(void)fm;
	if (hw_port_id >= 64)
		return;
	if (enable)
		set_bit(hw_port_id, fman_pcd_fe_port_v6);
	else
		clear_bit(hw_port_id, fman_pcd_fe_port_v6);
	pr_info("fman_pcd: F-219 port 0x%02x v6 intent=%u\n",
		hw_port_id, enable ? 1 : 0);
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_set_port_v6);

/* True when v6 should arm on this port: global master AND per-port bit. */
bool fman_pcd_port_wants_v6(struct fman_pcd *pcd, u8 hw_port_id)
{
	(void)pcd;
	(void)hw_port_id;
	/* F-226(no-lcv): the dual-lane 46-byte key (F-224) carries both
	 * families in ONE match-all scheme + ONE per-port table, so the v6
	 * scheme-clone / parser LCV-split / catch-all machinery (F-211/F-212/
	 * F-214, gated solely by this predicate) must NEVER run -- it is the
	 * D-1-proven dual-v6 PRS_HDR_ERR|CLS_DISCARD wedge. v6 admission is
	 * gated separately by fman_pcd_v6_enabled() + ask.v6_offload. */
	return false;
}

/*
 * PCD scratch MURAM partition size.
 *
 * RM 8.7.1 worst-case per-component MURAM footprint:
 *   32 KG schemes @ 64 B            =  2048 B (~  2 KiB)
 *   256 policer profiles @ 32 B     =  8192 B (~  8 KiB)
 *   64 CC trees @ ~256 B            = 16384 B (~ 16 KiB)
 *   CC key tables (design budget)   ~ 64 KiB
 *   parser HXS records              ~  4 KiB
 *   replicator group records        ~  8 KiB
 *
 * Total worst-case ~100 KiB. The full 96 KiB partition does not fit the
 * post-CAM/FIFO free MURAM window on LS1046A (6x1G + 2x10G ports) and is
 * rejected with -ENOMEM at probe (PR14b regression). We reserve a 64 KiB
 * partition and sub-allocate every PCD MURAM request from it via a
 * dedicated gen_pool (min_alloc_order=8 -> 256-byte granule, so 65536 is
 * an exact multiple).  This bounds PCD allocations to the reserved arena
 * instead of competing with the global MURAM free list: on LS1046A the
 * post-CAM/FIFO global free tail is only ~21 KiB, far too small for the
 * FE/ehash internal-buffer pool (~33 KiB) which DOES fit the 64 KiB
 * reservation.  Without the sub-pool the reservation was dead-weight and
 * fman_pcd_muram_alloc() silently fell back to the tiny global tail.
 */
#define FMAN_PCD_MURAM_RESERVED_BYTES	(84U * 1024U)
#define FMAN_PCD_MURAM_ORDER		8	/* 256-byte gen_pool granule */

/*
 * Per-FMan PCD state. Allocated and freed by fman_pcd_init/release.
 * Pinned to the owning struct fman via the new `pcd` member added by the
 * integration patch on fman.c.
 *
 * Locking model
 * -------------
 *  - lock: serialises list mutations + MURAM budget accounting.  Held
 *    across KG scheme create/destroy, CC tree create/destroy, manip/plcr
 *    create/destroy.  Not held on the fast path - the consumer reaches
 *    into per-CC-node spinlocks for flow insert/delete.
 *  - muram_used / muram_high_water: protected by lock.  Accounting only;
 *    the underlying MURAM gen_pool has its own internal lock.
 */
struct fman_pcd {
	struct fman *fman;

	/* F-255: per-RX-port FE key profile (enum fman_pcd_fe_profile),
	 * indexed by hw_port_id (< 0x28). 0 = ROUTED. */
	u8 fe_port_profile[0x28];

	struct mutex lock;

	unsigned long muram_offset;
	size_t muram_reserved;
	size_t muram_used;
	size_t muram_high_water;
	struct gen_pool *muram_pool;	/* sub-allocator over the reservation */

	/*
	 * Per-engine registries.  Each list_head is consumed by the
	 * corresponding per-engine module which appends one entry per live
	 * scheme/tree/profile so fman_pcd_release() can tear them down in
	 * dependency order.  At skeleton stage the lists are initialised
	 * but always empty.
	 */
	struct list_head kg_schemes;
	struct list_head cc_trees;
	struct list_head manip_profiles;
	struct list_head plcr_profiles;
	struct list_head replic_groups;

	/*
	 * FE-object pool - see arch/fman-fe-ehash.md (section 3, Fork B
	 * scaffold).  Lazy + refcounted: a pristine S0 keeps the pool empty
	 * so gen_pool MURAM "used" stays at baseline; first fe_pool_get()
	 * allocates, last fe_pool_put() frees -> S0<->S1 stays
	 * pcd-snapshot reversible.
	 */
	struct mutex fe_lock;
	/* F-312: innermost; guards what the stats reader walks (t->bidx,
	 * fe_ehash_tables, fe_ports, fp->table_v4). Never sleep under it. */
	spinlock_t fe_stats_lock;
	struct list_head fe_available;
	struct list_head fe_enq;
	int fe_refcount;
	unsigned long fe_pool_off;	/* F-061 v6: mid-pool FE slot MURAM offset for fe_probe */
	struct list_head fe_ports;	/* FmPortSetFESupport records (sec.4) */
	struct list_head fe_singletons;	/* sec.5 MUX/Transition/Exit FEs */
	unsigned long fe_mux_off;
	unsigned long fe_transition_off;
	unsigned long fe_exit_off;
	bool fe_vm_chain_built;		/* F-090/F-092: chain built flag */
	bool fe_vm_chain_faulted;	/* incomplete global chain retained */
	unsigned long fe_enter_ad_off;	/* F-090/F-092: FE_ENTER root AD MURAM offset */
	struct list_head fe_ehash_tables; /* sec.5 ExternalHashTableSet */
	unsigned long fe_int_buf_off;	  /* int-buf pool MURAM, 256-aligned */
	unsigned long fe_int_buf_raw_off; /* unaligned off handed to free() */
	size_t fe_int_buf_raw_size;
	int fe_int_buf_refcount;
	unsigned long fe_frag_off;	  /* F-262: frag-info block, 0 if none */
	u32 fe_dscp_map[64];		  /* F-328: shadow of MURAM dscp_fqid_map */
	u8 fe_pcp_map[8];		  /* F-354: shadow of global dscp_vlanpcp */
	u8 fe_pcp_owner;		  /* F-354: owner hw port id, 0 = none */
	bool fe_pcp_usable;		  /* F-354: map constant per DSCP group */
	bool fe_pcp_verified;		  /* F-354: MURAM bytes read back */
	unsigned long fe_stats_off;	  /* VLAN opcode stats scratch (0216) */
	unsigned long fe_root_ad_off;	/* sec.5 FE_ENTER root AD (16 B) */
	unsigned long fe_group_off;	/* F-171: CONT_LOOKUP group AD (16 B) */
	unsigned long fe_group_mto_off;/* F-171: group match table (64 B) */
	unsigned long fe_group_ato_off;/* F-171: group AD table (32 B) */
	DECLARE_BITMAP(fe_port_armed, 0x28);	/* F-107: per-port engagement guard */
	/* F-291: failed FE programming cannot be retried safely. */
	DECLARE_BITMAP(fe_port_faulted, 0x28);
	unsigned int fe_miss_fqid;	/* F-079-R4: miss-AD delivery FQ */
	/* Scaffold MURAM tracking — freed on disengage (0152). */
	unsigned long fe_scaffold_gro;	/* group table (256 B) */
	unsigned long fe_scaffold_mto;	/* match table (16 B) */
	unsigned long fe_scaffold_ato;	/* AD table    (32 B) */
	/* F-220(pcd-arming-table): per-port v4 table pending hand-off from
	 * __fman_pcd_fe_arm_engage() to fman_pcd_fe_port_set(), mirroring the
	 * fe_scaffold_* idiom. Serialized by the engage path. */
	struct fman_pcd_ehash_table *fe_arming_v4_table;
	u8 fe_arming_port_id;	/* valid while the staging table exists */
	/* E2 workspace hash probe (0159) */
	u8  fe_probe_key[32];
	int fe_probe_key_len;
	unsigned long fe_hash_off;
	u32 fe_enq_fqid;	/* F-157: FE-VM ENQ target on HIT (dedicated TX FQ) */	/* sec.5 t_ExtHashFe FE-hash object */

	void *miss_ctx;			/* F-069: 256B DDR miss context */
	dma_addr_t miss_ctx_phys;		/* F-069: physical addr */
	unsigned long miss_res_off;		/* F-069: MURAM result */
	/* FE-VM observation canary (0169): redirect the hashfe HIT/MISS
	 * dispositions (w5/w6) at two countable ENQ FEs so a probe can
	 * discriminate "frame reached the EXT_HASH comparator and MISSed"
	 * from "frame never dispatched to the FE chain".  fe_obs_saved_*
	 * hold the w5/w6 values restored by disarm (MUX/EXIT singletons). */
	unsigned long fe_obs_hit_off;
	unsigned long fe_obs_miss_off;
	u32 fe_obs_saved_hit;
	u32 fe_obs_saved_miss;
	u32 fe_obs_hit_fqid;
	u32 fe_obs_miss_fqid;
	bool fe_obs_armed;

	struct dentry *debugfs_dir;
};

/*
 * Globally-rooted debugfs parent.  Created on the first fman_pcd_init()
 * and cleaned up on the last fman_pcd_release().  Each FMan instance
 * gets a subdirectory named by its FMan id (typically "0" on LS1046A).
 */
u64 fman_pcd_kg_hash;
unsigned int fman_pcd_hash_off;
void *fman_pcd_ic_vaddr;

/*
 * T-M6-8 VLAN-v6 CC-comparator-input dig (F-239). Synchronous, bounded
 * RX-path capture ONLY -- deliberately NOT a save-a-pointer-for-later
 * like the F-072/F-170 diagnostic F-216 removed after it panicked on a
 * zero-address FD (see the F-216 comment in dpaa_eth.c). The capture
 * site (dpaa_eth.c) memcpy()s a fixed window into this buffer
 * synchronously, inside the RX callback, while the frame's buffer is
 * known-valid (the mainline RX-hash read immediately above it already
 * dereferenced the same vaddr successfully). Scoped to eth1 only
 * (sacrificial test port, not production eth3/eth4). Window starts at
 * parse-result base (vaddr+hash_offset-0x28, the offset F-213 already
 * established as safe) and covers FMAN_PCD_PROBE2_LEN bytes forward --
 * comfortably inside the 4K RX buffer page. Purpose: does the CC-tree's
 * KeyGen-extracted GEC composite land anywhere in the host-visible
 * frame annotation at all?
 */
#define FMAN_PCD_PROBE2_LEN 176
u8 fman_pcd_probe2_buf[FMAN_PCD_PROBE2_LEN];
bool fman_pcd_probe2_valid;
static struct dentry *fman_pcd_debugfs_root;
static DEFINE_MUTEX(fman_pcd_debugfs_lock);
static int fman_pcd_debugfs_refcount;

static int fman_pcd_debugfs_root_get(void)
{
	mutex_lock(&fman_pcd_debugfs_lock);
	if (fman_pcd_debugfs_refcount++ == 0) {
		fman_pcd_debugfs_root = debugfs_create_dir("fman_pcd", NULL);
		if (IS_ERR(fman_pcd_debugfs_root)) {
			int err = PTR_ERR(fman_pcd_debugfs_root);

			fman_pcd_debugfs_root = NULL;
			fman_pcd_debugfs_refcount = 0;
			mutex_unlock(&fman_pcd_debugfs_lock);
			return err;
		}
	}
	mutex_unlock(&fman_pcd_debugfs_lock);
	return 0;
}

static void fman_pcd_debugfs_root_put(void)
{
	mutex_lock(&fman_pcd_debugfs_lock);
	if (WARN_ON(fman_pcd_debugfs_refcount == 0)) {
		mutex_unlock(&fman_pcd_debugfs_lock);
		return;
	}
	if (--fman_pcd_debugfs_refcount == 0) {
		debugfs_remove_recursive(fman_pcd_debugfs_root);
		fman_pcd_debugfs_root = NULL;
	}
	mutex_unlock(&fman_pcd_debugfs_lock);
}

static int fman_pcd_muram_budget_show(struct seq_file *s, void *unused)
{
	struct fman_pcd *pcd = s->private;
	size_t used, hw, free_bytes;

	mutex_lock(&pcd->lock);
	used = pcd->muram_used;
	hw = pcd->muram_high_water;
	free_bytes = pcd->muram_reserved - used;
	mutex_unlock(&pcd->lock);

	seq_printf(s, "reserved   %10zu bytes\n", pcd->muram_reserved);
	seq_printf(s, "used       %10zu bytes\n", used);
	seq_printf(s, "free       %10zu bytes\n", free_bytes);
	seq_printf(s, "high-water %10zu bytes\n", hw);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(fman_pcd_muram_budget);

/*
 * Internal MURAM allocator wrappers consumed by per-engine siblings (NOT
 * EXPORT_SYMBOL - same module, fsl_dpaa_fman.ko).  Requests are served
 * from pcd->muram_pool, a gen_pool seeded with the reserved 64 KiB
 * partition, so PCD allocations are bounded to that arena and never
 * compete with the global MURAM free list.  Budget accounting
 * (muram_used / muram_high_water) is best-effort visibility on top; the
 * gen_pool is authoritative.
 */
unsigned long fman_pcd_muram_alloc(struct fman_pcd *pcd, size_t size)
{
	unsigned long offset;

	if (WARN_ON(!pcd) || size == 0)
		return (unsigned long)-EINVAL;

	if (WARN_ON(!pcd->muram_pool))
		return (unsigned long)-ENXIO;

	/*
	 * gen_pool_alloc() returns 0 on failure.  The reserved partition
	 * never starts at MURAM offset 0 on LS1046A (it lives above the
	 * CAM/FIFO region, ~0x4ac00), so a successful allocation is always
	 * non-zero and 0 unambiguously means out-of-arena.
	 */
	offset = gen_pool_alloc(pcd->muram_pool, size);
	if (!offset)
		return (unsigned long)-ENOMEM;

	mutex_lock(&pcd->lock);
	pcd->muram_used += size;
	if (pcd->muram_used > pcd->muram_high_water)
		pcd->muram_high_water = pcd->muram_used;
	mutex_unlock(&pcd->lock);

	return offset;
}

void fman_pcd_muram_free(struct fman_pcd *pcd, unsigned long offset,
			 size_t size)
{
	if (WARN_ON(!pcd) || size == 0)
		return;

	if (WARN_ON(!pcd->muram_pool))
		return;

	/* F-131: Guard against kexec-stale MURAM offsets.
	 * After a kexec reboot, the new kernel's gen_pool has a fresh
	 * chunk at a potentially different muram_offset.  Offsets from
	 * the previous kernel are not valid in this pool, and calling
	 * gen_pool_free() on them hits BUG() in lib/genalloc.c.
	 * gen_pool_has_addr() walks the chunk list and returns false
	 * for any address outside the current pool's range.
	 */
	if (!gen_pool_has_addr(pcd->muram_pool, offset, size)) {
		pr_warn("fman_pcd: refusing to free stale MURAM off 0x%lx (size %zu) — "
			"likely kexec reboot, offset not in current gen_pool\n",
			offset, size);
		/* Budget accounting: still decrement muram_used so the
		 * debugfs budget doesn't drift.  The stale offset is
		 * unrecoverable — the previous kernel's MURAM is gone.
		 */
		mutex_lock(&pcd->lock);
		if (pcd->muram_used >= size)
			pcd->muram_used -= size;
		mutex_unlock(&pcd->lock);
		return;
	}
	gen_pool_free(pcd->muram_pool, offset, size);

	mutex_lock(&pcd->lock);
	if (WARN_ON(pcd->muram_used < size))
		pcd->muram_used = 0;
	else
		pcd->muram_used -= size;
	mutex_unlock(&pcd->lock);
}

/*
 * FE-object pool - arch/fman-fe-ehash.md section 3 (AllocFEObjs).
 *
 * Fork B scaffold: a fixed pool of FMAN_PCD_FE_POOL_COUNT fixed-element
 * (FE) records, each FMAN_PCD_FE_MAX_SIZE bytes, carved from FMan MURAM at
 * the FMAN_PCD_FE_ALIGN boundary the FE virtual machine requires.  This
 * step ONLY proves the MURAM allocate/zero/free lifecycle reverts cleanly
 * (the pcd-snapshot gen_pool "used" gate); it does NOT program the FE
 * records (no FmPcdCcBuildFE) and does NOT flow traffic - that needs the
 * FE virtual-machine core in a later sub-step.  Lazy plus refcounted so a
 * pristine S0 keeps the pool empty.
 */
#define FMAN_PCD_FE_ALIGN	8
#define FMAN_PCD_FE_MAX_SIZE	28
#define FMAN_PCD_FE_POOL_COUNT 16
#define FMAN_FE_ROOT_AD_SIZE	16	/* FE_ENTER root AD: 4 words (sec.5) */

struct fman_pcd_fe_obj {
	struct list_head node;
	unsigned long muram_off;
};

static void fman_pcd_fe_pool_free(struct fman_pcd *pcd)
{
	struct fman_pcd_fe_obj *obj, *tmp;

	/* sec.5 FE singletons share the pool's MURAM - free them too. */
	list_for_each_entry_safe(obj, tmp, &pcd->fe_singletons, node) {
		list_del(&obj->node);
		fman_pcd_muram_free(pcd, obj->muram_off, FMAN_PCD_FE_MAX_SIZE);
		kfree(obj);
	}
	pcd->fe_mux_off = 0;
	pcd->fe_transition_off = 0;
	pcd->fe_exit_off = 0;
	pcd->fe_vm_chain_built = false;	/* F-090 */
	pcd->fe_enter_ad_off = 0;		/* F-090 */
	pcd->fe_hash_off = 0;

	/* sec.5 FE_ENTER root AD is a separate MURAM alloc - free it too. */
	if (pcd->fe_root_ad_off) {
		fman_pcd_muram_free(pcd, pcd->fe_root_ad_off,
				    FMAN_FE_ROOT_AD_SIZE);
		pcd->fe_root_ad_off = 0;
	}

	list_for_each_entry_safe(obj, tmp, &pcd->fe_enq, node) {
		list_del(&obj->node);
		fman_pcd_muram_free(pcd, obj->muram_off, FMAN_PCD_FE_MAX_SIZE);
		kfree(obj);
	}
	list_for_each_entry_safe(obj, tmp, &pcd->fe_available, node) {
		list_del(&obj->node);
		fman_pcd_muram_free(pcd, obj->muram_off, FMAN_PCD_FE_MAX_SIZE);
		kfree(obj);
	}
}

static int fman_pcd_fe_pool_alloc(struct fman_pcd *pcd)
{
	struct muram_info *muram;
	int i, err;

	muram = fman_get_muram(pcd->fman);
	if (!muram)
		return -ENXIO;

	for (i = 0; i < FMAN_PCD_FE_POOL_COUNT; i++) {
		struct fman_pcd_fe_obj *obj;
		unsigned long off;

		obj = kzalloc(sizeof(*obj), GFP_KERNEL);
		if (!obj) {
			err = -ENOMEM;
			goto unwind;
		}

		off = fman_pcd_muram_alloc(pcd, FMAN_PCD_FE_MAX_SIZE);
		if (IS_ERR_VALUE(off)) {
			kfree(obj);
			err = (int)off;
			goto unwind;
		}

		/* MURAM is iomem and gen_pool does not zero - memset_io. */
		memset_io((void __iomem *)
			  (void *)(void *)fman_muram_offset_to_vbase(muram, off),
			  0, FMAN_PCD_FE_MAX_SIZE);

		obj->muram_off = off;
		list_add_tail(&obj->node, &pcd->fe_available);
		if (i == 5)	/* F-061 v7: slot 5 past 3 singletons */
			pcd->fe_pool_off = off;
	}

	return 0;

unwind:
	fman_pcd_fe_pool_free(pcd);
	return err;
}

/*
 * Reference-counted engage/disengage.  The first get() builds the pool;
 * the last put() tears it down.  fe_lock serialises the refcount and is
 * taken OUTSIDE the muram wrappers' pcd->lock (order: fe_lock ->
 * pcd->lock), so the pool loops never re-enter pcd->lock on themselves.
 */
/* F-291: fe_lock protects both this check and the diagnostic mutation. */
static bool fman_pcd_fe_debug_mutation_blocked_locked(struct fman_pcd *pcd)
{
	lockdep_assert_held(&pcd->fe_lock);
	if (pcd->fe_vm_chain_built || pcd->fe_vm_chain_faulted ||
	    pcd->fe_arming_v4_table ||
	    !bitmap_empty(pcd->fe_port_armed, 0x28) ||
	    !bitmap_empty(pcd->fe_port_faulted, 0x28)) {
		pr_warn_ratelimited("fman_pcd: debugfs FE mutation refused; chain ownership retained\n");
		return true;
	}
	return false;
}

static int fman_pcd_fe_pool_get_locked(struct fman_pcd *pcd)
{
	int err;

	if (pcd->fe_refcount == 0) {
		err = fman_pcd_fe_pool_alloc(pcd);
		if (err)
			return err;
	}
	pcd->fe_refcount++;
	return 0;
}

static int fman_pcd_fe_pool_get(struct fman_pcd *pcd)
{
	int err;

	mutex_lock(&pcd->fe_lock);
	if (fman_pcd_fe_debug_mutation_blocked_locked(pcd)) {
		err = -ESHUTDOWN;
	} else if (pcd->fe_obs_armed) {
		pr_warn_ratelimited("fman_pcd: debugfs FE mutation refused; observer active\n");
		err = -EBUSY;
	} else {
		err = fman_pcd_fe_pool_get_locked(pcd);
	}
	mutex_unlock(&pcd->fe_lock);
	return err;
}

static int fman_pcd_fe_pool_put(struct fman_pcd *pcd)
{
	int err = 0;

	mutex_lock(&pcd->fe_lock);
	if (fman_pcd_fe_debug_mutation_blocked_locked(pcd)) {
		err = -ESHUTDOWN;
	} else if (pcd->fe_obs_armed) {
		pr_warn_ratelimited("fman_pcd: debugfs FE mutation refused; observer active\n");
		err = -EBUSY;
	} else if (WARN_ON(pcd->fe_refcount == 0)) {
		err = -EINVAL;
	} else if (--pcd->fe_refcount == 0) {
		fman_pcd_fe_pool_free(pcd);
	}
	mutex_unlock(&pcd->fe_lock);
	return err;
}

static int fman_pcd_fe_pool_show(struct seq_file *s, void *unused)
{
	struct fman_pcd *pcd = s->private;
	unsigned int avail = 0, enq = 0;
	struct list_head *p;
	int refcount;

	mutex_lock(&pcd->fe_lock);
	refcount = pcd->fe_refcount;
	list_for_each(p, &pcd->fe_available)
		avail++;
	list_for_each(p, &pcd->fe_enq)
		enq++;
	mutex_unlock(&pcd->fe_lock);

	seq_printf(s, "refcount   %10d\n", refcount);
	seq_printf(s, "available  %10u\n", avail);
	seq_printf(s, "enqueued   %10u\n", enq);
	seq_printf(s, "fe_size    %10d bytes\n", FMAN_PCD_FE_MAX_SIZE);
	seq_printf(s, "pool_bytes %10d bytes\n",
		   FMAN_PCD_FE_POOL_COUNT * FMAN_PCD_FE_MAX_SIZE);
	return 0;
}

static int fman_pcd_fe_pool_open(struct inode *inode, struct file *file)
{
	return single_open(file, fman_pcd_fe_pool_show, inode->i_private);
}

static ssize_t fman_pcd_fe_pool_write(struct file *file,
				      const char __user *ubuf,
				      size_t count, loff_t *ppos)
{
	struct seq_file *s = file->private_data;
	struct fman_pcd *pcd = s->private;
	char buf[16];
	char *cmd;
	int err;

	if (count == 0 || count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';
	cmd = strim(buf);

	if (!strcmp(cmd, "get")) {
		err = fman_pcd_fe_pool_get(pcd);
		if (err)
			return err;
	} else if (!strcmp(cmd, "put")) {
		err = fman_pcd_fe_pool_put(pcd);
		if (err)
			return err;
	} else {
		return -EINVAL;
	}

	return count;
}

static const struct file_operations fman_pcd_fe_pool_fops = {
	.owner		= THIS_MODULE,
	.open		= fman_pcd_fe_pool_open,
	.read		= seq_read,
	.write		= fman_pcd_fe_pool_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};

/* FM_CTL ctrl-params page FE fields (SDK t_FmPcdCtrlParamsPage). */
#define FMAN_PP_RX_DEFAULT_FQID_OFF	0x0C
#define FMAN_PP_FE_MGMT_IDX_OFF	0x54
#define FMAN_PP_FE_DEPL_CNT_OFF	0x58
/* BMI FIFO unit; FE internal-buffer pool size unit and alignment. */
#define FMAN_PCD_BMI_FIFO_UNITS	0x100

/*
 * Per-port FE (frame-engine) internal-buffer support - see
 * arch/fman-fe-ehash.md section 4 (FmPortSetFESupport).  Each engaged RX
 * port gets an FE internal-buffer pool in MURAM (total_tnums *
 * BMI_FIFO_UNITS * 2 bytes, 256-byte aligned) plus a management free-list
 * (5 + total_tnums bytes) whose MURAM offset is written to the port's
 * FM_CTL ctrl-params page at +0x54, with the depletion counter (+0x58)
 * cleared.  Allocate-only scaffold: ships dormant, proves a clean MURAM
 * lifecycle (pcd-snapshot gen_pool "used" returns to baseline on del).
 * fe_lock is held across set/del; the muram wrappers take pcd->lock
 * inside (order fe_lock -> pcd->lock, matching fe_pool).
 */
/* F-220(fe-port-table-field): per-port routed-IPv4 ehash table ownership.
 * Forward-declare the table struct (defined lower in the file) and the free
 * helper (defined after fe_port_del) so the per-port lifecycle can reference
 * them. */
struct fman_pcd_ehash_table;
static int fman_pcd_ehash_table_free(struct fman_pcd *pcd,
				     struct fman_pcd_ehash_table *t);

/* F-323: per-port G4 secondary class dispatch state (row 1..MAX in scaffold_gro). */
struct fman_pcd_fe_class {
	bool active;
	u8   hxs_slot;
	u8   scheme_id;
	u8   code_words;
	u16  prs_off;
	u32  saved_ssa;
	u32  prev_code[FMAN_PCD_FE_CLASS_CODE_MAX];
	struct fman_pcd_ehash_table *table;
	bool mac_filter;		/* F-324: ETH HXS DA-MAC exclusion class */
	u8   mac_exclude_cnt;
	u8   mac_exclude[FMAN_PCD_FE_CLASS_MAC_MAX][6];
};

struct fman_pcd_fe_port {
	struct list_head node;
	u8 port_id;
	struct fman_pcd_ehash_table *table_v4;	/* F-220: this port's v4 table */
	unsigned long pool_raw_off;	/* unaligned off handed to free() */
	size_t pool_raw_size;
	unsigned long mgmt_off;
	size_t mgmt_size;
	unsigned long scaffold_gro;	/* CONT_LOOKUP group table (256 B) */
	unsigned long scaffold_mto;	/* match table (64 B; key+mask rows per RM 8.7.4.2) */
	unsigned long scaffold_ato;	/* AD table (32 B) */
	struct fman_pcd_fe_class classes[FMAN_PCD_FE_MAX_CLASSES]; /* F-323 */
	u8 miss_plcr_profile_id;	/* Zero if no slot is owned. */
};
static int fman_pcd_fe_class_detach_port_locked(struct fman_pcd *pcd,
						u8 port_id);

static struct fman_pcd_fe_port *
fman_pcd_fe_port_find(struct fman_pcd *pcd, u8 port_id)
{
	struct fman_pcd_fe_port *fp;

	list_for_each_entry(fp, &pcd->fe_ports, node)
		if (fp->port_id == port_id)
			return fp;
	return NULL;
}

#define FMAN_PCD_FE_PARAMS_PAGE_SIZE 256

static int fman_pcd_fe_port_set(struct fman_pcd *pcd, u8 port_id)
{
	struct fman *fman = fman_pcd_get_fman(pcd);
	struct muram_info *muram = fman_get_muram(pcd->fman);
	struct fman_pcd_fe_port *fp;
	struct fman_port *port;
	unsigned long pool_raw_off, aligned_off, mgmt_off;
	size_t pool_size, pool_raw_size, mgmt_size;
	void __iomem *pool_v, *mgmt_v, *page_v;
	u32 params_off;
	u8 total_tnums, i;
	int err;

	if (!muram)
		return -ENXIO;
	if (fman_pcd_fe_port_find(pcd, port_id))
		return -EEXIST;
	/* F-291: only the port which staged the table may publish it. */
	if (!pcd->fe_arming_v4_table || pcd->fe_arming_port_id != port_id ||
	    !pcd->fe_scaffold_gro || !pcd->fe_scaffold_mto ||
	    !pcd->fe_scaffold_ato)
		return -ESHUTDOWN;

	port = port_id < 0x08 ? fman_port_lookup_oh(fman, port_id) :	/* F-339 */
				fman_port_lookup_rx(fman, port_id);
	if (!port)
		return -ENODEV;
	params_off = fman_port_get_params_page(port);
	if (!params_off) {
		err = fman_pcd_port_ensure_params_page(pcd, port);
		if (err)
			return err;
		params_off = fman_port_get_params_page(port);
		if (!params_off)
			return -ENXIO;
	}
	if (!pcd->muram_pool ||
	    !gen_pool_has_addr(pcd->muram_pool, params_off, FMAN_PCD_FE_PARAMS_PAGE_SIZE))
		return -EIO;
	page_v = (void __iomem *)(void *)fman_muram_offset_to_vbase(muram, params_off);
	if (!page_v)
		return -ENXIO;
	if (ioread32be((u8 __iomem *)page_v + FMAN_PP_FE_MGMT_IDX_OFF)) {
		pr_err("fman_pcd: FE port 0x%02x already has a workspace index\n", port_id);
		return -EBUSY;
	}
	total_tnums = fman_port_get_total_tnums(port);
	if (!total_tnums)
		return -EINVAL;
	fp = kzalloc(sizeof(*fp), GFP_KERNEL);
	if (!fp)
		return -ENOMEM;

	pool_size = (size_t)total_tnums * FMAN_PCD_BMI_FIFO_UNITS * 2;
	pool_raw_size = pool_size + FMAN_PCD_BMI_FIFO_UNITS;
	pool_raw_off = fman_pcd_muram_alloc(pcd, pool_raw_size);
	if (IS_ERR_VALUE(pool_raw_off)) {
		err = (int)pool_raw_off;
		goto err_fp;
	}
	aligned_off = (pool_raw_off + (FMAN_PCD_BMI_FIFO_UNITS - 1)) &
		      ~(unsigned long)(FMAN_PCD_BMI_FIFO_UNITS - 1);
	pool_v = (void __iomem *)(void *)fman_muram_offset_to_vbase(muram, aligned_off);
	if (!pool_v || (aligned_off & ~0xFFFFFFUL)) {
		err = -EIO;
		goto err_pool;
	}
	memset_io(pool_v, 0, pool_size);

	mgmt_size = 5 + total_tnums;
	mgmt_off = fman_pcd_muram_alloc(pcd, mgmt_size);
	if (IS_ERR_VALUE(mgmt_off)) {
		err = (int)mgmt_off;
		goto err_pool;
	}
	mgmt_v = (void __iomem *)(void *)fman_muram_offset_to_vbase(muram, mgmt_off);
	if (!mgmt_v || (u64)mgmt_off > 0xFFFFFFFFULL) {
		err = -EIO;
		goto err_mgmt;
	}

	/* F-291: workspace owner precedes page publication. */
	fp->port_id = port_id;
	fp->pool_raw_off = pool_raw_off;
	fp->pool_raw_size = pool_raw_size;
	fp->mgmt_off = mgmt_off;
	fp->mgmt_size = mgmt_size;
	fp->scaffold_gro = pcd->fe_scaffold_gro;
	fp->scaffold_mto = pcd->fe_scaffold_mto;
	fp->scaffold_ato = pcd->fe_scaffold_ato;
	spin_lock(&pcd->fe_stats_lock);	/* F-312 */
	fp->table_v4 = pcd->fe_arming_v4_table;
	list_add_tail(&fp->node, &pcd->fe_ports);
	spin_unlock(&pcd->fe_stats_lock);
	pcd->fe_scaffold_gro = 0;
	pcd->fe_scaffold_mto = 0;
	pcd->fe_scaffold_ato = 0;
	pcd->fe_arming_v4_table = NULL;
	pcd->fe_arming_port_id = 0;

	/* The index is cursor(4), 24-bit pool offset, slots and terminator. */
	iowrite32be((u32)aligned_off, mgmt_v);
	iowrite8(4, mgmt_v);
	for (i = 0; i < total_tnums; i++)
		iowrite8(i, (u8 __iomem *)mgmt_v + 4 + i);
	iowrite8(0xFF, (u8 __iomem *)mgmt_v + 4 + total_tnums);
	if (ioread32be(mgmt_v) != (0x04000000U | (u32)aligned_off))
		goto err_owned;
	for (i = 0; i < total_tnums; i++)
		if (ioread8((u8 __iomem *)mgmt_v + 4 + i) != i)
			goto err_owned;
	if (ioread8((u8 __iomem *)mgmt_v + 4 + total_tnums) != 0xFF)
		goto err_owned;

	iowrite32be(0, (u8 __iomem *)page_v + FMAN_PP_FE_DEPL_CNT_OFF);
	if (ioread32be((u8 __iomem *)page_v + FMAN_PP_FE_DEPL_CNT_OFF))
		goto err_owned;
	iowrite32be((u32)mgmt_off, (u8 __iomem *)page_v + FMAN_PP_FE_MGMT_IDX_OFF);
	if (ioread32be((u8 __iomem *)page_v + FMAN_PP_FE_MGMT_IDX_OFF) != mgmt_off)
		goto err_owned;

	dev_info(fman_get_dev(pcd->fman),
		 "fman_pcd: FE support on port 0x%x (tnums %u, pool 0x%lx/%zu B, mgmt 0x%lx/%zu B)\n",
		 port_id, total_tnums, aligned_off, pool_size, mgmt_off, mgmt_size);
	return 0;

err_owned:
	pr_err("fman_pcd: FE port 0x%02x workspace readback failed; owner retained\n",
	       port_id);
	return -EIO;
err_mgmt:
	fman_pcd_muram_free(pcd, mgmt_off, mgmt_size);
err_pool:
	fman_pcd_muram_free(pcd, pool_raw_off, pool_raw_size);
err_fp:
	kfree(fp);
	return err;
}

/* F-310: FM_CTL barrier before FE workspace/scaffold reuse. */
static int fman_pcd_fe_teardown_sync(struct fman_pcd *pcd);

/* F-269 fail-closed teardown callers */
static int fman_pcd_fe_port_del(struct fman_pcd *pcd, u8 port_id)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);
	struct fman *fman = fman_pcd_get_fman(pcd);
	struct fman_pcd_fe_port *fp;
	struct fman_port *port;
	void __iomem *page_v;
	u32 params_off;
	int err;

	fp = fman_pcd_fe_port_find(pcd, port_id);
	if (!fp)
		return -ENOENT;
	if (fp->miss_plcr_profile_id) {
		pr_err("fman_pcd: FE port 0x%02x still owns its MISS policer\n", port_id);
		return -EBUSY;
	}
	if (!muram || !fman) {
		pr_err("fman_pcd: FE port 0x%02x has no MURAM or FMan; workspace retained\n",
		       port_id);
		return -ENXIO;
	}
	port = port_id < 0x08 ? fman_port_lookup_oh(fman, port_id) :	/* F-339 */
				fman_port_lookup_rx(fman, port_id);
	if (!port) {
		pr_err("fman_pcd: FE port 0x%02x missing; workspace retained\n", port_id);
		return -ENODEV;
	}
	params_off = fman_port_get_params_page(port);
	if (!params_off || !fp->mgmt_off) {
		pr_err("fman_pcd: FE port 0x%02x lacks its workspace page or index\n",
		       port_id);
		return -ENXIO;
	}
	/* F-291: reject cached params pages outside the current pool. */
	if (!pcd->muram_pool ||
	    !gen_pool_has_addr(pcd->muram_pool, params_off, FMAN_PCD_FE_PARAMS_PAGE_SIZE)) {
		pr_err("fman_pcd: FE port 0x%02x params page outside MURAM pool\n", port_id);
		return -EIO;
	}
	page_v = (void __iomem *)(void *)fman_muram_offset_to_vbase(muram, params_off);
	if (!page_v || ioread32be((u8 __iomem *)page_v + FMAN_PP_FE_MGMT_IDX_OFF) !=
		       fp->mgmt_off) {
		pr_err("fman_pcd: FE port 0x%02x workspace owner mismatch; state retained\n",
		       port_id);
		return -EIO;
	}
	if (fp->table_v4) {
		err = fman_pcd_ehash_table_free(pcd, fp->table_v4);
		if (err)
			return err;
		/* F-312: table_free cleared fp->table_v4 under fe_stats_lock. */
	}

	/*
	 * Inverse of set(): unhook the ctrl-params page management index
	 * (+0x54 = 0) FIRST so the FE stops dereferencing the free-list,
	 * then free mgmt, then the pool.  Never free silicon-referenced
	 * MURAM before unpublishing it from the page.
	 */
	/* F-291: verify the workspace pointer is unpublished before freeing it. */
	iowrite32be(0, (u8 __iomem *)page_v + FMAN_PP_FE_MGMT_IDX_OFF);
	if (ioread32be((u8 __iomem *)page_v + FMAN_PP_FE_MGMT_IDX_OFF)) {
		pr_err("fman_pcd: FE port 0x%02x index detach readback failed\n", port_id);
		return -EIO;
	}
	iowrite32be(0, (u8 __iomem *)page_v + FMAN_PP_FE_DEPL_CNT_OFF);
	if (ioread32be((u8 __iomem *)page_v + FMAN_PP_FE_DEPL_CNT_OFF)) {
		pr_err("fman_pcd: FE port 0x%02x depletion reset readback failed\n", port_id);
		return -EIO;
	}

	/*
	 * F-310: an FM_CTL task that read +0x54 before the detach, or that was
	 * dispatched through this port's scaffold rows before KG disarm, must
	 * finish before that MURAM is freed. The table drain SYNC above does not
	 * run when the port has no table. On failure keep every owner.
	 */
	err = fman_pcd_fe_teardown_sync(pcd);
	if (err) {
		pr_err("fman_pcd: F-310 FE port 0x%02x teardown SYNC failed (%d); workspace retained\n",
		       port_id, err);
		return err;
	}

	fman_pcd_muram_free(pcd, fp->mgmt_off, fp->mgmt_size);
	fman_pcd_muram_free(pcd, fp->pool_raw_off, fp->pool_raw_size);
	/* F-139: Free per-port CONT_LOOKUP scaffold (gro 256 + mto 64 + ato 32 = 352 B).
	 * Formerly a singleton in pcd->fe_scaffold_* that was overwritten by the
	 * second port's engage, orphaning the first port's scaffold permanently.
	 */
	if (fp->scaffold_ato)
		fman_pcd_muram_free(pcd, fp->scaffold_ato, 32);
	if (fp->scaffold_mto)
		fman_pcd_muram_free(pcd, fp->scaffold_mto, 64);
	if (fp->scaffold_gro)
		fman_pcd_muram_free(pcd, fp->scaffold_gro, 256);
	spin_lock(&pcd->fe_stats_lock);	/* F-312 */
	list_del(&fp->node);
	spin_unlock(&pcd->fe_stats_lock);
	dev_info(fman_get_dev(pcd->fman),
		 "fman_pcd: FE support removed on port 0x%x\n", port_id);
	kfree(fp);
	return 0;
}

static int fman_pcd_fe_port_drain(struct fman_pcd *pcd)
{
	struct fman_pcd_fe_port *fp, *tmp;

	/*
	 * F-310 (release only): a port still listed here is armed (RCCB and the
	 * KG scheme still dispatch into its scaffold) or faulted (state
	 * uncertain). Never free its MURAM; release keeps the PCD instead.
	 * Anything else goes through the checked, SYNC-fenced port delete.
	 */
	list_for_each_entry_safe(fp, tmp, &pcd->fe_ports, node) {
		int err;

		if (test_bit(fp->port_id, pcd->fe_port_armed) ||
		    test_bit(fp->port_id, pcd->fe_port_faulted)) {
			pr_err("fman_pcd: F-310 FE port 0x%02x still %s at release; retained\n",
			       fp->port_id,
			       test_bit(fp->port_id, pcd->fe_port_armed) ? "armed" : "faulted");
			return -EBUSY;
		}
		err = fman_pcd_fe_port_del(pcd, fp->port_id);
		if (err)
			return err;
	}
	return 0;
}

/* F-061 v6: fe_probe debugfs - scan FE workspace for KG key
 * Reads 64 u32 words (256B), past the 246B ALLOCATE workspace.
 * Shows only non-zero words to find the key wherever it lands.
 */
/* F-069b v23: page-boundary-aware scan from frame-data vaddr, BOTH directions.
 * vaddr = phys_to_virt(fd.addr) = frame-data address.
 * IC is at vaddr - data_offset (data_offset typically 64-256).
 * Safe backward scan: only up to the page boundary of vaddr.
 * v23: v22 bounded the backward scan to the page boundary but left the
 * forward scan fixed at +512 with no check against the page/mapping
 * extent -- a forward-direction read past the mapped page causes a
 * level-1 translation fault (board-reproduced 2026-07-31, PC in
 * fman_pcd_ic_probe_show).  v23 bounds the forward scan symmetrically:
 * stop 16 bytes (one scan block) before the page end so the last
 * 4-word read never crosses into the next (possibly unmapped) page.
 */
extern void *fman_pcd_ic_vaddr;
extern void *fman_pcd_ic_buf_base;

static int fman_pcd_hash_probe_show(struct seq_file *m, void *v)
{
	if (!fman_pcd_hash_off) {
		seq_puts(m, "idle (no eth4 frame captured)\n");
		return 0;
	}
	seq_printf(m, "hash_off=%u captured=%016llx\n",
		fman_pcd_hash_off, fman_pcd_kg_hash);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(fman_pcd_hash_probe);

/* T-M6-8 VLAN-v6 (F-239): dump the raw parse-result-base window
 * captured on eth1. See the fman_pcd_probe2_buf comment above for the
 * capture-site safety rationale. Offsets are printed relative to
 * parse-result base (0), so the hash field (known to live at
 * parse-result+0x28) and the CC comparator's IC+0x50 key field
 * (CC_IC_KG_KEY_OFFSET in fman_pcd_cc.c) both land at a fixed,
 * easy-to-spot offset in this listing if they're present at all in
 * the host-visible frame annotation.
 */
static int fman_pcd_probe2_show(struct seq_file *s, void *unused)
{
	int i;

	if (!fman_pcd_probe2_valid) {
		seq_puts(s, "idle (no eth1 frame captured)\n");
		return 0;
	}
	seq_puts(s, "parse-result-base window, offsets relative to +0:\n");
	for (i = 0; i < FMAN_PCD_PROBE2_LEN; i += 16) {
		int j, n = min(16, FMAN_PCD_PROBE2_LEN - i);

		seq_printf(s, "%+04d:", i);
		for (j = 0; j < n; j++)
			seq_printf(s, " %02x", fman_pcd_probe2_buf[i + j]);
		seq_puts(s, "\n");
	}
	return 0;
}

static int fman_pcd_probe2_open(struct inode *inode, struct file *file)
{
	return single_open(file, fman_pcd_probe2_show, inode->i_private);
}

static const struct file_operations fman_pcd_probe2_fops = {
	.owner		= THIS_MODULE,
	.open		= fman_pcd_probe2_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};


static int fman_pcd_ic_probe_show(struct seq_file *s, void *unused)
{
	seq_puts(s, "disabled: TX buffer lifetime is not tracked\n");
	return 0;
}

static int fman_pcd_ic_probe_open(struct inode *inode, struct file *file)
{
	return single_open(file, fman_pcd_ic_probe_show, inode->i_private);
}

static const struct file_operations fman_pcd_ic_probe_fops = {
	.owner		= THIS_MODULE,
	.open		= fman_pcd_ic_probe_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

static int fman_pcd_fe_probe_show(struct seq_file *s, void *unused)
{
	struct fman_pcd *pcd = s->private;
	struct muram_info *muram = fman_get_muram(pcd->fman);
	void __iomem *ws_base;
	unsigned int i;
	u32 v;

	mutex_lock(&pcd->fe_lock);
	if (!muram || pcd->fe_refcount == 0) {
		seq_puts(s, "fe pool not engaged\n");
		mutex_unlock(&pcd->fe_lock);
		return 0;
	}
	if (!pcd->fe_pool_off) {
		seq_puts(s, "fe pool not allocated\n");
		mutex_unlock(&pcd->fe_lock);
		return 0;
	}
	ws_base = (void *)(void *)fman_muram_offset_to_vbase(muram, pcd->fe_pool_off);
	seq_printf(s, "pool=0x%05lx\n", pcd->fe_pool_off);
	for (i = 0; i < 64; i++) {
		v = ioread32be((u32 __iomem *)ws_base + i);
		if (v)
			seq_printf(s, " [%02d]=%08x", i, v);
	}
	seq_puts(s, "\n");
	mutex_unlock(&pcd->fe_lock);
	return 0;
}

static int fman_pcd_fe_probe_open(struct inode *inode, struct file *file)
{
	return single_open(file, fman_pcd_fe_probe_show, inode->i_private);
}

static const struct file_operations fman_pcd_fe_probe_fops = {
	.owner		= THIS_MODULE,
	.open		= fman_pcd_fe_probe_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

static int fman_pcd_fe_port_show(struct seq_file *s, void *unused)
{
	struct fman_pcd *pcd = s->private;
	struct fman_pcd_fe_port *fp;

	mutex_lock(&pcd->fe_lock);
	if (list_empty(&pcd->fe_ports)) {
		seq_puts(s, "no FE-support ports\n");
	} else {
		list_for_each_entry(fp, &pcd->fe_ports, node)
			seq_printf(s,
				   "port 0x%02x pool 0x%lx/%zu B mgmt 0x%lx/%zu B v4_table %px\n",
				   fp->port_id, fp->pool_raw_off,
				   fp->pool_raw_size, fp->mgmt_off,
				   fp->mgmt_size, fp->table_v4);	/* F-220(port-show-table) */
	}
	mutex_unlock(&pcd->fe_lock);
	seq_puts(s, "debugfs FE port changes disabled: ownership unresolved\n");
	return 0;
}

static int fman_pcd_fe_port_open(struct inode *inode, struct file *file)
{
	return single_open(file, fman_pcd_fe_port_show, inode->i_private);
}

/* F-291: debugfs FE port mutations disabled until ownership is proven. */
static ssize_t fman_pcd_fe_port_write(struct file *file,
				      const char __user *ubuf,
				      size_t count, loff_t *ppos)
{
	struct seq_file *s = file->private_data;
	char buf[32];
	u8 port_id;

	if (!s || !s->private || !count || count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';
	if (sscanf(buf, "set %hhx", &port_id) != 1 &&
	    sscanf(buf, "del %hhx", &port_id) != 1)
		return -EINVAL;
	pr_warn_ratelimited("fman_pcd: debugfs FE port changes disabled; ownership unresolved\n");
	return -EOPNOTSUPP;
}

static const struct file_operations fman_pcd_fe_port_fops = {
	.owner		= THIS_MODULE,
	.open		= fman_pcd_fe_port_open,
	.read		= seq_read,
	.write		= fman_pcd_fe_port_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};

/*
 * ---------------------------------------------------------------------------
 * Flow-Entry (FE) virtual-machine descriptor builder - arch/fman-fe-ehash.md
 * section 5 FE-VM core, increment 1: descriptor encoding plus the three core
 * MUX / Transition / Exit singletons.
 *
 * Transcribed from the NXP lf-5.4 SDK FmPcdCcBuildFE() and the FM_PCD_Init()
 * FE-singleton setup, adapted to mainline gen_pool MURAM.  The SDK next-FE
 * pointer (XX_VirtToPhys(h_NextFE) - physicalMuramBase) is exactly the
 * gen_pool MURAM offset that fman_pcd_muram_alloc() already returns, so a
 * next-FE reference stores that offset directly.  Descriptor words are
 * big-endian MURAM image words (iowrite32be), matching the CC/AD accessor
 * convention used elsewhere in this driver.
 *
 * Ships DORMANT: it PROGRAMS the three core FE singletons into pool slots and
 * exposes them for byte-level verification (fe_singletons debugfs), but
 * nothing dispatches into the FE machine until the external-hash table
 * (section 5), the per-flow ENQ FE, and the AC_CC root-AD FE_ENTER wiring
 * land in later increments.  Forward (build) and inverse (clear) ship in this
 * one patch; the inverse restores the exact pre-build pool state, so
 * pcd-snapshot stays reversible (section 8.6 defensive-coding contract).
 * ---------------------------------------------------------------------------
 */

/* FE descriptor type codes (word0 bits 24-29) - SDK fm_pcd.h. */

struct fman_pcd_fe_context_params {
	u32 type;
	union { struct { const void __iomem *hmct; u16 table_size; } hm;
		struct { u32 fqid; u8 rspid; u16 ppid; } enq;
		struct { unsigned long next_fe_off; } mux;
		struct { unsigned long next_ad_off; } transition; } u;
};

/* SDK FE_MAX_CONTEXT_SIZE --- lf-5.4 999-patch line 8962. */
#define FMAN_FE_MAX_CONTEXT_SIZE	256
#define FMAN_FE_TYPE_HM			0x01000000
#define FMAN_FE_TYPE_ENQ		0x02000000
#define FMAN_FE_TYPE_EXIT		0x03000000
#define FMAN_FE_TYPE_MUX		0x04000000
#define FMAN_FE_TYPE_TRANSITION		0x05000000
#define FMAN_FE_TYPE_EXT_HASH		0x06000000

/* FE word0 flag bits. */
#define FMAN_FE_HM_PAHM			0x00800000
#define FMAN_FE_ENQ_MPPN		0x00800000
#define FMAN_FE_ENQ_FQID		0x00010000
#define FMAN_FE_ENQ_PP			0x00040000
#define FMAN_FE_ENQ_SP			0x00020000
#define FMAN_FE_EXIT_DEALLOCATE		0x00800000
#define FMAN_FE_TRANSITION_AD_FROM_WS	0x00400000

/* FE descriptor sizes (bytes); written word count = size / 4. */
#define FMAN_FE_HM_SIZE			16
#define FMAN_FE_ENQ_SIZE		16
#define FMAN_FE_MUX_SIZE		4
#define FMAN_FE_EXIT_SIZE		4
#define FMAN_FE_TRANSITION_SIZE		8
#define FMAN_FE_MAX_WORDS		(FMAN_PCD_FE_MAX_SIZE / 4)

/* Singleton context working-store offsets (FM_PCD_Init). */
#define FMAN_FE_MUX_CTX_OFF		0
#define FMAN_FE_TRANSITION_CTX_OFF	4
#define FMAN_FE_ENQ_CTX_OFF		8

struct fman_pcd_fe_params {
	u32 type;			/* FMAN_FE_TYPE_* */
	u32 ws_offset;			/* context working-store offset (word0) */
	u32 flags;			/* extra word0 flag bits */
	u32 nia;			/* ENQ next-invoked-action (word1) */
	unsigned long next_fe_off;	/* next-FE MURAM offset */
	bool next_from_ws;		/* TRANSITION: next-AD from work store */
};

/*
 * Encode one FE descriptor into its MURAM slot.  Mirrors FmPcdCcBuildFE():
 * word0 = wsOffset | type | flags; ENQ carries the NIA in word1; HM and ENQ
 * put the next-FE offset in word3, TRANSITION in word2 (and only when the
 * next-AD is not taken from the working store).  Only the first feSize/4
 * words are written, so the TRANSITION next-FE word is emitted only for that
 * 2-word descriptor when !next_from_ws, exactly as the SDK does.
 */
static void fman_pcd_fe_build(struct muram_info *muram, unsigned long fe_off,
			      const struct fman_pcd_fe_params *p)
{
	u32 __iomem *fe = (u32 __iomem *)
		(void *)(void *)fman_muram_offset_to_vbase(muram, fe_off);
	u32 w[FMAN_FE_MAX_WORDS] = { 0 };
	unsigned int size = 0, i;

	w[0] = p->ws_offset | p->type | p->flags;
	switch (p->type) {
	case FMAN_FE_TYPE_HM:
		size = FMAN_FE_HM_SIZE;
		w[3] = (u32)p->next_fe_off;
		break;
	case FMAN_FE_TYPE_ENQ:
		size = FMAN_FE_ENQ_SIZE;
		w[1] = p->nia;
		w[3] = (u32)p->next_fe_off;
		break;
	case FMAN_FE_TYPE_MUX:
		size = FMAN_FE_MUX_SIZE;
		break;
	case FMAN_FE_TYPE_EXIT:
		size = FMAN_FE_EXIT_SIZE;
		break;
	case FMAN_FE_TYPE_TRANSITION:
		size = FMAN_FE_TRANSITION_SIZE;
		if (!p->next_from_ws)
			w[2] = (u32)p->next_fe_off;
		break;
	default:
		return;
	}

	for (i = 0; i < size / 4; i++)
		iowrite32be(w[i], fe + i);
}

/*
 * lf-5.4 LSDK FmPcdCcBuildContextByFE() port (999-patch lines 8954-9016).
 */
int fman_pcd_fe_context_build(void __iomem *ctx, u16 offset,
				     const struct fman_pcd_fe_context_params *p)
{
	u16 size = 0;
	switch (p->type) {
	case FMAN_FE_TYPE_HM:
		size = p->u.hm.table_size;
		if ((u32)offset + size > FMAN_FE_MAX_CONTEXT_SIZE)
			return -EFBIG;
		if (p->u.hm.hmct)
			memcpy_toio(ctx + offset, p->u.hm.hmct, size);
		break;
	case FMAN_FE_TYPE_ENQ:
		size = 8;
		if ((u32)offset + size > FMAN_FE_MAX_CONTEXT_SIZE)
			return -EFBIG;
		iowrite32be(((u32)p->u.enq.rspid << 24) | p->u.enq.fqid,
			    (u32 __iomem *)(ctx + offset));
		iowrite32be((u32)p->u.enq.ppid << 16,
			    (u32 __iomem *)(ctx + offset + 4));
		break;
	case FMAN_FE_TYPE_MUX:
		size = 4;
		if ((u32)offset + size > FMAN_FE_MAX_CONTEXT_SIZE)
			return -EFBIG;
		iowrite32be((u32)p->u.mux.next_fe_off,
			    (u32 __iomem *)(ctx + offset));
		break;
	case FMAN_FE_TYPE_TRANSITION:
		size = 4;
		if ((u32)offset + size > FMAN_FE_MAX_CONTEXT_SIZE)
			return -EFBIG;
		iowrite32be((u32)p->u.transition.next_ad_off,
			    (u32 __iomem *)(ctx + offset));
		break;
	default:
		return -EINVAL;
	}
	return 0;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_context_build);


/* Dequeue one pool slot, program it, and park it on the singleton list. */
static int fman_pcd_fe_singleton_one(struct fman_pcd *pcd,
				     struct muram_info *muram,
				     const struct fman_pcd_fe_params *p,
				     unsigned long *out_off)
{
	struct fman_pcd_fe_obj *obj;

	obj = list_first_entry_or_null(&pcd->fe_available,
				       struct fman_pcd_fe_obj, node);
	if (!obj)
		return -ENOSPC;

	list_del(&obj->node);
	fman_pcd_fe_build(muram, obj->muram_off, p);
	*out_off = obj->muram_off;
	list_add_tail(&obj->node, &pcd->fe_singletons);
	return 0;
}

/* Inverse of the singleton build: re-zero MURAM, return slots to the pool. */
static void fman_pcd_fe_singletons_free(struct fman_pcd *pcd)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);
	struct fman_pcd_fe_obj *obj, *tmp;

	list_for_each_entry_safe(obj, tmp, &pcd->fe_singletons, node) {
		list_del(&obj->node);
		if (muram)
			memset_io((void __iomem *)
				  (void *)(void *)fman_muram_offset_to_vbase(muram,
							     obj->muram_off),
				  0, FMAN_PCD_FE_MAX_SIZE);
		list_add_tail(&obj->node, &pcd->fe_available);
	}
	pcd->fe_mux_off = 0;
	pcd->fe_transition_off = 0;
	pcd->fe_exit_off = 0;
	pcd->fe_hash_off = 0;
}

/*
 * Build the three core FE singletons (MUX, Transition, Exit) into pool slots
 * in FM_PCD_Init() order.  Requires the pool to be engaged.  On any shortfall
 * every slot already taken is restored, so the silicon is never left
 * half-programmed (section 8.6 defensive-coding contract).
 */
static int fman_pcd_fe_singletons_build(struct fman_pcd *pcd)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);
	struct fman_pcd_fe_params p;
	int err;

	if (!muram)
		return -ENXIO;
	if (pcd->fe_refcount == 0)
		return -ENXIO;		/* engage the pool first */
	if (!list_empty(&pcd->fe_singletons))
		return -EEXIST;

	/* MUX: working-store offset 0, no flags, no next-FE. */
	memset(&p, 0, sizeof(p));
	p.type = FMAN_FE_TYPE_MUX;
	p.ws_offset = FMAN_FE_MUX_CTX_OFF;
	err = fman_pcd_fe_singleton_one(pcd, muram, &p, &pcd->fe_mux_off);
	if (err)
		goto fail;

	/* Transition: deallocate buffer, next-AD from working store. */
	memset(&p, 0, sizeof(p));
	p.type = FMAN_FE_TYPE_TRANSITION;
	p.ws_offset = FMAN_FE_TRANSITION_CTX_OFF;
	p.flags = FMAN_FE_EXIT_DEALLOCATE | FMAN_FE_TRANSITION_AD_FROM_WS;
	p.next_from_ws = true;
	err = fman_pcd_fe_singleton_one(pcd, muram, &p, &pcd->fe_transition_off);
	if (err)
		goto fail;

	/* Exit: deallocate buffer. */
	memset(&p, 0, sizeof(p));
	p.type = FMAN_FE_TYPE_EXIT;
	p.flags = FMAN_FE_EXIT_DEALLOCATE;
	err = fman_pcd_fe_singleton_one(pcd, muram, &p, &pcd->fe_exit_off);
	if (err)
		goto fail;

	return 0;

fail:
	fman_pcd_fe_singletons_free(pcd);
	return err;
}

static void fman_pcd_fe_dump_one(struct seq_file *s, struct muram_info *muram,
				 const char *name, unsigned long off,
				 unsigned int words)
{
	u32 __iomem *fe;
	unsigned int i;

	if (!off) {
		seq_printf(s, "%-10s (not built)\n", name);
		return;
	}
	fe = (u32 __iomem *)(void *)(void *)fman_muram_offset_to_vbase(muram, off);
	seq_printf(s, "%-10s off=0x%05lx ", name, off);
	for (i = 0; i < words; i++)
		seq_printf(s, "%08x ", ioread32be(fe + i));
	seq_puts(s, "\n");
}

static int fman_pcd_fe_singletons_show(struct seq_file *s, void *unused)
{
	struct fman_pcd *pcd = s->private;
	struct muram_info *muram = fman_get_muram(pcd->fman);

	mutex_lock(&pcd->fe_lock);
	if (!muram || pcd->fe_refcount == 0) {
		seq_puts(s, "fe pool not engaged\n");
		mutex_unlock(&pcd->fe_lock);
		return 0;
	}
	fman_pcd_fe_dump_one(s, muram, "mux", pcd->fe_mux_off,
			     FMAN_FE_MUX_SIZE / 4);
	fman_pcd_fe_dump_one(s, muram, "transition", pcd->fe_transition_off,
			     FMAN_FE_TRANSITION_SIZE / 4);
	fman_pcd_fe_dump_one(s, muram, "exit", pcd->fe_exit_off,
			     FMAN_FE_EXIT_SIZE / 4);
	mutex_unlock(&pcd->fe_lock);
	return 0;
}

static int fman_pcd_fe_singletons_open(struct inode *inode, struct file *file)
{
	return single_open(file, fman_pcd_fe_singletons_show, inode->i_private);
}

static ssize_t fman_pcd_fe_singletons_write(struct file *file,
					    const char __user *ubuf,
					    size_t count, loff_t *ppos)
{
	struct seq_file *s = file->private_data;
	struct fman_pcd *pcd = s->private;
	char buf[16];
	char *cmd;
	int err = 0;

	if (count == 0 || count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';
	cmd = strim(buf);

	mutex_lock(&pcd->fe_lock);
	if (fman_pcd_fe_debug_mutation_blocked_locked(pcd)) {
		mutex_unlock(&pcd->fe_lock);
		return -ESHUTDOWN;
	}
	if (pcd->fe_obs_armed) {
		pr_warn_ratelimited("fman_pcd: debugfs FE mutation refused; observer active\n");
		mutex_unlock(&pcd->fe_lock);
		return -EBUSY;
	}
	if (!strcmp(cmd, "build"))
		err = fman_pcd_fe_singletons_build(pcd);
	else if (!strcmp(cmd, "clear"))
		fman_pcd_fe_singletons_free(pcd);
	else
		err = -EINVAL;
	mutex_unlock(&pcd->fe_lock);

	return err ? err : count;
}

static const struct file_operations fman_pcd_fe_singletons_fops = {
	.owner		= THIS_MODULE,
	.open		= fman_pcd_fe_singletons_open,
	.read		= seq_read,
	.write		= fman_pcd_fe_singletons_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};

/*
 * ---------------------------------------------------------------------------
 * FE-VM core, increment 2 - arch/fman-fe-ehash.md section 5: the per-flow
 * ENQ Flow-Entry and the AC_CC root action-descriptor FE_ENTER wiring.
 *
 * Together these give a classified frame a terminal BMI-FIFO disposition:
 *
 *   - the per-flow ENQ FE (SDK FmPcdCcBuildContextByFE) is an ENQ-type FE
 *     descriptor carrying the 24-bit target FQID in word1, so the frame is
 *     enqueued to its RX frame queue;
 *   - the FE_ENTER root AD (SDK FillAdOfTypeContLookup external-hash branch)
 *     is a CONT_LOOKUP action descriptor whose ccAdBase carries the
 *     FE_ENTER_ALLOCATE bit, pcAndOffsets the FE_ENTER opcode (0xf6), and
 *     gmask the MURAM offset of the FE to enter - this makes the coarse
 *     classifier dispatch INTO the FE machine instead of walking a match
 *     table.
 *
 * Encodings are authoritative (NXP SDK fm_cc.[ch]):
 *   FM_PCD_AD_CONT_LOOKUP_TYPE 0x40000000, FM_PCD_AD_FE_ENTER_ALLOCATE
 *   0x00800000, FM_PCD_AD_FE_ENTER_OPCODE 0x000000f6; the ENQ word1 FQID is
 *   the low 24 bits (FM_PCD_FE_T_ENQ_NIA_MASK).
 *
 * Ships DORMANT: it PROGRAMS the descriptors into pool / MURAM slots and
 * exposes them for byte-level verification (fe_enq, fe_enter debugfs), but
 * nothing dispatches into the FE machine until the external-hash bucket
 * indexer that links a classified flow to its ENQ FE lands in a later
 * increment.  Forward (build) and inverse (clear) ship in this one patch;
 * each inverse restores the exact pre-build MURAM state, so pcd-snapshot
 * stays reversible (section 8.6 defensive-coding contract).
 * ---------------------------------------------------------------------------
 */

/* ENQ FE word1 holds the 24-bit target FQID when FMAN_FE_ENQ_FQID is set. */
#define FMAN_FE_ENQ_NIA_MASK		0x00ffffff
/* F-175: vendor-correct ENQ encoding (board-tested, F-073B, 2026-07-16).
 * word1 carries a genuine NIA, not a raw FQID; the FQID is read from
 * the per-frame workspace at ws_offset 8 (FE_ENQUEUE_CONTEXT_OFFSET).
 */
#define FMAN_FE_ENQ_CONTEXT_OFFSET	8
#define FMAN_NIA_BMI_AC_ENQ_FRAME	0x00500002
/* F-175: per-flow FE context buffer (SDK: separately allocated, NEVER
 * inline in the ehash record -- see FmPcdCcBuildContextByFE). Only
 * MUX (offset 0, ENQ's own MURAM offset) and ENQ (offset 8/12,
 * (rspid<<24)|fqid and ppid<<16) are needed -- this branch has no
 * header-manipulation/replication chain, so Transition/HM are unused.
 */
#define FMAN_FE_CTX_SIZE		16
#define FMAN_EHASH_FLOW_BLK_SIZE	512	/* pool block: record + FE context */
#define FMAN_FE_CTX_MUX_OFF		0
#define FMAN_FE_CTX_ENQ_OFF		8

/* FE_ENTER root action-descriptor (SDK t_AdOfTypeContLookup) field bits. */
#define FMAN_AD_CONT_LOOKUP_TYPE	0x40000000	/* word0 ccAdBase type */
#define FMAN_AD_FE_ENTER_ALLOCATE	0x00800000	/* word0 alloc buffer  */
#define FMAN_AD_FE_ENTER_OPCODE		0x000000f6	/* word2 pcAndOffsets  */

/*
 * Build one per-flow ENQ FE into a pool slot.  Mirrors the ENQ branch of the
 * SDK FmPcdCcBuildContextByFE(): an ENQ-type descriptor with the FQID flag,
 * the 24-bit target FQID in word1 and the next-FE offset in word3 (0 = the FE
 * chain terminates at the enqueue).  Requires the pool engaged.  On any
 * shortfall nothing is committed, so silicon is never half-programmed.
 * Caller holds pcd->fe_lock.
 */
static int fman_pcd_fe_enq_build(struct fman_pcd *pcd)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);
	struct fman_pcd_fe_params p;
	struct fman_pcd_fe_obj *obj;

	if (!muram)
		return -ENXIO;
	if (pcd->fe_refcount == 0)
		return -ENXIO;		/* engage the pool first */
	if (!pcd->fe_exit_off)
		return -ENOENT;	/* F-175: fe_singletons build first */

	obj = list_first_entry_or_null(&pcd->fe_available,
				       struct fman_pcd_fe_obj, node);
	if (!obj)
		return -ENOSPC;

	/* F-175: vendor-correct ENQ (board-tested, F-073B) -- word1 is a
	 * genuine NIA (BMI enqueue action), not a raw FQID; the target FQID
	 * is read from the per-frame workspace at ws+8, populated by
	 * hardware from the matched flow record's context buffer on a
	 * genuine HIT. ENQ always chains to EXIT (SDK: never terminal).
	 */
	memset(&p, 0, sizeof(p));
	p.type = FMAN_FE_TYPE_ENQ;
	p.ws_offset = FMAN_FE_ENQ_CONTEXT_OFFSET;
	p.flags = FMAN_FE_ENQ_FQID;
	p.nia = FMAN_NIA_BMI_AC_ENQ_FRAME;
	p.next_fe_off = pcd->fe_exit_off;

	list_del(&obj->node);
	fman_pcd_fe_build(muram, obj->muram_off, &p);
	list_add_tail(&obj->node, &pcd->fe_enq);
	return 0;
}

/* Inverse: re-zero each ENQ FE's MURAM and return its slot to the pool. */
static void fman_pcd_fe_enq_free(struct fman_pcd *pcd)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);
	struct fman_pcd_fe_obj *obj, *tmp;

	list_for_each_entry_safe(obj, tmp, &pcd->fe_enq, node) {
		list_del(&obj->node);
		if (muram)
			memset_io((void __iomem *)
				  (void *)(void *)fman_muram_offset_to_vbase(muram,
							     obj->muram_off),
				  0, FMAN_PCD_FE_MAX_SIZE);
		list_add_tail(&obj->node, &pcd->fe_available);
	}
}

static int fman_pcd_fe_enq_show(struct seq_file *s, void *unused)
{
	struct fman_pcd *pcd = s->private;
	struct muram_info *muram = fman_get_muram(pcd->fman);
	struct fman_pcd_fe_obj *obj;
	unsigned int n = 0, i;

	mutex_lock(&pcd->fe_lock);
	if (!muram || pcd->fe_refcount == 0) {
		seq_puts(s, "fe pool not engaged\n");
		mutex_unlock(&pcd->fe_lock);
		return 0;
	}
	list_for_each_entry(obj, &pcd->fe_enq, node) {
		u32 __iomem *fe = (u32 __iomem *)
			(void *)(void *)fman_muram_offset_to_vbase(muram, obj->muram_off);

		seq_printf(s, "enq[%u]     off=0x%05lx ", n++, obj->muram_off);
		for (i = 0; i < FMAN_FE_ENQ_SIZE / 4; i++)
			seq_printf(s, "%08x ", ioread32be(fe + i));
		seq_puts(s, "\n");
	}
	if (!n)
		seq_puts(s, "(no enq FEs built)\n");
	mutex_unlock(&pcd->fe_lock);
	return 0;
}

static int fman_pcd_fe_enq_open(struct inode *inode, struct file *file)
{
	return single_open(file, fman_pcd_fe_enq_show, inode->i_private);
}

static ssize_t fman_pcd_fe_enq_write(struct file *file,
				     const char __user *ubuf,
				     size_t count, loff_t *ppos)
{
	struct seq_file *s = file->private_data;
	struct fman_pcd *pcd = s->private;
	char buf[48];
	int err;

	if (count == 0 || count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';

	mutex_lock(&pcd->fe_lock);
	if (fman_pcd_fe_debug_mutation_blocked_locked(pcd)) {
		mutex_unlock(&pcd->fe_lock);
		return -ESHUTDOWN;
	}
	if (pcd->fe_obs_armed) {
		pr_warn_ratelimited("fman_pcd: debugfs FE mutation refused; observer active\n");
		mutex_unlock(&pcd->fe_lock);
		return -EBUSY;
	}
	if (!strncmp(buf, "build", 5)) {
		/* F-175: no fqid argument -- ENQ is a plain singleton now;
		 * the per-flow FQID lives in the flow record's own context
		 * buffer (see fe_flow), not this shared FE descriptor.
		 */
		err = fman_pcd_fe_enq_build(pcd);
	} else if (!strncmp(buf, "clear", 5)) {
		fman_pcd_fe_enq_free(pcd);
		err = 0;
	} else {
		err = -EINVAL;
	}
	mutex_unlock(&pcd->fe_lock);

	return err ? err : count;
}

static const struct file_operations fman_pcd_fe_enq_fops = {
	.owner		= THIS_MODULE,
	.open		= fman_pcd_fe_enq_open,
	.read		= seq_read,
	.write		= fman_pcd_fe_enq_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};

/*
 * Build the AC_CC root action-descriptor that enters the FE machine.  Mirrors
 * the external-hash branch of the SDK FillAdOfTypeContLookup(): a CONT_LOOKUP
 * AD whose ccAdBase carries the FE_ENTER_ALLOCATE bit, matchTblPtr is 0,
 * pcAndOffsets is the FE_ENTER opcode, and gmask holds the MURAM offset of the
 * FE to enter.  The default target is the MUX singleton (the FE-VM entry point
 * built in increment 1).  Allocated from the reserved MURAM partition; the
 * inverse re-zeros and frees it.  Caller holds pcd->fe_lock.
 */
struct fman_pcd_ehash_table;	/* F-190(fwd-decl) */
static void fman_pcd_fe_enter_write_vendor_node(struct fman_pcd *pcd,
						u32 __iomem *ad,
						unsigned long off);
static int fman_pcd_fe_enter_build(struct fman_pcd *pcd, unsigned long fe_off)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);
	u32 __iomem *ad;
	unsigned long off;

	if (!muram)
		return -ENXIO;
	if (pcd->fe_refcount == 0)
		return -ENXIO;		/* engage the pool first */
	if (pcd->fe_root_ad_off)
		return -EEXIST;
	if (!fe_off) {
		/*
		 * Default FE-VM entry: the t_ExtHashFe FE-hash object once it
		 * has been built (the genuine external-hash path), else the
		 * MUX singleton (0127 default, kept for the bare-chain gate).
		 */
		fe_off = pcd->fe_hash_off ? pcd->fe_hash_off : pcd->fe_mux_off;
	}
	if (!fe_off)
		return -EINVAL;			/* no target FE built yet */

	off = fman_pcd_muram_alloc(pcd, FMAN_FE_ROOT_AD_SIZE);
	if (IS_ERR_VALUE(off))
		return (int)off;

	ad = (u32 __iomem *)(void *)(void *)fman_muram_offset_to_vbase(muram, off);
	iowrite32be(FMAN_AD_CONT_LOOKUP_TYPE | FMAN_AD_FE_ENTER_ALLOCATE,
		    ad + 0);				/* ccAdBase          */
	iowrite32be(0, ad + 1);				/* matchTblPtr       */
	iowrite32be(FMAN_AD_FE_ENTER_OPCODE, ad + 2);	/* pcAndOffsets      */
	iowrite32be((u32)fe_off, ad + 3);		/* gmask = FE offset */

	/* F-190(fe-enter-vendor-node): write en_exthash_node to root AD */
	fman_pcd_fe_enter_write_vendor_node(pcd, ad, off);

	pcd->fe_root_ad_off = off;
	return 0;
}

/* Inverse: re-zero the root AD's MURAM and return it to the pool. */
static void fman_pcd_fe_enter_free(struct fman_pcd *pcd)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);

	if (!pcd->fe_root_ad_off)
		return;
	if (muram)
		memset_io((void __iomem *)
			  (void *)(void *)fman_muram_offset_to_vbase(muram,
						     pcd->fe_root_ad_off),
			  0, FMAN_FE_ROOT_AD_SIZE);
	fman_pcd_muram_free(pcd, pcd->fe_root_ad_off, FMAN_FE_ROOT_AD_SIZE);
	pcd->fe_root_ad_off = 0;
}

static int fman_pcd_fe_enter_show(struct seq_file *s, void *unused)
{
	struct fman_pcd *pcd = s->private;
	struct muram_info *muram = fman_get_muram(pcd->fman);
	u32 __iomem *ad;
	unsigned int i;

	mutex_lock(&pcd->fe_lock);
	if (!muram || pcd->fe_refcount == 0) {
		seq_puts(s, "fe pool not engaged\n");
		mutex_unlock(&pcd->fe_lock);
		return 0;
	}
	if (!pcd->fe_root_ad_off) {
		seq_puts(s, "root_ad    (not built)\n");
		mutex_unlock(&pcd->fe_lock);
		return 0;
	}
	ad = (u32 __iomem *)(void *)(void *)fman_muram_offset_to_vbase(muram,
						       pcd->fe_root_ad_off);
	seq_printf(s, "root_ad    off=0x%05lx ", pcd->fe_root_ad_off);
	for (i = 0; i < FMAN_FE_ROOT_AD_SIZE / 4; i++)
		seq_printf(s, "%08x ", ioread32be(ad + i));
	seq_puts(s, "\n");
	mutex_unlock(&pcd->fe_lock);
	return 0;
}

static int fman_pcd_fe_enter_open(struct inode *inode, struct file *file)
{
	return single_open(file, fman_pcd_fe_enter_show, inode->i_private);
}

static ssize_t fman_pcd_fe_enter_write(struct file *file,
				       const char __user *ubuf,
				       size_t count, loff_t *ppos)
{
	struct seq_file *s = file->private_data;
	struct fman_pcd *pcd = s->private;
	unsigned long fe_off;
	char buf[32];
	int err;

	if (count == 0 || count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';

	mutex_lock(&pcd->fe_lock);
	if (fman_pcd_fe_debug_mutation_blocked_locked(pcd)) {
		mutex_unlock(&pcd->fe_lock);
		return -ESHUTDOWN;
	}
	if (pcd->fe_obs_armed) {
		pr_warn_ratelimited("fman_pcd: debugfs FE mutation refused; observer active\n");
		mutex_unlock(&pcd->fe_lock);
		return -EBUSY;
	}
	if (sscanf(buf, "build %lx", &fe_off) == 1)
		err = fman_pcd_fe_enter_build(pcd, fe_off);
	else if (!strncmp(buf, "build", 5))
		err = fman_pcd_fe_enter_build(pcd, 0);
	else if (!strncmp(buf, "clear", 5)) {
		fman_pcd_fe_enter_free(pcd);
		err = 0;
	} else {
		err = -EINVAL;
	}
	mutex_unlock(&pcd->fe_lock);

	return err ? err : count;
}

static const struct file_operations fman_pcd_fe_enter_fops = {
	.owner		= THIS_MODULE,
	.open		= fman_pcd_fe_enter_open,
	.read		= seq_read,
	.write		= fman_pcd_fe_enter_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};

/*
 * ---------------------------------------------------------------------------
 * External-hash flow store - arch/fman-fe-ehash.md section 5
 * (ExternalHashTableSet), the vendor enhanced-ehash path - the only config
 * proven to FLOW on the 210.10.1 ucode (section 8).  Two resources:
 *
 *   (a) a per-PCD internal-buffer-management pool in MURAM (32 KiB pool +
 *       256 B global-mem singleton, 256-byte aligned), lazily reserved on
 *       the first table, refcounted, freed with the last.  This is the
 *       single largest FE/ehash MURAM consumer (section 6 budget) and the
 *       dominant pcd-snapshot reversibility signal.
 *
 *   (b) per-table DDR bucket arrays (kzalloc, 16 B/bucket * (mask + 1)) plus
 *       an en_exthash_node descriptor template.  Buckets live in DDR by
 *       design (section 6 anti-pattern: never let them fall to MURAM - that
 *       is the 327x-ENOMEM wall the vendor hit).
 *
 * Transcribed from the lf-5.4 LSDK ExternalHashTableSet() (Pcd/fm_ehash.c).
 * The standalone function builds the node TEMPLATE in DDR (inside its info
 * struct); the MURAM AD placement + AC_CC root-AD FE_ENTER wiring is the next
 * increment (the fm_cc.c FmPcdExternalHashTableSet wrapper).  Ships DORMANT:
 * it allocates + encodes, nothing dispatches into the hash store until that
 * wiring and the FE-VM core (FmPcdCcBuildContextByFE) land.  Forward (set)
 * and inverse (clear/drain) ship together; clear returns gen_pool "used" to
 * baseline (section 8.6 reversibility contract).
 *
 * The en_exthash_node bit layout is the lf-5.4 native little-endian struct
 * packing for the DDR template.  Before a frame is ever dispatched into the
 * FE, that packing AND the 16-vs-8 byte bucket size MUST be confirmed against
 * a 210.10.1 hardware dump (section 8.6 item 6); neither affects this dormant
 * increment's safety or reversibility.
 * ---------------------------------------------------------------------------
 */
#define FMAN_EHASH_INT_BUF_POOL_SIZE	(256 * 128)	/* EN_INTERNAL_BUFF_POOL_SIZE */
#define FMAN_EHASH_GLOBAL_MEM_SIZE	256		/* en_exthash_global_mem */
#define FMAN_EHASH_INT_BUF_TOTAL \
	(FMAN_EHASH_INT_BUF_POOL_SIZE + FMAN_EHASH_GLOBAL_MEM_SIZE)
/* F-354: en_exthash_global_mem starts at global_mem_offset (0x80 << 8)
 * past the pool; member 0 is dscp_vlanpcp[8] (DSCP >> 3 -> PCP), the
 * microcode-owned SEC failure counters follow at +8. */
#define FMAN_EHASH_PCP_MAP_OFF		FMAN_EHASH_INT_BUF_POOL_SIZE
#define FMAN_EHASH_PCP_MAP_COUNT	8
#define FMAN_EHASH_ALIGN		256		/* EN_EXTHASH_TBL_ALIGNMENT */
/*
 * Owned, zeroed MURAM block that the VLAN opcodes' stats pointers
 * (UPDATE_ETH_RX_STATS, STRIP_ALL_VLAN word, INSERT_VLAN statptr) target.
 * The vendor always points these at real per-interface stats in MURAM
 * (cdx_ehash.c get_logical_ifstats_base()). With them at 0, an
 * untagged-ingress push record (04 11 12(vid 0) 21 42 41 01) wedges the
 * RX port; tagged ingress tolerates 0 [SILICON 2026-10-05]. One shared
 * block, not per-interface counters: the microcode serialises its
 * updates with ld.sm/st.sm.
 */
#define FMAN_EHASH_STATS_SCRATCH_SIZE	256
/* F-262: vendor cdx_ucode_frag_info_t (28 B) after the stats scratch:
 * be16 frag_options, pad, be32 alloc_buff_failures, v4/v6 frame counters,
 * v4/v6 fragment counters, v6_identification. */
/* F-328: vendor cdx_muram_memory_cmn_db_t = 28 B cdx_ucode_frag_info_t
 * followed immediately at +28 by 64 x be32 dscp_fqid_map (256 B) = 284 B.
 * Reserve 288 B inside the owned, refcounted FE internal-buffer block. */
#define FMAN_EHASH_DSCP_MAP_OFF		28
#define FMAN_EHASH_DSCP_MAP_COUNT	64
#define FMAN_EHASH_FRAG_INFO_SIZE	288
#define FMAN_EHASH_NODE_SIZE		16	/* en_exthash_node descriptor */
#define FMAN_EHASH_BUCKET_SIZE		16		/* lf-5.4 {u64 h; u64 pad} */
#define FMAN_EHASH_MASK_MAX		0x7fff		/* hash_mask_bits: 4-bit field */

/* F-269: microcode cumulative node (vendor en_cumulative_entry). */
#define FMAN_EHASH_CU_SIZE		256	/* walker DMA-reads 256 B, aligned */
#define FMAN_EHASH_CU_NODE		0x80
#define FMAN_EHASH_CU_NEXT		0x20
#define FMAN_EHASH_CU_KEYS_OFF		12
#define FMAN_EHASH_CU_PTR_SIZE		8

/* F-269: the cumulative nodes a bucket head currently points at. */
struct fman_pcd_ehash_cu {
	struct list_head quarantine_node;
	unsigned int n;
	struct {
		void *va;
		dma_addr_t dma;
	} node[];
};

struct fman_pcd_ehash_table {
	struct list_head node;
	void *table_base;		/* DDR bucket array (dma_alloc_coherent) */
	dma_addr_t table_dma;		/* bus address of table_base (FE VM reads) */
	struct device *dev;		/* DMA device (fman_get_dev), for record alloc */
	struct fman_pcd *pcd;		/* F-148: back-pointer for CC match table */
	size_t table_size;
	u32 hash_mask;
	u8 key_size;
	u8 hash_shift;
	u8 hash_mask_bits;		/* ii = log2(mask + 1) */
	u32 ad[4];			/* en_exthash_node DDR template */
	struct list_head flows;		/* sec.5 inserted flow records (DDR) */
	struct hlist_head *bidx;	/* F-264: flows by bucket index, mask + 1 heads */
	struct dma_pool *rec_pool;	/* record + FE context blocks */
	struct dma_pool *cu_pool;	/* F-269: cumulative nodes */
	struct fman_pcd_ehash_cu **cu;	/* F-269: published nodes per bucket */
	struct list_head quarantined_cu;
	struct list_head quarantined_flows;
	struct list_head quarantined_mc;	/* F-355: chains awaiting a SYNC */
	bool poisoned;	/* F-269 timeout ownership quarantine */
	bool draining;
	bool per_port;	/* F-321: owned by one armed port's fp->table_v4 */
};

/* F-190(fe-enter-vendor-node-helper): overwrite the root AD with the
 * vendor en_exthash_node when an ehash table exists.  Defined here (not
 * inline in fe_enter_build) because struct fman_pcd_ehash_table is
 * complete only after this point.
 */
static void fman_pcd_fe_enter_write_vendor_node(struct fman_pcd *pcd,
						u32 __iomem *ad,
						unsigned long off)
{
	struct fman_pcd_ehash_table *__et =
		list_first_entry_or_null(&pcd->fe_ehash_tables,
					 struct fman_pcd_ehash_table, node);

	pr_info("F-190: et=%p int_buf_off=0x%lx\n",
		(void *)__et, (unsigned long)pcd->fe_int_buf_off);
	if (__et && pcd->fe_int_buf_off) {
		u64 __tb = (u64)__et->table_dma;
		pr_info("F-190: WRITE root AD 0x%lx tb=0x%llx\n",
			(unsigned long)off, __tb);
		iowrite32be((2U << 30) |
			    ((u32)(__et->key_size & 0x3f) << 24) |
			    (4U << 20) |
			    ((u32)(__et->hash_shift & 0x7) << 16) |
			    ((u32)(__tb >> 32) & 0xffU), ad + 0);
		iowrite32be((u32)(__tb & 0xffffffffU), ad + 1);
		iowrite32be(
		    ((u32)((pcd->fe_int_buf_off >> 8) & 0xffffU) << 16) |
		    (0x80U << 4) |
		    (u32)(__et->hash_mask_bits & 0xfU), ad + 2);
		iowrite32be(0, ad + 3);
	} else {
		pr_info("F-190: SKIP __et=%p int_buf_off=0x%lx\n",
			(void *)__et, (unsigned long)pcd->fe_int_buf_off);
	}
}

/* F-354: compile an 8-group or 64-DSCP map into the 8-byte hardware map.
 * A 64-entry map that differs inside a group of 8 cannot be represented:
 * *usable is false and @out is zeroed, so the owner port fails closed. */
static int fman_pcd_pcp_map_compile(const u8 *in, unsigned int n, u8 *out,
				    bool *usable)
{
	unsigned int g, i, stride;

	if (!in || (n != FMAN_EHASH_PCP_MAP_COUNT && n != 64))
		return -EINVAL;
	for (i = 0; i < n; i++)
		if (in[i] > 7)
			return -EINVAL;
	stride = n / FMAN_EHASH_PCP_MAP_COUNT;
	*usable = true;
	for (g = 0; g < FMAN_EHASH_PCP_MAP_COUNT; g++) {
		out[g] = in[g * stride];
		for (i = 1; i < stride; i++)
			if (in[g * stride + i] != out[g])
				*usable = false;
	}
	if (!*usable)
		memset(out, 0, FMAN_EHASH_PCP_MAP_COUNT);
	return 0;
}

/* F-354: byte stores to dscp_vlanpcp[0..7] only, never the SEC failure
 * counters the microcode updates from +8, then read every byte back. */
static int fman_pcd_pcp_map_write(void __iomem *map_v, const u8 *map)
{
	unsigned int i;

	for (i = 0; i < FMAN_EHASH_PCP_MAP_COUNT; i++)
		iowrite8(map[i], map_v + i);
	for (i = 0; i < FMAN_EHASH_PCP_MAP_COUNT; i++)
		if (ioread8(map_v + i) != map[i])
			return -EIO;
	return 0;
}

static void __iomem *fman_pcd_pcp_map_vbase(struct fman_pcd *pcd)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);

	BUILD_BUG_ON(FMAN_EHASH_PCP_MAP_OFF + 16 >
		     FMAN_EHASH_INT_BUF_POOL_SIZE + FMAN_EHASH_GLOBAL_MEM_SIZE);
	BUILD_BUG_ON((FMAN_EHASH_PCP_MAP_OFF >> 8) != 0x80);
	if (!muram || !pcd->fe_int_buf_off)
		return NULL;
	return (void __iomem *)(void *)fman_muram_offset_to_vbase(muram,
			pcd->fe_int_buf_off + FMAN_EHASH_PCP_MAP_OFF);
}

/* F-354: publish the shadow (zeros unless owned and usable) to the live
 * map at @map_v; fe_lock held. fe_pcp_verified is true only after the
 * owner's bytes read back equal. */
static int fman_pcd_pcp_map_sync_locked(struct fman_pcd *pcd,
					void __iomem *map_v)
{
	static const u8 zero[FMAN_EHASH_PCP_MAP_COUNT];
	bool live = pcd->fe_pcp_owner && pcd->fe_pcp_usable;
	int err;

	pcd->fe_pcp_verified = false;
	if (!map_v)
		return 0;
	err = fman_pcd_pcp_map_write(map_v, live ? pcd->fe_pcp_map : zero);
	if (err) {
		dev_err(fman_get_dev(pcd->fman),
			"fman_pcd: F-354 DSCP->PCP map readback mismatch (owner 0x%02x)\n",
			pcd->fe_pcp_owner);
		return err;
	}
	pcd->fe_pcp_verified = live;
	return 0;
}

/* F-354: bit 30 only for a single-tag PUSH flow egressing the verified
 * owner port; the 2-tag rewrite target is not proven on silicon. */
static bool fman_pcd_pcp_flow_ok_locked(struct fman_pcd *pcd,
					const struct fman_pcd_vlan_params *vlan,
					u8 egress_port)
{
	return (vlan->flags & FMAN_PCD_VLANF_PUSH) && !vlan->push_tpid2 &&
	       pcd->fe_int_buf_off && pcd->fe_pcp_owner &&
	       egress_port == pcd->fe_pcp_owner && pcd->fe_pcp_usable &&
	       pcd->fe_pcp_verified;
}

static void fman_pcd_pcp_map_show_locked(struct seq_file *s,
					 struct fman_pcd *pcd)
{
	void __iomem *v = fman_pcd_pcp_map_vbase(pcd);
	u8 live[16];
	unsigned int i;

	seq_printf(s, "pcp_map owner=0x%02x usable=%d verified=%d shadow=%8phN\n",
		   pcd->fe_pcp_owner, pcd->fe_pcp_usable, pcd->fe_pcp_verified,
		   pcd->fe_pcp_map);
	if (!v)
		return;
	for (i = 0; i < sizeof(live); i++)
		live[i] = ioread8(v + i);
	seq_printf(s, "  global_mem+0x00 dscp_vlanpcp=%8phN sec=%8phN\n",
		   live, live + 8);
}

/* Table teardown cascades to its inserted flow records (defined below). */
static int fman_pcd_ehash_flow_drain(struct fman_pcd_ehash_table *t);

/* Lazily reserve the per-PCD internal-buffer-management MURAM pool. */
static int fman_pcd_ehash_int_buf_get(struct fman_pcd *pcd)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);
	unsigned long raw_off, aligned_off;
	size_t raw_size, avail;
	void __iomem *v;

	if (!muram)
		return -ENXIO;
	if (pcd->fe_int_buf_refcount > 0) {
		pcd->fe_int_buf_refcount++;
		return 0;
	}

	/* Bounds-check before reserving (section 8.6 item 2). */
	raw_size = FMAN_EHASH_INT_BUF_TOTAL + FMAN_EHASH_STATS_SCRATCH_SIZE +
		   FMAN_EHASH_FRAG_INFO_SIZE +	/* F-262 */
		   FMAN_EHASH_ALIGN;
	mutex_lock(&pcd->lock);
	avail = pcd->muram_reserved - pcd->muram_used;
	mutex_unlock(&pcd->lock);
	if (avail < raw_size)
		return -ENOMEM;

	raw_off = fman_pcd_muram_alloc(pcd, raw_size);
	if (IS_ERR_VALUE(raw_off))
		return (int)raw_off;
	aligned_off = (raw_off + (FMAN_EHASH_ALIGN - 1)) &
		      ~(unsigned long)(FMAN_EHASH_ALIGN - 1);
	v = (void __iomem *)(void *)(void *)fman_muram_offset_to_vbase(muram, aligned_off);
	memset_io(v, 0, FMAN_EHASH_INT_BUF_TOTAL + FMAN_EHASH_STATS_SCRATCH_SIZE +
		  FMAN_EHASH_FRAG_INFO_SIZE);
	/* F-262: vendor cdx_init_frag_module(): BPID_ENABLE | OPT_COUNTER_EN,
	 * DF action 0 (error), counters 0, v6_identification 1. */
	iowrite16be(0x0008 | 0x0004, v + FMAN_EHASH_INT_BUF_TOTAL +
		    FMAN_EHASH_STATS_SCRATCH_SIZE);
	iowrite32be(1, v + FMAN_EHASH_INT_BUF_TOTAL +
		    FMAN_EHASH_STATS_SCRATCH_SIZE + 24);
	/* F-328: replay any active DSCP->FQID shadow entries into MURAM. */
	{
		void __iomem *dscp_v = v + FMAN_EHASH_INT_BUF_TOTAL +
				       FMAN_EHASH_STATS_SCRATCH_SIZE +
				       FMAN_EHASH_DSCP_MAP_OFF;
		unsigned int di;

		for (di = 0; di < FMAN_EHASH_DSCP_MAP_COUNT; di++)
			iowrite32be(pcd->fe_dscp_map[di] & 0x00ffffffU,
				    dscp_v + di * 4);
	}
	/* F-354: replay the DSCP->PCP owner map; a readback mismatch leaves
	 * fe_pcp_verified false so bit-30 flows fail closed. */
	fman_pcd_pcp_map_sync_locked(pcd, v + FMAN_EHASH_PCP_MAP_OFF);

	pcd->fe_int_buf_raw_off = raw_off;
	pcd->fe_stats_off = aligned_off + FMAN_EHASH_INT_BUF_TOTAL;
	pcd->fe_frag_off = pcd->fe_stats_off + FMAN_EHASH_STATS_SCRATCH_SIZE;
	pcd->fe_int_buf_raw_size = raw_size;
	pcd->fe_int_buf_off = aligned_off;
	pcd->fe_int_buf_refcount = 1;
	return 0;
}

static void fman_pcd_ehash_int_buf_put(struct fman_pcd *pcd)
{
	if (WARN_ON(pcd->fe_int_buf_refcount <= 0))
		return;
	if (--pcd->fe_int_buf_refcount > 0)
		return;
	fman_pcd_muram_free(pcd, pcd->fe_int_buf_raw_off,
			    pcd->fe_int_buf_raw_size);
	pcd->fe_int_buf_raw_off = 0;
	pcd->fe_int_buf_raw_size = 0;
	pcd->fe_int_buf_off = 0;
	pcd->fe_pcp_verified = false;	/* F-354: replayed on next get */
	pcd->fe_stats_off = 0;
	pcd->fe_frag_off = 0;	/* F-262 */
}

/*
 * F-354: encode the en_exthash_node template exactly as the live root AD
 * is written by fman_pcd_fe_enter_write_vendor_node() and read back from
 * MURAM on the board (b2400000 f7080000 04c1080f ...), as host-order
 * words that are stored big-endian:
 *   word0: miss_action_type:2 (2) | key_size:6 | 0x4:4 | hash_shift:4 |
 *          rsv:8 | table_base_hi:8
 *   word1: table_base_lo (full 32 bits)
 *   word2: int_buf_pool_addr:16 | global_mem_offset:12 | hash_mask_bits:4
 *   word3: miss action (0 here; the arming path writes it)
 * The template is only shown by debugfs fe_ehash; it is never copied to
 * hardware.
 */
static void fman_pcd_ehash_encode_node(struct fman_pcd_ehash_table *t,
				       dma_addr_t tblphys,
				       unsigned long int_buf_off)
{
	u32 ibp = (u32)((int_buf_off >> 8) & 0xffff);
	u32 gmo = (FMAN_EHASH_INT_BUF_POOL_SIZE >> 8) & 0xfff;

	t->ad[0] = (2U << 30) |
		   ((u32)(t->key_size & 0x3f) << 24) |
		   (4U << 20) |
		   ((u32)(t->hash_shift & 0x7) << 16) |
		   ((u32)((u64)tblphys >> 32) & 0xffU);
	t->ad[1] = (u32)((u64)tblphys & 0xffffffff);
	t->ad[2] = (ibp << 16) | (gmo << 4) |
		   (u32)(t->hash_mask_bits & 0xf);
	t->ad[3] = 0;
}

static int fman_pcd_ehash_table_set(struct fman_pcd *pcd, u32 mask,
				    u8 key_size, u8 hash_shift)
{
	struct device *dev = fman_get_dev(pcd->fman);
	struct fman_pcd_ehash_table *t;
	dma_addr_t tblphys;
	size_t tablesize;
	int ii, err;

	if (mask == 0 || mask > FMAN_EHASH_MASK_MAX)
		return -EINVAL;
	ii = fls(mask);				/* 1-based MSB position */
	if ((1u << ii) != mask + 1)		/* (mask + 1) must be 2^ii */
		return -EINVAL;
	if (key_size == 0 || key_size > 0x3f || hash_shift > 0x3)
		return -EINVAL;

	tablesize = (size_t)FMAN_EHASH_BUCKET_SIZE << ii;

	t = kzalloc(sizeof(*t), GFP_KERNEL);
	if (!t)
		return -ENOMEM;
	/* F-264: per-bucket flow index (zeroed heads are empty lists). */
	t->bidx = kvcalloc((size_t)mask + 1, sizeof(*t->bidx), GFP_KERNEL);
	if (!t->bidx) {
		kfree(t);
		return -ENOMEM;
	}
	t->cu = kvcalloc((size_t)mask + 1, sizeof(*t->cu), GFP_KERNEL);	/* F-269 */
	if (!t->cu) {
		kvfree(t->bidx);
		kfree(t);
		return -ENOMEM;
	}

	err = fman_pcd_ehash_int_buf_get(pcd);
	if (err)
		goto err_free_t;

	t->table_base = dma_alloc_coherent(dev, tablesize, &t->table_dma,
					   GFP_KERNEL);
	if (!t->table_base) {
		err = -ENOMEM;
		goto err_put_buf;
	}
	t->dev = dev;
	t->pcd = pcd;	/* F-148 */
	t->table_size = tablesize;
	t->hash_mask = mask;
	t->key_size = key_size;
	t->hash_shift = hash_shift;
	t->hash_mask_bits = (u8)ii;
	INIT_LIST_HEAD(&t->flows);
	INIT_LIST_HEAD(&t->quarantined_cu);
	INIT_LIST_HEAD(&t->quarantined_flows);
	INIT_LIST_HEAD(&t->quarantined_mc);	/* F-355 */
	t->dev = fman_get_dev(pcd->fman);	/* F-142 */
	/* One block per flow: record at +0, FE context at
	 * +FMAN_EHASH_FLOW_REC_SIZE. Self-aligned 512-byte blocks keep
	 * records 256-byte aligned and pack eight per page.
	 */
	t->rec_pool = dma_pool_create("fman_ehash_rec", t->dev,
				      FMAN_EHASH_FLOW_BLK_SIZE,
				      FMAN_EHASH_FLOW_BLK_SIZE, 0);
	if (!t->rec_pool) {
		dma_free_coherent(t->dev, tablesize, t->table_base,
				  t->table_dma);
		err = -ENOMEM;
		goto err_put_buf;
	}
	/* F-269: 256-byte, 256-aligned cumulative nodes. */
	t->cu_pool = dma_pool_create("fman_ehash_cu", t->dev,
				     FMAN_EHASH_CU_SIZE, FMAN_EHASH_CU_SIZE, 0);
	if (!t->cu_pool) {
		dma_pool_destroy(t->rec_pool);
		dma_free_coherent(t->dev, tablesize, t->table_base,
				  t->table_dma);
		err = -ENOMEM;
		goto err_put_buf;
	}

	tblphys = t->table_dma;
	fman_pcd_ehash_encode_node(t, tblphys, pcd->fe_int_buf_off);

	/* F-263: the node template lives only in t->ad. The walker reads the
	 * node from MURAM (IC.CCBASE); the DDR allocation is the bucket array,
	 * and copying the template here (old F-143) made bucket 0 a wild
	 * record pointer (FMan DMA bus error, A6 churn stall). */

	spin_lock(&pcd->fe_stats_lock);	/* F-312 */
	list_add_tail(&t->node, &pcd->fe_ehash_tables);
	spin_unlock(&pcd->fe_stats_lock);
	dev_info(fman_get_dev(pcd->fman),
		 "fman_pcd: ehash table mask 0x%x keysize %u ii %d size %zu DDR %pad\n",
		 mask, key_size, ii, tablesize, &tblphys);
	return 0;

err_put_buf:
	fman_pcd_ehash_int_buf_put(pcd);
err_free_t:
	kvfree(t->cu);	/* F-269 */
	kvfree(t->bidx);	/* F-264 */
	kfree(t);
	return err;
}

static int fman_pcd_ehash_table_free(struct fman_pcd *pcd,
				     struct fman_pcd_ehash_table *t)
{
	struct fman_pcd_fe_port *fp;
	int err;

	err = fman_pcd_ehash_flow_drain(t);
	if (err)
		return err;
	/* F-312: unpublish from every reader path before any free. */
	spin_lock(&pcd->fe_stats_lock);
	list_del(&t->node);
	list_for_each_entry(fp, &pcd->fe_ports, node) {
		int c;

		if (fp->table_v4 == t)
			fp->table_v4 = NULL;
		for (c = 0; c < FMAN_PCD_FE_MAX_CLASSES; c++)
			if (fp->classes[c].table == t)
				fp->classes[c].table = NULL;
	}
	spin_unlock(&pcd->fe_stats_lock);
	/* Leaves the pages of records F-256 kept allocated. */
	dma_pool_destroy(t->rec_pool);
	dma_pool_destroy(t->cu_pool);	/* F-269 */
	dma_free_coherent(t->dev, t->table_size, t->table_base, t->table_dma);
	kvfree(t->bidx);	/* F-264 */
	kvfree(t->cu);	/* F-269 */
	kfree(t);
	fman_pcd_ehash_int_buf_put(pcd);
	return 0;
}

static int fman_pcd_ehash_drain(struct fman_pcd *pcd)
{
	struct fman_pcd_ehash_table *t, *tmp;

	list_for_each_entry_safe(t, tmp, &pcd->fe_ehash_tables, node) {
		int err = fman_pcd_ehash_table_free(pcd, t);

		if (err)
			return err;
	}
	return 0;
}

static int fman_pcd_ehash_show(struct seq_file *s, void *unused)
{
	struct fman_pcd *pcd = s->private;
	struct fman_pcd_ehash_table *t;

	mutex_lock(&pcd->fe_lock);
	seq_printf(s,
		   "int_buf refcount=%d off=0x%05lx raw_size=%zu pool=%d global=%d\n",
		   pcd->fe_int_buf_refcount, pcd->fe_int_buf_off,
		   pcd->fe_int_buf_raw_size, FMAN_EHASH_INT_BUF_POOL_SIZE,
		   FMAN_EHASH_GLOBAL_MEM_SIZE);
	fman_pcd_pcp_map_show_locked(s, pcd);	/* F-354 */
	if (list_empty(&pcd->fe_ehash_tables)) {
		seq_puts(s, "no ehash tables\n");
	} else {
		list_for_each_entry(t, &pcd->fe_ehash_tables, node) {
			dma_addr_t p = t->table_dma;

			seq_printf(s,
				   "table mask=0x%04x keysize=%u ii=%u size=%zu DDR=%pad\n",
				   t->hash_mask, t->key_size,
				   t->hash_mask_bits, t->table_size, &p);
			seq_printf(s, "  node %08x %08x %08x %08x\n",
				   t->ad[0], t->ad[1], t->ad[2], t->ad[3]);
		}
	}
	mutex_unlock(&pcd->fe_lock);
	return 0;
}

static int fman_pcd_ehash_open(struct inode *inode, struct file *file)
{
	return single_open(file, fman_pcd_ehash_show, inode->i_private);
}

static ssize_t fman_pcd_ehash_write(struct file *file, const char __user *ubuf,
				    size_t count, loff_t *ppos)
{
	struct seq_file *s = file->private_data;
	struct fman_pcd *pcd = s->private;
	unsigned int mask, key_size, hash_shift;
	char buf[48];
	int err;

	if (count == 0 || count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';

	mutex_lock(&pcd->fe_lock);
	if (fman_pcd_fe_debug_mutation_blocked_locked(pcd)) {
		mutex_unlock(&pcd->fe_lock);
		return -ESHUTDOWN;
	}
	if (pcd->fe_obs_armed) {
		pr_warn_ratelimited("fman_pcd: debugfs FE mutation refused; observer active\n");
		mutex_unlock(&pcd->fe_lock);
		return -EBUSY;
	}
	if (sscanf(buf, "set %x %u %u", &mask, &key_size, &hash_shift) == 3)
		err = fman_pcd_ehash_table_set(pcd, mask, (u8)key_size,
					       (u8)hash_shift);
	else if (!strncmp(buf, "clear", 5)) {
		/* F-287: port/chain users are not serialized by fe_lock. */
		err = -EOPNOTSUPP;
	} else {
		err = -EINVAL;
	}
	mutex_unlock(&pcd->fe_lock);

	return err ? err : count;
}

static const struct file_operations fman_pcd_ehash_fops = {
	.owner		= THIS_MODULE,
	.open		= fman_pcd_ehash_open,
	.read		= seq_read,
	.write		= fman_pcd_ehash_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};

/*
 * ---------------------------------------------------------------------------
 * FE-VM core, increment 3 - arch/fman-fe-ehash.md section 5: the per-flow
 * insertion that links a classified 5-tuple to its ENQ Flow-Entry.  This is
 * the SDK get_indexed_hash_bucket() CRC64 bucket indexer + ExternalHashTableAddKey()
 * head-insert, transcribed from the lf-5.4 LSDK (Pcd/fm_ehash.c) - the only
 * source where both functions are real (lf-6.6.y stubs the indexer; lf-6.12
 * carries the indexer but stubs the FE-context builder).
 *
 * For each inserted flow:
 *   - CRC64 the key, byte-shift + mask to a bucket index (get_indexed_hash_bucket);
 *   - allocate a 256-byte DDR flow record (en_ehash_entry, EN_EHASH_ENTRY_ALIGN
 *     256) and write the en_ehash_entry header (flags, next_entry chain pointer
 *     to the previous bucket head), the key, and the next-FE pointer (the ENQ
 *     FE MURAM offset built in increment 2);
 *   - head-insert into the collision chain: bucket->h = swab64(phys(record)).
 *
 * Buckets and records live in DDR by design (section 6 anti-pattern: never let
 * the flow store fall to MURAM - that is the 327x-ENOMEM wall).  gen_pool
 * "used" is therefore UNCHANGED by this increment; the reversibility signal is
 * (a) every DDR record freed, (b) every bucket head restored to its exact
 * pre-insert value.  Forward (add) and inverse (drain) ship together; drain is
 * LIFO so the collision chain unwinds in reverse insert order, restoring each
 * bucket head byte-exactly (section 8.6 reversibility contract).
 *
 * Ships DORMANT: it writes DDR flow records and links bucket heads, but
 * nothing dispatches into the store until the AC_CC root-AD FE_ENTER (built in
 * increment 2) is wired to a live KeyGen->AC_CC scheme on a port AND a real
 * key/FQID is programmed.  While dormant the records are inert DDR.
 *
 * SECTION 8.6 ITEM 6 CAVEATS (must be confirmed against a 210.10.1 hardware
 * dump before ANY frame is dispatched - none affect dormant reversibility):
 *   - the CRC64 below is transcribed verbatim from the genuine NXP crc64.h
 *     (reflected poly 0xC96C5795D7870F42); the (6 - shift) byte-select + mask
 *     follow the SDK get_indexed_hash_bucket idiom but need a HW-dump confirm;
 *   - the en_ehash_entry header field offsets and the next-FE pointer
 *     placement after the key;
 *   - DONE (this patch, 0130): DDR records/buckets use dma_alloc_coherent
 *     (the XX_MallocSmart equivalent) so the FE VM reads true bus addresses;
 *     a dma_pool would avoid per-record page rounding (future optimization).
 * ---------------------------------------------------------------------------
 */
#define FMAN_EHASH_FLOW_REC_SIZE	320	/* MAX_EN_EHASH_ENTRY_SIZE */	/* F-176: 320B = MAX_EN_EHASH_EXT_ENTRY_SIZE, room for stats */
#define FMAN_EHASH_FLOW_KEY_OFF		8	/* en_ehash_entry.key[0] */
#define FMAN_EHASH_FLOW_KEY_MAX		56	/* fits rec - header - fe ptr */
#define FMAN_EHASH_CRC64_POLY		0xC96C5795D7870F42ULL	/* ECMA-182, reflected */

/* F-343 (W1-6c): NAT-T inbound 0x06 + 0x17 + 0x03 FE record layouts. */
#define FMAN_EHASH_OPC_ENQUEUE_ONLY	0x03
#define FMAN_EHASH_OPC_PREEMPT_IPSEC	0x06
#define FMAN_EHASH_OPC_STRIP_L2_HDR	0x17
#define FMAN_EHASH_IPSEC_VALIDATE_SPI	0x01
#define FMAN_EHASH_NATT_MAX_SPI		16

struct fman_ehash_ipsec_spi {
	__be32 spi;
	__be32 fqid;
} __packed;

struct fman_ehash_ipsec_preempt_op {
	u8 op_flags;
	u8 unused;
	__be16 natt_arr_mask;
	__be16 pppoe_session_id;
	u16 pad;
	struct fman_ehash_ipsec_spi spi_param[FMAN_EHASH_NATT_MAX_SPI];
} __packed;

struct fman_ehash_strip_l2_hdrs {
	__be16 vlan_id[2];
	__be32 word;
} __packed;

struct fman_pcd_ehash_flow {
	struct list_head node;
	struct hlist_node bnode;	/* F-264: link in t->bidx[index] */
	void *record;			/* DDR flow record (t->rec_pool block) */
	dma_addr_t record_dma;		/* bus address of record (bucket head holds it) */
	void *ctx;			/* F-175: 16B FE context, record + REC_SIZE */
	dma_addr_t ctx_dma;		/* F-175: bus address of ctx (stored in record) */
	u64 *bucket_h;			/* the bucket head u64 it links into */
	u16 index;			/* bucket index (for the show node) */
	u8 key_size;
	u8 owner;			/* F-280: FMAN_PCD_FE_OWNER_* */
	u64 owner_token;		/* F-286: software owner identity */
	bool dscp_pcp;			/* F-354: record has INSERT_VLAN bit 30 */
	struct fman_pcd_mc_chain *mc;	/* F-355: multicast root's chain */
};

/* F-355 (W3-5): a multicast root's member chain, one rec_pool block each.
 * Owned by its root flow; freed only after the SYNC that retires it. */
struct fman_pcd_mc_chain {
	struct dma_pool *pool;
	struct list_head qnode;	/* t->quarantined_mc after a failed SYNC */
	unsigned int n;
	u8 *rec[FMAN_PCD_MC_MAX_MEMBERS];
	dma_addr_t dma[FMAN_PCD_MC_MAX_MEMBERS];
};

static void fman_pcd_mc_chain_release(struct fman_pcd_mc_chain *c)
{
	unsigned int i;

	if (!c)
		return;
	for (i = 0; i < c->n; i++)
		dma_pool_free(c->pool, c->rec[i], c->dma[i]);
	kfree(c);
}

/* After a completed SYNC: no lookup can still walk a quarantined chain. */
static void fman_pcd_mc_quarantine_free(struct fman_pcd_ehash_table *t)
{
	struct fman_pcd_mc_chain *c, *tmp;

	list_for_each_entry_safe(c, tmp, &t->quarantined_mc, qnode) {
		list_del(&c->qnode);
		fman_pcd_mc_chain_release(c);
	}
}

static inline int fman_pcd_hexval(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

/*
 * Reflected (LSB-first) CRC64, transcribed from the genuine NXP crc64.h
 * (CRC64_ECMA_182): reflected poly 0xC96C5795D7870F42, seed ~0ULL
 * (CRC64_DEFAULT_INITVAL).  Provably identical to crc64.h's table-driven
 * crc64_compute() - the reflected poly regenerates the genuine 256-entry
 * table and matches crc64_compute byte-for-byte over all keys (verified).
 */
/* F-314: byte-wise table form (NXP crc64.h), generated from FMAN_EHASH_CRC64_POLY. */
static const u64 fman_pcd_crc64_tab[256] = {
	0x0000000000000000ULL, 0xb32e4cbe03a75f6fULL, 0xf4843657a840a05bULL, 0x47aa7ae9abe7ff34ULL,
	0x7bd0c384ff8f5e33ULL, 0xc8fe8f3afc28015cULL, 0x8f54f5d357cffe68ULL, 0x3c7ab96d5468a107ULL,
	0xf7a18709ff1ebc66ULL, 0x448fcbb7fcb9e309ULL, 0x0325b15e575e1c3dULL, 0xb00bfde054f94352ULL,
	0x8c71448d0091e255ULL, 0x3f5f08330336bd3aULL, 0x78f572daa8d1420eULL, 0xcbdb3e64ab761d61ULL,
	0x7d9ba13851336649ULL, 0xceb5ed8652943926ULL, 0x891f976ff973c612ULL, 0x3a31dbd1fad4997dULL,
	0x064b62bcaebc387aULL, 0xb5652e02ad1b6715ULL, 0xf2cf54eb06fc9821ULL, 0x41e11855055bc74eULL,
	0x8a3a2631ae2dda2fULL, 0x39146a8fad8a8540ULL, 0x7ebe1066066d7a74ULL, 0xcd905cd805ca251bULL,
	0xf1eae5b551a2841cULL, 0x42c4a90b5205db73ULL, 0x056ed3e2f9e22447ULL, 0xb6409f5cfa457b28ULL,
	0xfb374270a266cc92ULL, 0x48190ecea1c193fdULL, 0x0fb374270a266cc9ULL, 0xbc9d3899098133a6ULL,
	0x80e781f45de992a1ULL, 0x33c9cd4a5e4ecdceULL, 0x7463b7a3f5a932faULL, 0xc74dfb1df60e6d95ULL,
	0x0c96c5795d7870f4ULL, 0xbfb889c75edf2f9bULL, 0xf812f32ef538d0afULL, 0x4b3cbf90f69f8fc0ULL,
	0x774606fda2f72ec7ULL, 0xc4684a43a15071a8ULL, 0x83c230aa0ab78e9cULL, 0x30ec7c140910d1f3ULL,
	0x86ace348f355aadbULL, 0x3582aff6f0f2f5b4ULL, 0x7228d51f5b150a80ULL, 0xc10699a158b255efULL,
	0xfd7c20cc0cdaf4e8ULL, 0x4e526c720f7dab87ULL, 0x09f8169ba49a54b3ULL, 0xbad65a25a73d0bdcULL,
	0x710d64410c4b16bdULL, 0xc22328ff0fec49d2ULL, 0x85895216a40bb6e6ULL, 0x36a71ea8a7ace989ULL,
	0x0adda7c5f3c4488eULL, 0xb9f3eb7bf06317e1ULL, 0xfe5991925b84e8d5ULL, 0x4d77dd2c5823b7baULL,
	0x64b62bcaebc387a1ULL, 0xd7986774e864d8ceULL, 0x90321d9d438327faULL, 0x231c512340247895ULL,
	0x1f66e84e144cd992ULL, 0xac48a4f017eb86fdULL, 0xebe2de19bc0c79c9ULL, 0x58cc92a7bfab26a6ULL,
	0x9317acc314dd3bc7ULL, 0x2039e07d177a64a8ULL, 0x67939a94bc9d9b9cULL, 0xd4bdd62abf3ac4f3ULL,
	0xe8c76f47eb5265f4ULL, 0x5be923f9e8f53a9bULL, 0x1c4359104312c5afULL, 0xaf6d15ae40b59ac0ULL,
	0x192d8af2baf0e1e8ULL, 0xaa03c64cb957be87ULL, 0xeda9bca512b041b3ULL, 0x5e87f01b11171edcULL,
	0x62fd4976457fbfdbULL, 0xd1d305c846d8e0b4ULL, 0x96797f21ed3f1f80ULL, 0x2557339fee9840efULL,
	0xee8c0dfb45ee5d8eULL, 0x5da24145464902e1ULL, 0x1a083bacedaefdd5ULL, 0xa9267712ee09a2baULL,
	0x955cce7fba6103bdULL, 0x267282c1b9c65cd2ULL, 0x61d8f8281221a3e6ULL, 0xd2f6b4961186fc89ULL,
	0x9f8169ba49a54b33ULL, 0x2caf25044a02145cULL, 0x6b055fede1e5eb68ULL, 0xd82b1353e242b407ULL,
	0xe451aa3eb62a1500ULL, 0x577fe680b58d4a6fULL, 0x10d59c691e6ab55bULL, 0xa3fbd0d71dcdea34ULL,
	0x6820eeb3b6bbf755ULL, 0xdb0ea20db51ca83aULL, 0x9ca4d8e41efb570eULL, 0x2f8a945a1d5c0861ULL,
	0x13f02d374934a966ULL, 0xa0de61894a93f609ULL, 0xe7741b60e174093dULL, 0x545a57dee2d35652ULL,
	0xe21ac88218962d7aULL, 0x5134843c1b317215ULL, 0x169efed5b0d68d21ULL, 0xa5b0b26bb371d24eULL,
	0x99ca0b06e7197349ULL, 0x2ae447b8e4be2c26ULL, 0x6d4e3d514f59d312ULL, 0xde6071ef4cfe8c7dULL,
	0x15bb4f8be788911cULL, 0xa6950335e42fce73ULL, 0xe13f79dc4fc83147ULL, 0x521135624c6f6e28ULL,
	0x6e6b8c0f1807cf2fULL, 0xdd45c0b11ba09040ULL, 0x9aefba58b0476f74ULL, 0x29c1f6e6b3e0301bULL,
	0xc96c5795d7870f42ULL, 0x7a421b2bd420502dULL, 0x3de861c27fc7af19ULL, 0x8ec62d7c7c60f076ULL,
	0xb2bc941128085171ULL, 0x0192d8af2baf0e1eULL, 0x4638a2468048f12aULL, 0xf516eef883efae45ULL,
	0x3ecdd09c2899b324ULL, 0x8de39c222b3eec4bULL, 0xca49e6cb80d9137fULL, 0x7967aa75837e4c10ULL,
	0x451d1318d716ed17ULL, 0xf6335fa6d4b1b278ULL, 0xb199254f7f564d4cULL, 0x02b769f17cf11223ULL,
	0xb4f7f6ad86b4690bULL, 0x07d9ba1385133664ULL, 0x4073c0fa2ef4c950ULL, 0xf35d8c442d53963fULL,
	0xcf273529793b3738ULL, 0x7c0979977a9c6857ULL, 0x3ba3037ed17b9763ULL, 0x888d4fc0d2dcc80cULL,
	0x435671a479aad56dULL, 0xf0783d1a7a0d8a02ULL, 0xb7d247f3d1ea7536ULL, 0x04fc0b4dd24d2a59ULL,
	0x3886b22086258b5eULL, 0x8ba8fe9e8582d431ULL, 0xcc0284772e652b05ULL, 0x7f2cc8c92dc2746aULL,
	0x325b15e575e1c3d0ULL, 0x8175595b76469cbfULL, 0xc6df23b2dda1638bULL, 0x75f16f0cde063ce4ULL,
	0x498bd6618a6e9de3ULL, 0xfaa59adf89c9c28cULL, 0xbd0fe036222e3db8ULL, 0x0e21ac88218962d7ULL,
	0xc5fa92ec8aff7fb6ULL, 0x76d4de52895820d9ULL, 0x317ea4bb22bfdfedULL, 0x8250e80521188082ULL,
	0xbe2a516875702185ULL, 0x0d041dd676d77eeaULL, 0x4aae673fdd3081deULL, 0xf9802b81de97deb1ULL,
	0x4fc0b4dd24d2a599ULL, 0xfceef8632775faf6ULL, 0xbb44828a8c9205c2ULL, 0x086ace348f355aadULL,
	0x34107759db5dfbaaULL, 0x873e3be7d8faa4c5ULL, 0xc094410e731d5bf1ULL, 0x73ba0db070ba049eULL,
	0xb86133d4dbcc19ffULL, 0x0b4f7f6ad86b4690ULL, 0x4ce50583738cb9a4ULL, 0xffcb493d702be6cbULL,
	0xc3b1f050244347ccULL, 0x709fbcee27e418a3ULL, 0x3735c6078c03e797ULL, 0x841b8ab98fa4b8f8ULL,
	0xadda7c5f3c4488e3ULL, 0x1ef430e13fe3d78cULL, 0x595e4a08940428b8ULL, 0xea7006b697a377d7ULL,
	0xd60abfdbc3cbd6d0ULL, 0x6524f365c06c89bfULL, 0x228e898c6b8b768bULL, 0x91a0c532682c29e4ULL,
	0x5a7bfb56c35a3485ULL, 0xe955b7e8c0fd6beaULL, 0xaeffcd016b1a94deULL, 0x1dd181bf68bdcbb1ULL,
	0x21ab38d23cd56ab6ULL, 0x9285746c3f7235d9ULL, 0xd52f0e859495caedULL, 0x6601423b97329582ULL,
	0xd041dd676d77eeaaULL, 0x636f91d96ed0b1c5ULL, 0x24c5eb30c5374ef1ULL, 0x97eba78ec690119eULL,
	0xab911ee392f8b099ULL, 0x18bf525d915feff6ULL, 0x5f1528b43ab810c2ULL, 0xec3b640a391f4fadULL,
	0x27e05a6e926952ccULL, 0x94ce16d091ce0da3ULL, 0xd3646c393a29f297ULL, 0x604a2087398eadf8ULL,
	0x5c3099ea6de60cffULL, 0xef1ed5546e415390ULL, 0xa8b4afbdc5a6aca4ULL, 0x1b9ae303c601f3cbULL,
	0x56ed3e2f9e224471ULL, 0xe5c372919d851b1eULL, 0xa26908783662e42aULL, 0x114744c635c5bb45ULL,
	0x2d3dfdab61ad1a42ULL, 0x9e13b115620a452dULL, 0xd9b9cbfcc9edba19ULL, 0x6a978742ca4ae576ULL,
	0xa14cb926613cf817ULL, 0x1262f598629ba778ULL, 0x55c88f71c97c584cULL, 0xe6e6c3cfcadb0723ULL,
	0xda9c7aa29eb3a624ULL, 0x69b2361c9d14f94bULL, 0x2e184cf536f3067fULL, 0x9d36004b35545910ULL,
	0x2b769f17cf112238ULL, 0x9858d3a9ccb67d57ULL, 0xdff2a94067518263ULL, 0x6cdce5fe64f6dd0cULL,
	0x50a65c93309e7c0bULL, 0xe388102d33392364ULL, 0xa4226ac498dedc50ULL, 0x170c267a9b79833fULL,
	0xdcd7181e300f9e5eULL, 0x6ff954a033a8c131ULL, 0x28532e49984f3e05ULL, 0x9b7d62f79be8616aULL,
	0xa707db9acf80c06dULL, 0x14299724cc279f02ULL, 0x5383edcd67c06036ULL, 0xe0ada17364673f59ULL,
};

static u64 fman_pcd_crc64(const u8 *p, size_t len)
{
	u64 crc = ~0ULL;
	size_t i;

	for (i = 0; i < len; i++)
		crc = fman_pcd_crc64_tab[(crc ^ p[i]) & 0xff] ^ (crc >> 8);
	return crc;
}

/* lf-5.4 get_indexed_hash_bucket(): byte-granular right shift, then mask. */
static u16 fman_pcd_ehash_bucket_from_crc(u64 crc, u8 hash_shift, u32 mask)
{
	crc >>= ((6 - (hash_shift & 0x7)) << 3);
	return (u16)crc & (u16)mask;
}

static u16 fman_pcd_ehash_bucket_index(const u8 *key, u8 key_size,
				       u8 hash_shift, u32 mask)
{
	return fman_pcd_ehash_bucket_from_crc(fman_pcd_crc64(key, key_size),
					      hash_shift, mask);
}

static struct fman_pcd_ehash_table *
fman_pcd_ehash_table_by_index(struct fman_pcd *pcd, unsigned int idx)
{
	struct fman_pcd_ehash_table *t;
	unsigned int i = 0;

	list_for_each_entry(t, &pcd->fe_ehash_tables, node)
		if (i++ == idx)
			return t;
	return NULL;
}

/* F-220(table-for-port): resolve the routed-IPv4 table instance owned by
 * @hw_port_id. Falls back to the global template table (index 0) when the
 * port has no per-port table yet (debugfs/diagnostic and transition-safe).
 */
static struct fman_pcd_ehash_table *
fman_pcd_ehash_table_for_port(struct fman_pcd *pcd, u8 hw_port_id)
{
	struct fman_pcd_fe_port *fp = fman_pcd_fe_port_find(pcd, hw_port_id);

	/* F-321: strict per-port ownership; never fall back to template table 0. */
	if (fp && fp->table_v4)
		return fp->table_v4;
	return NULL;
}

/* F-323: map routed L4 protocol byte (key[41]) to dedicated parser HXS slot. */
static u8 fman_pcd_fe_hxs_for_l4_proto(u8 l4_proto)
{
	if (l4_proto == 17)
		return 11;	/* UDP HXS */
	if (l4_proto == 50 || l4_proto == 51)
		return 12;	/* IPsec ESP/AH HXS */
	return 0;
}

/* F-323: true if port's primary routed table has a live flow diverted by @hxs. */
static bool fman_pcd_fe_primary_has_hxs_conflict(struct fman_pcd_fe_port *fp,
						 u8 hxs_slot)
{
	struct fman_pcd_ehash_flow *f;
	struct fman_pcd_ehash_table *t = fp ? fp->table_v4 : NULL;

	if (!t || (hxs_slot != 11 && hxs_slot != 12))
		return false;
	list_for_each_entry(f, &t->flows, node) {
		const u8 *k;

		if (f->key_size != FMAN_PCD_FE_ROUTED_KEY_SIZE)
			continue;
		k = (const u8 *)f->record + FMAN_EHASH_FLOW_KEY_OFF;
		if (fman_pcd_fe_hxs_for_l4_proto(k[41]) == hxs_slot)
			return true;
	}
	return false;
}

/* F-323: strict per-port table lookup for primary (0) or G4 class (1..MAX). */
static struct fman_pcd_ehash_table *
fman_pcd_ehash_table_for_port_class(struct fman_pcd *pcd, u8 hw_port_id,
				    u8 class_idx)
{
	struct fman_pcd_fe_port *fp = fman_pcd_fe_port_find(pcd, hw_port_id);

	if (!fp)
		return NULL;
	if (class_idx == 0)
		return fp->table_v4;
	if (class_idx > FMAN_PCD_FE_MAX_CLASSES)
		return NULL;
	if (!fp->classes[class_idx - 1].active)
		return NULL;
	return fp->classes[class_idx - 1].table;
}

/*
 * Insert one flow: CRC64 the key to a bucket, allocate a DDR flow record, link
 * it into the collision chain head-first.  Mirrors the simple (non-cumulative)
 * ExternalHashTableAddKey() path.  On any shortfall nothing is committed.
 * Caller holds pcd->fe_lock.
 */
/* F-357-HELPERS-BEGIN */
/* F-357 (X2): vendor create_natpt_hm() record, emitted on its own so no
 * other branch changes. Each check fails closed: the handler loses the
 * frame on a wrong template length (nat64.md), and nothing else may share
 * the record. */
#define FMAN_PCD_NATPT_OPC_STATS	0x04
#define FMAN_PCD_NATPT_OPC_STRIP_ETH	0x11
#define FMAN_PCD_NATPT_OPC_4TO6		0x51
#define FMAN_PCD_NATPT_OPC_6TO4		0x52
#define FMAN_PCD_NATPT_OPC_INSERT_L2	0x41
#define FMAN_PCD_NATPT_OPC_ENQUEUE	0x01

static int fman_pcd_natpt_check(const struct fman_pcd_vlan_params *v,
				u16 eth_type)
{
	bool v6out = v->natpt_dir == FMAN_PCD_NATPT_4TO6;
	u8 len = v6out ? 40 : 20;
	u32 w = v->natpt_word;
	const u8 *h = v->natpt_tmpl;

	if (v->natpt_dir != FMAN_PCD_NATPT_4TO6 &&
	    v->natpt_dir != FMAN_PCD_NATPT_6TO4)
		return -EINVAL;
	if (eth_type != (v6out ? 0x86dd : 0x0800) || v->natpt_tmpl_len != len)
		return -EINVAL;
	if ((w & ~FMAN_PCD_NATPT_WORD_MASK) || ((w >> 16) & 0xff) != len ||
	    !(w & FMAN_PCD_NATPT_WORD_TTL))
		return -EINVAL;
	if (v6out && ((w & FMAN_PCD_NATPT_WORD_TPL_ID) || (w & 0xffff) ||
		      (h[0] >> 4) != 6))
		return -EINVAL;
	/* The microcode adds protocol, length and checksum to the template's
	 * sum: those fields must be zero. */
	if (!v6out && (h[0] != 0x45 || h[2] || h[3] || h[9] || h[10] || h[11]))
		return -EINVAL;
	if (v->flags || v->egress_mtu || v->dscp_fq_map || v->sec_police ||
	    v->dscp_pcp_map || v->push_tpid2)
		return -EINVAL;
	return 0;
}

/* Returns the ENQUEUE parameter offset. */
static size_t fman_pcd_ehash_emit_natpt(u8 *r, size_t opc_off, size_t param_off,
					u32 stats_off,
					const struct fman_pcd_vlan_params *v,
					const u8 *l2_dst, const u8 *l2_src,
					u16 eth_type)
{
	size_t p = param_off;

	r[opc_off + 0] = FMAN_PCD_NATPT_OPC_STATS;
	*(__be32 *)(r + p) = cpu_to_be32(stats_off & 0x00ffffff);
	p += 4;
	r[opc_off + 1] = FMAN_PCD_NATPT_OPC_STRIP_ETH;
	r[opc_off + 2] = v->natpt_dir == FMAN_PCD_NATPT_4TO6 ?
			 FMAN_PCD_NATPT_OPC_4TO6 : FMAN_PCD_NATPT_OPC_6TO4;
	*(__be32 *)(r + p) = cpu_to_be32(v->natpt_word);
	memcpy(r + p + 4, v->natpt_tmpl, v->natpt_tmpl_len);
	p += 4 + ALIGN(v->natpt_tmpl_len, sizeof(u32));
	r[opc_off + 3] = FMAN_PCD_NATPT_OPC_INSERT_L2;
	r[opc_off + 4] = FMAN_PCD_NATPT_OPC_ENQUEUE;
	*(__be32 *)(r + p) = cpu_to_be32(0x4000000e);
	memcpy(r + p + 4, l2_dst, 6);
	memcpy(r + p + 10, l2_src, 6);
	*(__be16 *)(r + p + 16) = cpu_to_be16(eth_type);
	return p + 20;
}
/* F-357-HELPERS-END */

/* F-189(add-key-stats-param): stats flag requests the 320B extended
 * entry view (packet_count/packet_bytes/timestamp writeback at +256).
 * Production callers pass false -- stats are an investigative-only
 * instrument (EHASH-DUAL-FIX Phase 1.1), never on the genl path.
 */
static int fman_pcd_ehash_add_key(struct fman_pcd_ehash_table *t,
				  const u8 *key, u8 key_size,
				  u32 enq_off, u32 fqid, bool stats,
				  const u8 *l2_dst, const u8 *l2_src,
				  u16 eth_type,
				  const struct fman_pcd_nat_params *nat,
				  const struct fman_pcd_vlan_params *vlan,
				  u8 owner, u64 owner_token);
/* F-287: shared owner check, also used by the debugfs flow handler. */
static bool fman_pcd_ehash_foreign(struct fman_pcd_ehash_table *t,
				   const u8 *key, u8 key_size, u32 owner);

/* F-230: debugfs fe_flow add path never performs NAT; T-M6-8d adds an
 * optional vlan param so the debug harness can de-risk the revived
 * inline-opcode VLAN path independently of ask.ko. */
static int fman_pcd_ehash_add_key_natwrap_dbgfs(
				  struct fman_pcd_ehash_table *t,
				  const u8 *key, u8 key_size,
				  u32 enq_off, u32 fqid, bool stats,
				  const u8 *l2_dst, const u8 *l2_src,
				  u16 eth_type,
				  const struct fman_pcd_vlan_params *vlan)
{
	return fman_pcd_ehash_add_key(t, key, key_size, enq_off, fqid, stats,
				      l2_dst, l2_src, eth_type, NULL, vlan,
				      FMAN_PCD_FE_OWNER_DEBUGFS, 0);
}
/* F-219 (A6-LOSS, 2026-10-06): forward decl so fman_pcd_ehash_add_key()
 * below can evict a stale same-key record before inserting a new one.
 * See the F-219 comment at its call site for the defect this closes.
 */
static int fman_pcd_ehash_del_key(struct fman_pcd_ehash_table *t,
				  const u8 *key, u8 key_size);


/* F-262: the IP fragmentation buffer pool named by ENQUEUE_PKT's bpid
 * (vendor cdx_create_fragment_bufpool(): a dedicated BMan pool the
 * microcode takes fragment header buffers from; the TX port releases them
 * back). Created on the first record that needs an MTU check and kept for
 * the life of the system: hardware may hold its buffers at any time, so it
 * is never drained or freed. Returns the BPID or a negative errno. */
#define FMAN_FRAG_BUF_SIZE	2048
#define FMAN_FRAG_BUF_COUNT	2048

static int fman_pcd_frag_pool_bpid(struct fman_pcd *pcd)
{
	static DEFINE_MUTEX(frag_lock);
	static struct bman_pool *frag_pool;
	struct device *dev = fman_get_dev(pcd->fman);
	struct bm_buffer bmb[8];
	int i, j, n = 0, seeded = 0, err = 0;

	mutex_lock(&frag_lock);
	if (frag_pool)
		goto out;
	frag_pool = bman_new_pool();
	if (!frag_pool) {
		err = -ENODEV;
		goto out;
	}
	for (i = 0; !err &&
	     i < FMAN_FRAG_BUF_COUNT * FMAN_FRAG_BUF_SIZE / PAGE_SIZE; i++) {
		struct page *p = alloc_page(GFP_KERNEL);
		dma_addr_t a;

		if (!p) {
			err = -ENOMEM;
			break;
		}
		a = dma_map_page(dev, p, 0, PAGE_SIZE, DMA_BIDIRECTIONAL);
		if (dma_mapping_error(dev, a)) {
			__free_page(p);
			err = -ENOMEM;
			break;
		}
		for (j = 0; !err && j < PAGE_SIZE / FMAN_FRAG_BUF_SIZE; j++) {
			bm_buffer_set64(&bmb[n++], a + j * FMAN_FRAG_BUF_SIZE);
			if (n == ARRAY_SIZE(bmb)) {
				err = bman_release(frag_pool, bmb, n);
				seeded += err ? 0 : n;
				n = 0;
			}
		}
	}
	if (!err && n) {
		err = bman_release(frag_pool, bmb, n);
		seeded += err ? 0 : n;
	}
	if (!seeded) {
		/* Nothing reached hardware: safe to give the BPID back. */
		bman_free_pool(frag_pool);
		frag_pool = NULL;
		err = err ? err : -ENOMEM;
		goto out;
	}
	if (err)
		pr_warn("fman_pcd: F-262 frag pool short: %d of %d buffers (%d)\n",
			seeded, FMAN_FRAG_BUF_COUNT, err);
	err = 0;
	pr_info("fman_pcd: F-262 frag pool bpid %d, %d x %d B, frag info @MURAM 0x%lx\n",
		bman_get_bpid(frag_pool), seeded, FMAN_FRAG_BUF_SIZE,
		pcd->fe_frag_off);
out:
	if (!err)
		err = bman_get_bpid(frag_pool);
	mutex_unlock(&frag_lock);
	return err;
}

/*
 * F-269: microcode 210.10.1 follows a collision link only through a
 * cumulative node (byte 0 bit 7, vendor en_cumulative_entry). A regular
 * record either matches or misses, so a record chained behind another one
 * is never reached. A bucket holding one flow points at its record; a bucket
 * holding more points at a chain of cumulative nodes:
 *
 *   +0 flags (0x80 node, 0x40 invalid, 0x20 next)  +1 keys n  +2 stride
 *   +3 13 + n * stride (pointer offset)  +4 next node, big-endian
 *   +12 n keys at stride, one zero byte, n big-endian record pointers
 *
 * Nodes are never edited in place. Every insert and delete rebuilds the
 * bucket from t->bidx, switches the head with one 64-bit store, and frees
 * the old nodes only after a SYNC.
 */
static u8 fman_pcd_ehash_cu_stride(u8 key_size)
{
	if (key_size <= 2)
		return key_size;
	if (key_size <= 4)
		return 4;
	return (key_size + 7) & 0x38;
}

static void fman_pcd_ehash_cu_free(struct fman_pcd_ehash_table *t,
				   struct fman_pcd_ehash_cu *cu)
{
	unsigned int i;

	if (!cu)
		return;
	for (i = 0; i < cu->n; i++)
		dma_pool_free(t->cu_pool, cu->node[i].va, cu->node[i].dma);
	kfree(cu);
}

/*
 * Rebuild bucket @index from t->bidx, leaving out @skip, and switch its
 * head. On success *@old holds the replaced nodes (or NULL); the caller
 * frees them after a SYNC. On -ENOMEM nothing has changed.
 */
static int fman_pcd_ehash_bucket_publish(struct fman_pcd_ehash_table *t,
					 u16 index,
					 const struct fman_pcd_ehash_flow *skip,
					 struct fman_pcd_ehash_cu **old)
{
	u64 *head = (u64 *)((u8 *)t->table_base +
			    (size_t)index * FMAN_EHASH_BUCKET_SIZE);
	u8 stride = fman_pcd_ehash_cu_stride(t->key_size);
	unsigned int per = (FMAN_EHASH_CU_SIZE - FMAN_EHASH_CU_KEYS_OFF - 1) /
			   (stride + FMAN_EHASH_CU_PTR_SIZE);
	struct fman_pcd_ehash_flow *f, *only = NULL;
	struct fman_pcd_ehash_cu *cu = NULL;
	unsigned int n = 0, nodes, i, k;
	u64 h = 0;

	hlist_for_each_entry(f, &t->bidx[index], bnode) {
		if (f == skip)
			continue;
		only = f;
		n++;
	}

	if (n == 1) {
		h = swab64((u64)only->record_dma);
	} else if (n > 1) {
		nodes = DIV_ROUND_UP(n, per);
		cu = kzalloc(struct_size(cu, node, nodes), GFP_KERNEL);
		if (!cu)
			return -ENOMEM;
		INIT_LIST_HEAD(&cu->quarantine_node);
		for (i = 0; i < nodes; i++) {
			cu->node[i].va = dma_pool_zalloc(t->cu_pool, GFP_KERNEL,
							 &cu->node[i].dma);
			if (!cu->node[i].va) {
				fman_pcd_ehash_cu_free(t, cu);
				return -ENOMEM;
			}
			cu->n = i + 1;
		}

		i = 0;
		k = 0;
		hlist_for_each_entry(f, &t->bidx[index], bnode) {
			unsigned int m;
			u8 *node;

			if (f == skip)
				continue;
			m = min(per, n - i * per);
			node = cu->node[i].va;
			if (k == 0) {
				node[0] = FMAN_EHASH_CU_NODE;
				node[1] = m;
				node[2] = stride;
				node[3] = FMAN_EHASH_CU_KEYS_OFF + 1 + m * stride;
				if (i + 1 < nodes) {
					node[0] |= FMAN_EHASH_CU_NEXT;
					put_unaligned_be64((u64)cu->node[i + 1].dma,
							   node + 4);
				}
			}
			memcpy(node + FMAN_EHASH_CU_KEYS_OFF + k * stride,
			       (u8 *)f->record + FMAN_EHASH_FLOW_KEY_OFF,
			       t->key_size);
			put_unaligned_be64((u64)f->record_dma,
					   node + node[3] + k * FMAN_EHASH_CU_PTR_SIZE);
			if (++k == m) {
				k = 0;
				i++;
			}
		}
		h = swab64((u64)cu->node[0].dma);
	}

	/* F-173: the record and node writes are visible before the head
	 * that exposes them to the FMan walker. */
	wmb();
	WRITE_ONCE(*head, h);
	*old = t->cu[index];
	t->cu[index] = cu;
	return 0;
}

/*
 * F-254 SYNC (RM S5.12.14.1): FMFP_EXTC[INV0] waits out lookups that may
 * still hold a pointer the CPU just unlinked. -ETIMEDOUT (F-256) means a
 * stuck task may still reference it: the caller keeps it.
 *
 * F-271 (R7 step 1): a timed-out SYNC is re-armed up to FMAN_EHASH_SYNC_TRIES
 * times before the FMan is declared wedged. Counters (called under fe_lock)
 * are read-only module parameters: ehash_sync_timeouts (attempts that timed
 * out), ehash_sync_recovered (SYNCs that succeeded on a retry),
 * ehash_sync_wedged (SYNCs that exhausted every attempt).
 */
#define FMAN_EHASH_SYNC_TRIES 3
static unsigned int ehash_sync_timeouts;
static unsigned int ehash_sync_recovered;
static unsigned int ehash_sync_wedged;
module_param_named(ehash_sync_timeouts, ehash_sync_timeouts, uint, 0444);
module_param_named(ehash_sync_recovered, ehash_sync_recovered, uint, 0444);
module_param_named(ehash_sync_wedged, ehash_sync_wedged, uint, 0444);
/* F-288: F-177 post-insert SYNC timeouts and F-269 poison clears. */
static unsigned int ehash_insert_sync_timeouts;
static unsigned int ehash_poison_clears;
module_param_named(ehash_insert_sync_timeouts, ehash_insert_sync_timeouts, uint, 0444);
module_param_named(ehash_poison_clears, ehash_poison_clears, uint, 0444);
/* F-289: FE disengages that left the port's FE state retained. */
static unsigned int fe_disengage_retained;
module_param_named(fe_disengage_retained, fe_disengage_retained, uint, 0444);
/* F-282: lab-only countdown of SYNC attempts to report as timed out
 * after the real INV0 handshake completes. 0 (default) = off. */
static unsigned int ehash_sync_inject;
static unsigned int ehash_sync_injected;
module_param_named(ehash_sync_inject, ehash_sync_inject, uint, 0600);
module_param_named(ehash_sync_injected, ehash_sync_injected, uint, 0444);

/* F-307: lab-only walker probe, see bin/kernel-fixups/F_307.py. */
#define FMAN_EHASH_WALKER_PROBE_MAX	4096
#define FMAN_EHASH_REC_PKT_COUNT_OFF	256	/* en_ehash_entry packet_count */
static unsigned int ehash_walker_probe;
static unsigned int ehash_walker_probe_kept;
static unsigned long long ehash_walker_probe_inflight;
static struct {
	const u8 *rec;
	u64 c1;
} ehash_walker_probe_rec[FMAN_EHASH_WALKER_PROBE_MAX];
module_param_named(ehash_walker_probe, ehash_walker_probe, uint, 0600);
module_param_named(ehash_walker_probe_kept, ehash_walker_probe_kept, uint, 0444);
module_param_named(ehash_walker_probe_inflight, ehash_walker_probe_inflight,
		   ullong, 0444);

static u64 fman_pcd_ehash_rec_hits(const u8 *rec)
{
	dma_rmb();
	return be64_to_cpu(READ_ONCE(*(const __be64 *)
				     (rec + FMAN_EHASH_REC_PKT_COUNT_OFF)));
}

/* Caller holds fe_lock and has completed the delete SYNC. */
static bool fman_pcd_ehash_walker_probe_keep(const u8 *rec, u64 c0)
{
	unsigned int n = ehash_walker_probe_kept;
	u64 c1 = fman_pcd_ehash_rec_hits(rec);

	if (n >= FMAN_EHASH_WALKER_PROBE_MAX)
		return false;
	ehash_walker_probe_rec[n].rec = rec;
	ehash_walker_probe_rec[n].c1 = c1;
	ehash_walker_probe_inflight += c1 - c0;
	WRITE_ONCE(ehash_walker_probe, ehash_walker_probe - 1);
	smp_store_release(&ehash_walker_probe_kept, n + 1);
	return true;
}

static int fman_pcd_ehash_walker_probe_late_get(char *buf,
						const struct kernel_param *kp)
{
	unsigned int i, n = smp_load_acquire(&ehash_walker_probe_kept);
	u64 late = 0;

	for (i = 0; i < n; i++)
		late += fman_pcd_ehash_rec_hits(ehash_walker_probe_rec[i].rec) -
			ehash_walker_probe_rec[i].c1;
	return sysfs_emit(buf, "%llu\n", late);
}

static const struct kernel_param_ops fman_pcd_ehash_walker_probe_late_ops = {
	.get = fman_pcd_ehash_walker_probe_late_get,
};
module_param_cb(ehash_walker_probe_late, &fman_pcd_ehash_walker_probe_late_ops,
		NULL, 0444);

/* F-283: opt-in timing diagnostics; these counters do not affect SYNC. */
static bool ehash_sync_diag;
static unsigned int ehash_sync_diag_attempts;
static unsigned int ehash_sync_diag_completed;
static unsigned int ehash_sync_diag_pending;
static unsigned int ehash_sync_diag_max_polls;
static unsigned int ehash_sync_diag_last_extc;
static unsigned int ehash_sync_diag_last_pending_extc;
static unsigned long long ehash_sync_diag_max_ns;
static unsigned long long ehash_sync_diag_lt_1us;
static unsigned long long ehash_sync_diag_lt_10us;
static unsigned long long ehash_sync_diag_lt_100us;
static unsigned long long ehash_sync_diag_lt_1ms;
static unsigned long long ehash_sync_diag_lt_10ms;
static unsigned long long ehash_sync_diag_lt_100ms;
static unsigned long long ehash_sync_diag_ge_100ms;
module_param_named(ehash_sync_diag_enable, ehash_sync_diag, bool, 0600);
module_param_named(ehash_sync_diag_attempts, ehash_sync_diag_attempts, uint, 0444);
module_param_named(ehash_sync_diag_completed, ehash_sync_diag_completed, uint, 0444);
module_param_named(ehash_sync_diag_pending, ehash_sync_diag_pending, uint, 0444);
module_param_named(ehash_sync_diag_max_polls, ehash_sync_diag_max_polls, uint, 0444);
module_param_named(ehash_sync_diag_last_extc, ehash_sync_diag_last_extc, uint, 0444);
module_param_named(ehash_sync_diag_last_pending_extc, ehash_sync_diag_last_pending_extc, uint, 0444);
module_param_named(ehash_sync_diag_max_ns, ehash_sync_diag_max_ns, ullong, 0444);
module_param_named(ehash_sync_diag_lt_1us, ehash_sync_diag_lt_1us, ullong, 0444);
module_param_named(ehash_sync_diag_lt_10us, ehash_sync_diag_lt_10us, ullong, 0444);
module_param_named(ehash_sync_diag_lt_100us, ehash_sync_diag_lt_100us, ullong, 0444);
module_param_named(ehash_sync_diag_lt_1ms, ehash_sync_diag_lt_1ms, ullong, 0444);
module_param_named(ehash_sync_diag_lt_10ms, ehash_sync_diag_lt_10ms, ullong, 0444);
module_param_named(ehash_sync_diag_lt_100ms, ehash_sync_diag_lt_100ms, ullong, 0444);
module_param_named(ehash_sync_diag_ge_100ms, ehash_sync_diag_ge_100ms, ullong, 0444);

static void fman_pcd_ehash_sync_diag_record(bool enabled, u64 started_ns,
					     unsigned int polls, u32 extc)
{
	u64 elapsed_ns;

	if (!enabled)
		return;

	elapsed_ns = ktime_get_ns() - started_ns;
	ehash_sync_diag_attempts++;
	ehash_sync_diag_last_extc = extc;
	if (extc & 0x80000000U)
		ehash_sync_diag_pending++;
	else
		ehash_sync_diag_completed++;
	if (extc & 0x80000000U)
		ehash_sync_diag_last_pending_extc = extc;
	if (polls > ehash_sync_diag_max_polls)
		ehash_sync_diag_max_polls = polls;
	if (elapsed_ns > ehash_sync_diag_max_ns)
		ehash_sync_diag_max_ns = elapsed_ns;
	if (elapsed_ns < 1000)
		ehash_sync_diag_lt_1us++;
	else if (elapsed_ns < 10000)
		ehash_sync_diag_lt_10us++;
	else if (elapsed_ns < 100000)
		ehash_sync_diag_lt_100us++;
	else if (elapsed_ns < 1000000)
		ehash_sync_diag_lt_1ms++;
	else if (elapsed_ns < 10000000)
		ehash_sync_diag_lt_10ms++;
	else if (elapsed_ns < 100000000)
		ehash_sync_diag_lt_100ms++;
	else
		ehash_sync_diag_ge_100ms++;
}

/* F-273: SYNCs that exhausted every attempt; a delete that bumps this
 * retained its record (F-256) and is not proven unlinked-and-synced. */
unsigned int fman_pcd_ehash_sync_wedged_count(void)
{
	return READ_ONCE(ehash_sync_wedged);
}
EXPORT_SYMBOL_GPL(fman_pcd_ehash_sync_wedged_count);

static int fman_pcd_ehash_sync(struct fman_pcd_ehash_table *t, u32 *extc)
{
	struct fman *fman = t->pcd ? fman_pcd_get_fman(t->pcd) : NULL;
	unsigned int polls = 0;
	bool diag;
	u64 started_ns;
	int err;

	*extc = 0;
	if (!fman) {
		pr_warn_ratelimited("fman_pcd: ehash SYNC has no FMan owner; retaining state\n");
		return -ENODEV;
	}
	diag = READ_ONCE(ehash_sync_diag);
	started_ns = diag ? ktime_get_ns() : 0;
	dma_wmb();
	err = fman_fpm_extc_sync(fman, extc, &polls);
	if (diag)
		fman_pcd_ehash_sync_diag_record(true, started_ns, polls, *extc);
	if (err) {
		ehash_sync_timeouts++;
		if (err == -ETIMEDOUT)
			ehash_sync_wedged++;
		return err;
	}
	if (READ_ONCE(ehash_sync_inject)) {
		WRITE_ONCE(ehash_sync_inject, ehash_sync_inject - 1);
		ehash_sync_injected++;
		ehash_sync_timeouts++;
		ehash_sync_wedged++;
		fman_fpm_inv0_poison(fman);
		pr_warn("fman_pcd: F-282 injected ehash SYNC timeout; state retained\n");
		return -ETIMEDOUT;
	}
	return fman_pcd_hc_ehash_sync(t->pcd);
}

/*
 * F-310: FM_CTL barrier for FE teardown without an ehash table: INV0 through
 * the F-293 serialized helper, then the F-285 HC barrier. Counted with the
 * ehash barriers; a timeout poisons INV0 until cold boot (F-293).
 */
static int fman_pcd_fe_teardown_sync(struct fman_pcd *pcd)
{
	struct fman *fman = pcd ? fman_pcd_get_fman(pcd) : NULL;
	unsigned int polls = 0;
	u32 extc = 0;
	int err;

	if (!fman)
		return -ENODEV;
	dma_wmb();
	err = fman_fpm_extc_sync(fman, &extc, &polls);
	if (err) {
		ehash_sync_timeouts++;
		if (err == -ETIMEDOUT)
			ehash_sync_wedged++;
		return err;
	}
	return fman_pcd_hc_ehash_sync(pcd);
}

static int fman_pcd_ehash_recover(struct fman_pcd_ehash_table *t)
{
	struct fman_pcd_ehash_cu *cu, *cu_tmp;
	struct fman_pcd_ehash_flow *flow, *flow_tmp;
	u32 extc;
	int err;

	if (!t->poisoned)
		return 0;
	err = fman_pcd_ehash_sync(t, &extc);
	if (err)
		return err;

	list_for_each_entry_safe(cu, cu_tmp, &t->quarantined_cu,
				 quarantine_node) {
		list_del(&cu->quarantine_node);
		fman_pcd_ehash_cu_free(t, cu);
	}
	list_for_each_entry_safe(flow, flow_tmp, &t->quarantined_flows, node) {
		list_del(&flow->node);
		fman_pcd_mc_chain_release(flow->mc);	/* F-355 */
		dma_pool_free(t->rec_pool, flow->record, flow->record_dma);
		kfree(flow);
	}
	fman_pcd_mc_quarantine_free(t);	/* F-355 */
	t->poisoned = false;
	ehash_poison_clears++;	/* F-288 */
	return 0;
}

static int fman_pcd_ehash_add_key(struct fman_pcd_ehash_table *t,
				  const u8 *key, u8 key_size,
				  u32 enq_off, u32 fqid, bool stats,
				  const u8 *l2_dst, const u8 *l2_src,
				  u16 eth_type,
				  const struct fman_pcd_nat_params *nat,
				  const struct fman_pcd_vlan_params *vlan,
				  u8 owner, u64 owner_token)
{
	int frag_bpid = 0;	/* F-262 */


	struct fman_pcd_ehash_flow *flow;
	struct fman_pcd_ehash_cu *old_cu = NULL;	/* F-269 */
	int f269_err;
	dma_addr_t rdma;
	size_t param_end;	/* F-198: first byte after ordered opcode params */
	u8 *r;
	u16 index;

		if (key_size == 0 || key_size != t->key_size)
		return -EINVAL;
	if (t->draining)
		return -ESHUTDOWN;
	if (!t->pcd || !fman_pcd_get_fman(t->pcd)) {
		pr_warn_ratelimited("fman_pcd: ehash insert has no FMan owner\n");
		return -ENODEV;
	}
	/* F-293: no new publication after an unowned or failed INV0. */
	if (fman_fpm_inv0_faulted(fman_pcd_get_fman(t->pcd))) {
		pr_warn_ratelimited("fman_pcd: ehash insert refused: INV0 faulted until cold boot\n");
		return -ESHUTDOWN;
	}
	f269_err = fman_pcd_ehash_recover(t);
	if (f269_err)
		return f269_err;
	if (key_size > FMAN_EHASH_FLOW_KEY_MAX)
		return -EINVAL;
	/* F-268: a bridge record is a VLAN pop or push on the L2/TX
	 * terminal and nothing else (no L3 edit, no MTU check). */
	if (vlan && (vlan->flags & FMAN_PCD_VLANF_BRIDGE) &&
	    (!(l2_dst && l2_src && eth_type) || (nat && nat->flags) ||
	     vlan->egress_mtu ||
	     !(vlan->flags & (FMAN_PCD_VLANF_POP | FMAN_PCD_VLANF_PUSH)) ||
	     (vlan->flags & (FMAN_PCD_VLANF_PPPOE_STRIP |
			     FMAN_PCD_VLANF_PPPOE_INSERT))))
		return -EINVAL;
	/* F-342 (W1-6a): validate IPsec FRAG_DISABLE and O/H OH_FRAG flags. */
	if (vlan && (vlan->flags & FMAN_PCD_VLANF_FRAG_DISABLE)) {
		if (!(l2_dst && l2_src && eth_type) || !vlan->egress_mtu ||
		    vlan->egress_mtu < 576 || vlan->egress_mtu == 0xffff ||
		    vlan->dscp_fq_map ||
		    (vlan->flags & (FMAN_PCD_VLANF_BRIDGE | FMAN_PCD_VLANF_OH_FRAG)))
			return -EINVAL;
	}
	if (vlan && (vlan->flags & FMAN_PCD_VLANF_OH_FRAG)) {
		if ((l2_dst || l2_src || eth_type) || !vlan->egress_mtu ||
		    vlan->egress_mtu < 576 || vlan->egress_mtu == 0xffff ||
		    (nat && nat->flags) || vlan->dscp_fq_map ||
		    (vlan->flags & ~FMAN_PCD_VLANF_OH_FRAG))
			return -EINVAL;
	}
	/* F-343 (W1-6c): validate NAT-T inbound 0x06+0x17+0x03 record bounds. */
	if (vlan && (vlan->flags & FMAN_PCD_VLANF_NATT_INBOUND)) {
		if (stats || (l2_dst || l2_src || eth_type) ||
		    (nat && nat->flags) || vlan->egress_mtu ||
		    vlan->dscp_fq_map || vlan->sec_police || !fqid ||
		    (vlan->flags & ~FMAN_PCD_VLANF_NATT_INBOUND))
			return -EINVAL;
	}
	/* F-344 (W1-6f): SEC packet-mode policing piggybacks on 0x05 PREEMPTIVE_CHECKS. */
	if (vlan && vlan->sec_police) {
		if (!(l2_dst && l2_src && eth_type) || !vlan->egress_mtu ||
		    vlan->egress_mtu < 576 || vlan->egress_mtu == 0xffff ||
		    (vlan->flags & (FMAN_PCD_VLANF_BRIDGE |
				    FMAN_PCD_VLANF_OH_FRAG)))
			return -EINVAL;
	}
	/* F-357 (X2): NATPT is an L2/TX record with no other edit. */
	if (vlan && vlan->natpt_dir) {
		if (!(l2_dst && l2_src && eth_type) || (nat && nat->flags) ||
		    fman_pcd_natpt_check(vlan, eth_type))
			return -EINVAL;
	}
	BUILD_BUG_ON(FMAN_EHASH_FLOW_KEY_OFF + ALIGN(FMAN_EHASH_FLOW_KEY_MAX, sizeof(u32)) +
		     16 + 4 + 4 + FMAN_PCD_NATPT_TMPL_MAX + 20 + 16 + sizeof(u64) >
		     FMAN_EHASH_REC_PKT_COUNT_OFF);
	/* F-358 (W3-3): a tunnel encap record is a plain routed L2/TX
	 * record plus 0x44; refuse every other combination and check the
	 * 256 B budget: key, 16 B opcodes, 04/12 prefix, the TTL or
	 * worst-case v6 NAT params, 0x44, L2, ENQ and the ctx pointer. */
	if (vlan && vlan->tnl_type) {
		size_t tnl_end = FMAN_EHASH_FLOW_KEY_OFF +
				 ALIGN(key_size, sizeof(u32)) + 16 + 4 + 12 +
				 ((nat && nat->flags) ? 4 + 4 + 32 : 4) +
				 ALIGN(8 + vlan->tnl_hdr_len, 4) + 20 + 16 +
				 sizeof(u64);

		if (!(l2_dst && l2_src && eth_type) ||
		    (vlan->tnl_type == 1 && vlan->tnl_hdr_len != 40) ||
		    (vlan->tnl_type == 2 && vlan->tnl_hdr_len != 20) ||
		    vlan->tnl_type > 2 || vlan->egress_mtu ||
		    vlan->sec_police || vlan->dscp_fq_map ||
		    vlan->natpt_dir || vlan->push_tpid2 || vlan->dscp_pcp_map ||
		    eth_type != (vlan->tnl_type == 1 ? 0x0800 : 0x86dd) ||
		    (vlan->flags & (FMAN_PCD_VLANF_PUSH |
				    FMAN_PCD_VLANF_PPPOE_STRIP |
				    FMAN_PCD_VLANF_PPPOE_INSERT |
				    FMAN_PCD_VLANF_BRIDGE |
				    FMAN_PCD_VLANF_OH_FRAG |
				    FMAN_PCD_VLANF_NATT_INBOUND |
				    FMAN_PCD_VLANF_FRAG_DISABLE)))
			return -EOPNOTSUPP;
		if (tnl_end > 256)
			return -E2BIG;
	}
	BUILD_BUG_ON(sizeof(struct fman_ehash_ipsec_preempt_op) != 136);
	BUILD_BUG_ON(sizeof(struct fman_ehash_strip_l2_hdrs) != 8);
	BUILD_BUG_ON(FMAN_EHASH_FLOW_KEY_OFF +
		     ALIGN(FMAN_PCD_FE_ROUTED_KEY_SIZE, sizeof(u32)) + 16 +
		     sizeof(struct fman_ehash_ipsec_preempt_op) +
		     sizeof(struct fman_ehash_strip_l2_hdrs) +
		     sizeof(u64) > 256);
	/* F-262 / F-342: an MTU check or O/H frag needs fe_frag_off and the
	 * frag pool; refuse 0xffff (EN_EHASH_DISABLE_FRAG sentinel). */
	if (vlan && vlan->egress_mtu) {
		bool oh_frag = !!(vlan->flags & FMAN_PCD_VLANF_OH_FRAG);

		if (vlan->egress_mtu == 0xffff)
			return -EINVAL;
		if ((!oh_frag && !(l2_dst && l2_src && eth_type)) ||
		    !t->pcd->fe_frag_off)
			return -EOPNOTSUPP;
		frag_bpid = fman_pcd_frag_pool_bpid(t->pcd);
		if (frag_bpid < 0)
			return frag_bpid;
	}
	/* F-328: DSCP->FQID lookup requires L2/TX terminal and owned cmn_db. */
	if (vlan && vlan->dscp_fq_map) {
		if (!(l2_dst && l2_src && eth_type) || !t->pcd->fe_frag_off)
			return -EOPNOTSUPP;
	}

	/*
	 * F-219 (A6-LOSS): this function used to unconditionally LIFO
	 * head-insert, even when a live record for this exact key already
	 * existed (ask.ko's REPLACE-dedup is keyed on the nf_conn cookie,
	 * not the 5-tuple key -- a conntrack churn event that hands the
	 * same 5-tuple a new cookie bypasses it, e.g. SYN-retransmit races
	 * under bidirectional load). The stale record then became an
	 * orphaned bucket-chain tail: never hit again by hardware, never
	 * freed by fman_pcd_ehash_del_key() (which stops at the first
	 * key match in list order and only ever reaps one of the
	 * duplicates). Confirmed live via fe_ehash_stats on .185,
	 * 2026-10-06: several records frozen at single-digit pkt_count
	 * while sibling records in the same table climbed by hundreds of
	 * thousands over the same window. Evict any existing record for
	 * this key first, so at most one live record per key ever exists.
	 */
	{
		int drc = fman_pcd_ehash_del_key(t, key, key_size);

		if (!drc)
			pr_debug("fman_pcd: F-219 ehash evicted stale duplicate record for key before re-insert (key_size=%u)\n",
			 key_size);
		else if (drc != -ENOENT)
			return drc;
	}

	index = fman_pcd_ehash_bucket_index(key, key_size, t->hash_shift,
					    t->hash_mask);

	flow = kzalloc(sizeof(*flow), GFP_KERNEL);
	if (!flow)
		return -ENOMEM;
	flow->owner = owner;
	flow->owner_token = owner_token;
	flow->dscp_pcp = vlan && (vlan->flags & FMAN_PCD_VLANF_PUSH) &&
			 vlan->dscp_pcp_map;	/* F-354 */

	/* Zeroed coherent DDR block: record, then the FE context. */
	BUILD_BUG_ON(FMAN_EHASH_FLOW_REC_SIZE + FMAN_FE_CTX_SIZE >
		     FMAN_EHASH_FLOW_BLK_SIZE);
	r = dma_pool_zalloc(t->rec_pool, GFP_KERNEL, &rdma);
	if (!r) {
		kfree(flow);
		return -ENOMEM;
	}

	flow->bucket_h = (u64 *)((u8 *)t->table_base +
				 (size_t)index * FMAN_EHASH_BUCKET_SIZE);

	/* F-198 (T-M7-2 S1): vendor ordered opcode/parameter record. */
	#define FMAN_EHASH_OPC_ENQUEUE_PKT		0x01
	#define FMAN_EHASH_OPC_INSERT_L2_HDR	0x41
	#define FMAN_EHASH_OPC_STRIP_ALL_VLAN	0x12
	#define FMAN_EHASH_OPC_INSERT_VLAN_HDR	0x42
	{
		size_t opc_off = FMAN_EHASH_FLOW_KEY_OFF + ALIGN(key_size, sizeof(u32));
		size_t param_off = opc_off + 16;	/* MAX_OPCODES */
		size_t enqueue_off;
		size_t pre_off = 0;	/* F-262: 05 param, 0 if no 05 */
		/* F-357: NATPT probe has no MURAM timestamp_counter at +280;
		 * set SET_STATS_ENABLE (0x1000) without SET_TIMESTAMP_ENABLE. */
		u16 flags = stats ? ((vlan && vlan->natpt_dir) ? 0x1000 : 0x3000) : 0;

		flags |= (u16)(((u16)(opc_off >> 2)) << 6);
		flags |= (u16)((u16)(param_off >> 2) & 0x3f);
		*(__be16 *)(r + 0) = cpu_to_be16(flags);
		/* F-269: bytes 2..7 stay zero; the walker never follows a
		 * link out of a regular record. */
		memcpy(r + FMAN_EHASH_FLOW_KEY_OFF, key, key_size);

		if (vlan && vlan->natpt_dir) {
			enqueue_off = fman_pcd_ehash_emit_natpt(r, opc_off, param_off,
								t->pcd->fe_stats_off,
								vlan, l2_dst, l2_src,
								eth_type);	/* F-357 */
		} else if (l2_dst && l2_src && eth_type) {
			/* F-200 (T-M7-2 S3): for routed IPv4, prepend UPDATE_TTL
			 * (0x21) so the FE decrements TTL and fixes the IPv4 header
			 * checksum in hardware.  Vendor create_ttl_hm() always emits
			 * a 4-byte en_ehash_update_dscp param (zero = no DSCP mark)
			 * for UPDATE_TTL, which must precede the INSERT_L2_HDR param
			 * in emission order.  IPv6 (eth_type 0x86dd) is deferred: it
			 * needs UPDATE_HOPLIMIT(0x29), so keep the S1 two-opcode
			 * chain there for now.
			 *
			 * Vendor create_ethernet_hm(): INSERT_L2_HDR parameter
			 * follows; hdrlen=14; the 4-byte struct header + 14-byte L2
			 * payload needs two pad bytes, so word = 14 | (2 << 29) =
			 * 0x4000000e. L2 param consumes 20B. */
			#define FMAN_EHASH_OPC_UPDATE_TTL	0x21
			size_t ttl_param_off = param_off;
			size_t l2poff;
			size_t oi = 0;
			size_t vlan_oi;
			u16 l2_eth_type = eth_type;
			bool vlan_pop = vlan && (vlan->flags & FMAN_PCD_VLANF_POP);
			bool bridge = vlan && (vlan->flags & FMAN_PCD_VLANF_BRIDGE);

			/* F-262: vendor PREEMPTIVE_CHECKS_ON_PKT leads the record;
			 * its 8-byte en_ehash_preempt_op is sealed once the ENQUEUE
			 * param offset is known. vlan_oi counts it, so the NAT
			 * rebuild keeps it. */
			if (vlan && vlan->egress_mtu) {
				r[opc_off + oi++] = 0x05;	/* PREEMPTIVE_CHECKS */
				pre_off = param_off;
				param_off += 8;
				ttl_param_off = param_off;
			}

			/* T-M6-8d (ehash-vlan-revival): STRIP_ALL_VLAN (0x12) is
			 * vendor's mandatory-first opcode for a routed POP -- see
			 * fill_actions()'s "strip vlan hdrs is called mandatorily
			 * to validate the vlan id's" comment. Vendor writes the
			 * real ingress VID (en_ehash_strip_all_vlan_hdrs: BE
			 * vlan_id[2] outer-first, a 4B validating word, op_flags,
			 * 12B total) and leaves op_flags=0 (VALIDATE) for a routed
			 * tagged POP -- OP_SKIP_VLAN_VALIDATE is a bridge-only case
			 * this ehash path never takes. Must run before the TTL/NAT
			 * opcode so later params land after it; ttl_param_off (not
			 * param_off) is threaded through so the no-VLAN case stays
			 * byte-identical. */
			/* Vendor fill_actions() rebuilds L2 for any VLAN edit with
			 * STRIP_ETH_HDR (0x11) ahead of the VLAN ops, and always
			 * has PREEMPTIVE_CHECKS/UPDATE_ETH_RX_STATS in front of it.
			 * On 210.10.1 0x11 must NOT be the first opcode: as opcode 0
			 * it wedges the RX port (RX-deaf, cold power-cycle only);
			 * with any opcode before it the VLAN translate executes
			 * (SILICON 2026-10-05, .185: 04/05/both prefixes each gave
			 * VID 10 -> 20 at line rate). Without 0x11 at all the frame
			 * leaves with the ingress tag unchanged. Lead with
			 * UPDATE_ETH_RX_STATS (0x04) into the owned stats scratch
			 * block (0216). */
			#define FMAN_EHASH_OPC_UPDATE_ETH_RX_STATS	0x04
			#define FMAN_EHASH_OPC_STRIP_ETH_HDR		0x11
			if ((vlan && (vlan->flags &
				     (FMAN_PCD_VLANF_POP | FMAN_PCD_VLANF_PUSH |
				      FMAN_PCD_VLANF_PPPOE_STRIP |
				      FMAN_PCD_VLANF_PPPOE_INSERT))) ||
			    (vlan && vlan->tnl_type)) { /* F-260/F-261, F-358 */
				r[opc_off + oi++] = FMAN_EHASH_OPC_UPDATE_ETH_RX_STATS;
				*(__be32 *)(r + param_off) =
					cpu_to_be32(t->pcd->fe_stats_off & 0x00ffffff);
				param_off += 4;
				ttl_param_off = param_off;
				r[opc_off + oi++] = FMAN_EHASH_OPC_STRIP_ETH_HDR;
			}
			/* 0216: vendor emits STRIP_ALL_VLAN for every VLAN edit,
			 * with vid 0 when the ingress frame is untagged
			 * (push-only), as captured from .106 2026-10-05. */
			if ((vlan && (vlan->flags &
				     (FMAN_PCD_VLANF_POP | FMAN_PCD_VLANF_PUSH |
				      FMAN_PCD_VLANF_PPPOE_STRIP |
				      FMAN_PCD_VLANF_PPPOE_INSERT))) ||
			    (vlan && vlan->tnl_type)) { /* F-260/F-261, F-358 */
				r[opc_off + oi++] = FMAN_EHASH_OPC_STRIP_ALL_VLAN;
				*(__be16 *)(r + param_off + 0) =
					cpu_to_be16(vlan_pop ? vlan->ingress_vid : 0);
				*(__be16 *)(r + param_off + 2) = cpu_to_be16(0);
				*(__be32 *)(r + param_off + 4) =
					cpu_to_be32(t->pcd->fe_stats_off & 0x00ffffff);
				*(r + param_off + 8) = 0;	/* op_flags = VALIDATE */
				*(r + param_off + 9) = 0;
				*(r + param_off + 10) = 0;
				*(r + param_off + 11) = 0;
				ttl_param_off = param_off + 12;
			}
			/* F-260: vendor STRIP_PPPoE_HDR after STRIP_ALL_VLAN, param
			 * en_ehash_strip_pppoe_hdr { be32 stats_ptr } -> the owned
			 * scratch block (never 0, see 0216). */
			if (vlan && (vlan->flags & FMAN_PCD_VLANF_PPPOE_STRIP)) {
				r[opc_off + oi++] = 0x14;	/* STRIP_PPPoE_HDR */
				*(__be32 *)(r + ttl_param_off) =
					cpu_to_be32(t->pcd->fe_stats_off & 0x00ffffff);
				ttl_param_off += 4;
			}
			vlan_oi = oi;	/* prefix opcodes (04 11 12 [14]), 0 if none */
			l2poff = ttl_param_off;

			if (bridge) {
				/* F-268: a bridge never touches TTL/hop limit. */
			} else if (eth_type == 0x0800) {
				/* UPDATE_TTL opcode + 4B zero DSCP param first. */
				r[opc_off + oi++] = FMAN_EHASH_OPC_UPDATE_TTL;
				*(__be32 *)(r + ttl_param_off + 0) = cpu_to_be32(0);
				l2poff = ttl_param_off + 4;
			} else if (eth_type == 0x86dd) {
				/* F-226(hoplimit): IPv6 hop-limit decrement, the v6
				 * counterpart of UPDATE_TTL (vendor fm_ehash.h
				 * UPDATE_HOPLIMIT = 0x29, single-byte opcode). Same 4B
				 * zero traffic-class param slot as v4. A router MUST
				 * decrement the hop limit on forward. */
				#define FMAN_EHASH_OPC_UPDATE_HOPLIMIT	0x29
				r[opc_off + oi++] = FMAN_EHASH_OPC_UPDATE_HOPLIMIT;
				*(__be32 *)(r + ttl_param_off + 0) = cpu_to_be32(0);
				l2poff = ttl_param_off + 4;
			}
			/* F-230 (T-M6-7.1): vendor create_nat_hm encoding.
			 * NAT opcodes are BIT-FUSED (OR'd into one byte per operation
			 * group), not emitted as separate bytes:
			 *   ports: UPDATE_SPORT(0x31)|UPDATE_DPORT(0x32)
			 *   L3:    TTL/HOPLIMIT | UPDATE_SIP | UPDATE_DIP
			 * Opcode order is ports first, then fused L3, then L2+enqueue.
			 * Params follow that same order: {dport,sport}, DSCP(4),
			 * SIP, DIP, L2, enqueue. Silicon auto-fixes IP+L4 checksums.
			 * DORMANT unless nat->flags != 0; UNPROVEN on 210.10.1. */
			if (nat && nat->flags) {
				#define FMAN_EHASH_OPC_UPDATE_SIP_V4	0x22
				#define FMAN_EHASH_OPC_UPDATE_DIP_V4	0x24
				#define FMAN_EHASH_OPC_UPDATE_SIP_V6	0x2a
				#define FMAN_EHASH_OPC_UPDATE_DIP_V6	0x2c
				#define FMAN_EHASH_OPC_UPDATE_SPORT	0x31
				#define FMAN_EHASH_OPC_UPDATE_DPORT	0x32
				u8 port_opc = 0;
				u8 l3_opc;
				bool pv6 = nat->is_v6;

				/* Rebuild the opcode list + params from ttl_param_off
				 * (after any STRIP_ALL_VLAN prefix) in the vendor NAT
				 * order. The no-NAT branch above never executes this
				 * reset, preserving F-200/F-226 byte identity; a VLAN
				 * prefix (if any) is preserved since oi/l2poff reset
				 * relative to ttl_param_off, not param_off. */
				oi = vlan_oi;
				l2poff = ttl_param_off;
				if (nat->flags & FMAN_PCD_NATF_SPAT)
					port_opc |= FMAN_EHASH_OPC_UPDATE_SPORT;
				if (nat->flags & FMAN_PCD_NATF_DPAT)
					port_opc |= FMAN_EHASH_OPC_UPDATE_DPORT;
				if (port_opc) {
					r[opc_off + oi++] = port_opc;
					*(__be16 *)(r + l2poff + 0) = nat->dport;
					*(__be16 *)(r + l2poff + 2) = nat->sport;
					l2poff += 4;
				}

				/* One fused L3 opcode: TTL/hoplimit plus selected addr
				 * rewrites. DSCP param always first for TTL/hoplimit. */
				l3_opc = pv6 ? FMAN_EHASH_OPC_UPDATE_HOPLIMIT :
						  FMAN_EHASH_OPC_UPDATE_TTL;
				if (nat->flags & FMAN_PCD_NATF_SNAT)
					l3_opc |= pv6 ? FMAN_EHASH_OPC_UPDATE_SIP_V6 :
						       FMAN_EHASH_OPC_UPDATE_SIP_V4;
				if (nat->flags & FMAN_PCD_NATF_DNAT)
					l3_opc |= pv6 ? FMAN_EHASH_OPC_UPDATE_DIP_V6 :
						       FMAN_EHASH_OPC_UPDATE_DIP_V4;
				r[opc_off + oi++] = l3_opc;
				*(__be32 *)(r + l2poff) = cpu_to_be32(0); /* DSCP */
				l2poff += 4;
				if (nat->flags & FMAN_PCD_NATF_SNAT) {
					memcpy(r + l2poff, nat->sip, pv6 ? 16 : 4);
					l2poff += pv6 ? 16 : 4;
				}
				if (nat->flags & FMAN_PCD_NATF_DNAT) {
					memcpy(r + l2poff, nat->dip, pv6 ? 16 : 4);
					l2poff += pv6 ? 16 : 4;
				}
			}
			/* T-M6-8d: INSERT_VLAN_HDR (0x42) runs after TTL/NAT, just
			 * before the L2 rebuild -- vendor create_vlan_ins_hm(), a
			 * single-tag en_ehash_insert_vlan_hdr: control word
			 * (num_hdrs=1)<<24, then one (TCI<<16)|inner-EtherType word.
			 * The frame's new OUTER ethertype becomes the VLAN TPID, so
			 * the INSERT_L2_HDR param below must embed push_tpid, not
			 * the original (inner) eth_type. */
			/* F-261: vendor create_pppoe_ins_hm(): INSERT_PPPoE_HDR after
			 * TTL/NAT, before any VLAN insert and the L2 rebuild, which then
			 * carries EtherType 0x8864. Param: be32 stats_ptr (owned
			 * scratch, never 0), be32 ver 1 | type 1 | code 0 | session. */
			/* F-358 (W3-3): vendor create_tunnel_insert_hm(): 0x44
			 * after TTL/NAT (which act on the inner header), before
			 * the L2 rebuild, which then carries the outer family. */
			if (vlan && vlan->tnl_type) {
				#define FMAN_EHASH_OPC_INSERT_L3_HDR	0x44
				r[opc_off + oi++] = FMAN_EHASH_OPC_INSERT_L3_HDR;
				*(__be32 *)(r + l2poff + 0) =
					cpu_to_be32(((u32)vlan->tnl_type << 24) |
						    ((u32)vlan->tnl_hdr_len << 16) | 1u);
				*(__be32 *)(r + l2poff + 4) = 0;
				memcpy(r + l2poff + 8, vlan->tnl_hdr, vlan->tnl_hdr_len);
				l2poff += ALIGN(8 + vlan->tnl_hdr_len, 4);
				l2_eth_type = vlan->tnl_type == 1 ? 0x86dd : 0x0800;
			}
			if (vlan && (vlan->flags & FMAN_PCD_VLANF_PPPOE_INSERT)) {
				r[opc_off + oi++] = 0x43;	/* INSERT_PPPoE_HDR */
				*(__be32 *)(r + l2poff + 0) =
					cpu_to_be32(t->pcd->fe_stats_off & 0x00ffffff);
				*(__be32 *)(r + l2poff + 4) =
					cpu_to_be32((1u << 28) | (1u << 24) |
						    vlan->pppoe_sid);
				l2poff += 8;
				l2_eth_type = 0x8864;	/* ETH_P_PPP_SES */
			}
			if (vlan && (vlan->flags & FMAN_PCD_VLANF_PUSH)) {
				bool qinq = vlan->push_tpid2 != 0;
				u32 ctrl = ((qinq ? 2u : 1u) << 24) |
					   (t->pcd->fe_stats_off & 0x00ffffff);

				if (vlan->dscp_pcp_map)
					ctrl |= BIT(30); /* F-350 (W3-1): DSCP->PCP */
				r[opc_off + oi++] = FMAN_EHASH_OPC_INSERT_VLAN_HDR;
				*(__be32 *)(r + l2poff + 0) = cpu_to_be32(ctrl);
				if (qinq) {
					/* F-350 (W3-2): vlanhdr[0] is outer S-tag carrying
					 * inner TPID, vlanhdr[1] is inner C-tag carrying
					 * l2_eth_type, followed by ALIGN(2,4)=4B zero
					 * vlan_stats_offsets (cdx_ehash.c:2246-2283). */
					*(__be32 *)(r + l2poff + 4) =
						cpu_to_be32(((u32)vlan->push_tci2 << 16) |
							    vlan->push_tpid);
					*(__be32 *)(r + l2poff + 8) =
						cpu_to_be32(((u32)vlan->push_tci << 16) |
							    l2_eth_type);
					*(__be32 *)(r + l2poff + 12) = 0;
					l2poff += 16;
					l2_eth_type = vlan->push_tpid2;
				} else {
					*(__be32 *)(r + l2poff + 4) =
						cpu_to_be32(((u32)vlan->push_tci << 16) |
							    l2_eth_type); /* F-272: 0x8864 after 0x43 */
					l2poff += 8;
					l2_eth_type = vlan->push_tpid;
				}
			}
			r[opc_off + oi++] = FMAN_EHASH_OPC_INSERT_L2_HDR;
			r[opc_off + oi++] = FMAN_EHASH_OPC_ENQUEUE_PKT;
			*(__be32 *)(r + l2poff + 0) = cpu_to_be32(0x4000000e);
			memcpy(r + l2poff + 4, l2_dst, 6);
			memcpy(r + l2poff + 10, l2_src, 6);
			*(__be16 *)(r + l2poff + 16) = cpu_to_be16(l2_eth_type);
			enqueue_off = l2poff + 20;	/* after L2 (ALIGN(4+14,4)) */
		} else if (vlan && (vlan->flags & FMAN_PCD_VLANF_NATT_INBOUND)) {
			/* F-343 (W1-6c): NAT-T inbound 0x06 + 0x17 + 0x03. */
			struct fman_ehash_ipsec_preempt_op *op =
				(struct fman_ehash_ipsec_preempt_op *)(r + param_off);

			r[opc_off + 0] = FMAN_EHASH_OPC_PREEMPT_IPSEC;
			r[opc_off + 1] = FMAN_EHASH_OPC_STRIP_L2_HDR;
			r[opc_off + 2] = FMAN_EHASH_OPC_ENQUEUE_ONLY;
			op->op_flags = FMAN_EHASH_IPSEC_VALIDATE_SPI;
			op->natt_arr_mask = cpu_to_be16(1u << 0);
			op->spi_param[0].spi = vlan->natt_spi;
			op->spi_param[0].fqid = cpu_to_be32(fqid & 0x00ffffffU);
			enqueue_off = param_off;
			param_end = param_off + sizeof(*op) +
				    sizeof(struct fman_ehash_strip_l2_hdrs);
		} else {
			/* Byte-identical F-197 RX-reinjection terminal. */
			r[opc_off] = FMAN_EHASH_OPC_ENQUEUE_PKT;
			enqueue_off = param_off;
		}

		if (!(vlan && (vlan->flags & FMAN_PCD_VLANF_NATT_INBOUND))) {
			/* Vendor en_ehash_enqueue_param (16B), immediately following
			 * the preceding opcode's parameters. */
			/* F-261: a PPPoE insert grows the frame by 8; with no frag pool
			 * (bpid 0) disable fragmentation (EN_EHASH_DISABLE_FRAG). */
			/* F-270: EN_EHASH_DISABLE_FRAG. No frag pool/info exists unless
			 * F-262 seals a real MTU check below; 1500 here wedged the port
			 * on the first IP packet above it. */
			*(__be16 *)(r + enqueue_off + 0) = cpu_to_be16(0xffff);
			*(r + enqueue_off + 2) = 0;	/* hdr_xpnd_sz */
			*(r + enqueue_off + 3) = 0;	/* bpid; fragmentation is S2 */
			*(__be32 *)(r + enqueue_off + 4) = cpu_to_be32(fqid & 0x00ffffff);
			*(__be32 *)(r + enqueue_off + 8) = cpu_to_be32(0);
			*(__be32 *)(r + enqueue_off + 12) = cpu_to_be32(0);
			/* F-262: vendor seal_preemptive_checks_hm() + create_enque_hm():
			 * mtu_offset, TX_VALIDATE (| DFBIT_HONOR for IPv4); ENQ mtu =
			 * egress MTU, bpid = frag pool, word2 = frag-info block. */
			if (pre_off) {
				u32 w2 = t->pcd->fe_frag_off & 0x00ffffffU;
				u8 op_mask = 0x01 | (eth_type == 0x0800 ? 0x02 : 0);

				if (vlan->flags & FMAN_PCD_VLANF_FRAG_DISABLE)
					w2 |= (0x08U << 24);	/* F-342: NXP FRAG_DISABLE (1<<3) */
				if (vlan->sec_police) {
					op_mask |= 0x04;	/* F-344: PREEMPT_POLICE_PKT */
					r[pre_off + 3] = vlan->sec_plcr_pp_no;
				}
				r[pre_off + 0] = (u8)(enqueue_off - pre_off);
				r[pre_off + 1] = op_mask;
				*(__be16 *)(r + enqueue_off + 0) =
					cpu_to_be16(vlan->egress_mtu);
				*(r + enqueue_off + 3) = (u8)frag_bpid;
				*(__be32 *)(r + enqueue_off + 12) = cpu_to_be32(w2);
			} else if (vlan && (vlan->flags & FMAN_PCD_VLANF_OH_FRAG)) {
				/* F-342: bare ENQUEUE_PKT post-SEC fragmentation on O/H 0x05. */
				*(__be16 *)(r + enqueue_off + 0) =
					cpu_to_be16(vlan->egress_mtu);
				*(r + enqueue_off + 3) = (u8)frag_bpid;
				*(__be32 *)(r + enqueue_off + 12) =
					cpu_to_be32(t->pcd->fe_frag_off & 0x00ffffffU);
			}
			if (vlan && vlan->tnl_type)
				*(r + enqueue_off + 2) = vlan->tnl_hdr_len;	/* F-358 hdr_xpnd_sz */
			/* F-328: vendor create_enque_hm() word2 = (DSCP_FQ_MAP_ENABLE<<24) | cmn_db. */
			if (vlan && vlan->dscp_fq_map)
				*(__be32 *)(r + enqueue_off + 12) =
					cpu_to_be32((0x01U << 24) |
						    (t->pcd->fe_frag_off & 0x00ffffffU));
			param_end = enqueue_off + 16;
		}
	}

	/* F-175: separate per-flow FE context buffer (SDK
	 * FmPcdCcBuildContextByFE, ~line 8954 of the real oracle) --
	 * NEVER inline in the ehash record (F-057 correctly found that
	 * corrupts it). MUX's context (offset 0) points at the ENQ FE
	 * directly (no Transition -- this branch has no HM/replication
	 * chain); ENQ's context (offset 8/12) carries (rspid<<24)|fqid
	 * and ppid<<16, byte-exact to the SDK's real encoder. rspid and
	 * ppid are both 0 in this branch's design.
	 */
	{
		/* F-182: relocate the ctx pointer past F-181's opcode slot
		 * (ALIGN(keysize,4) after the key) + the 16B opcode area + the
		 * 16B param block. The old 8+align8(keysize) offset EQUALLED
		 * opc_off for keysize 14 (both 24) and this be64 write clobbered
		 * the ENQUEUE_PKT opcode byte (E20 DDR dump: opcode[24]=0x00,
		 * [24..31]=ctx_dma). New home (56 for keysize 14, 80 for the
		 * 37B IPv6 key) stays inside the 256B record, past everything
		 * the FE-VM walks.
		 */
		/* F-198: opcode parameters are dynamic: fallback param_end is
		 * param_off+16 (unchanged); TX terminal is param_off+20+16. */
		size_t fe_ptr_off = param_end;
		dma_addr_t ctx_dma = rdma + FMAN_EHASH_FLOW_REC_SIZE;
		u8 *ctx = (u8 *)r + FMAN_EHASH_FLOW_REC_SIZE;

		*(__be32 *)(ctx + FMAN_FE_CTX_MUX_OFF) = cpu_to_be32(enq_off);
		*(__be32 *)(ctx + FMAN_FE_CTX_ENQ_OFF) = cpu_to_be32(fqid & 0x00ffffff);
		*(__be32 *)(ctx + FMAN_FE_CTX_ENQ_OFF + 4) = cpu_to_be32(0);	/* ppid<<16 */
		flow->ctx = ctx;
		flow->ctx_dma = ctx_dma;

		*(__be64 *)(r + fe_ptr_off) = cpu_to_be64((u64)ctx_dma);
	}

	flow->record = r;
	flow->record_dma = rdma;
	flow->index = index;
	flow->key_size = key_size;

	/* F-269: rebuild the bucket (the record alone, or cumulative nodes)
	 * and switch its head; the publish's wmb() orders the record writes
	 * above before the head store (F-173). Replaced nodes are freed after
	 * a SYNC.
	 */
	spin_lock(&t->pcd->fe_stats_lock);	/* F-312 */
	hlist_add_head(&flow->bnode, &t->bidx[index]);	/* F-264 */
	spin_unlock(&t->pcd->fe_stats_lock);
	f269_err = fman_pcd_ehash_bucket_publish(t, index, NULL, &old_cu);
	if (f269_err) {
		spin_lock(&t->pcd->fe_stats_lock);	/* F-312 */
		hlist_del(&flow->bnode);
		spin_unlock(&t->pcd->fe_stats_lock);
		dma_pool_free(t->rec_pool, r, rdma);
		kfree(flow);
		return f269_err;
	}
	if (old_cu) {
		u32 extc;

		f269_err = fman_pcd_ehash_sync(t, &extc);
		if (f269_err) {
			list_add_tail(&old_cu->quarantine_node,
				      &t->quarantined_cu);
			t->poisoned = true;
			pr_warn_ratelimited("fman_pcd: F-269 insert SYNC failed (%d, fmfp_extc=0x%08x): bucket %u generation quarantined\n",
					    f269_err, extc, index);
		} else {
			fman_pcd_ehash_cu_free(t, old_cu);
		}
	}
	/* F-148 v6: Write key + mask to CC match table so the CC engine can dispatch
	 * matching frames to FE_ENTER.  Without this, numKeys=0 routes ALL
	 * frames to the miss-AD and the FE-VM ehash is never consulted.
	 *
	 * v5 FIX (2026-07-31): capped at nkeys<1 (single-key only).  mto is
	 * allocated as bare 16 bytes (F-091) -- room for exactly ONE 16-byte
	 * key row.  ato is allocated as 32 bytes -- room for exactly one
	 * key's HIT-AD plus one miss-AD (RM 8.7.4.3's (numKeys+1)*16 for the
	 * 0->1 transition only).  v4's "nkeys < 32" guard borrowed the name
	 * FMAN_CC_MAX_STATIC_KEYS from an unrelated subsystem (patch 0086b's
	 * official fman_cc_tree, which has its own properly sized storage)
	 * without the scaffold here ever actually being sized for more than
	 * one key.  A second key insert wrote to mt + 1*16, 16 bytes past
	 * mto's allocation -- a real MURAM overflow reachable via ordinary
	 * multi-flow use, not just test-only paths.  Supporting more than
	 * one key correctly needs a bigger redesign (enlarge mto/ato AND
	 * slide the miss-AD to the new top slot on every insert, matching
	 * the official ask20/patch-0050 CC implementation) -- out of scope
	 * here; this fix only prevents the overflow.
	 *
	 * v4 fixes bug (a): the HIT-AD slot must contain a COPY of the four
	 * words already at pcd->fe_root_ad_off (the standalone FE_ENTER AD:
	 * w0=0x40800000 CONT_LOOKUP|NIA_ORDER_RESTOR, w1=0, w2=0x000000F6
	 * OPC_FE_ENTER, w3=EXT_HASH offset -- microcode reference Sec 7.7),
	 * NOT the raw offset NUMBER written as word0.  A bare word0 with a
	 * zero top byte decodes as an enqueue-AD to FQID=that number (RM
	 * 8.7.4.3), which is a nonexistent FQ -- v3's bug.
	 */
	if (t->pcd) {
		struct fman_pcd_fe_port *fp;
		unsigned long mto = 0, gro = 0, ato = 0;

		/* Find the armed port's per-port scaffold (F-139). */
		list_for_each_entry(fp, &t->pcd->fe_ports, node) {
			if (fp->scaffold_gro) {
				gro = fp->scaffold_gro;
				mto = fp->scaffold_mto;
				ato = fp->scaffold_ato;
				break;
			}
		}
		if (mto && gro) {
			struct muram_info *muram = fman_get_muram(t->pcd->fman);
			void __iomem *mt = (void __iomem *)(void *)(void *)fman_muram_offset_to_vbase(muram, mto);
			void __iomem *gt = (void __iomem *)(void *)(void *)fman_muram_offset_to_vbase(muram, gro);
			u32 gw0 = ioread32be(gt);
			u32 nkeys = (gw0 >> 24) & 0xFF;
			int i;

			if (nkeys < 1) {
				/* F-148 v6 (2026-07-31): correct CC match-row format per RM
				 * 8.7.4.2 / in-tree cc_pack_key (patch 0098).  Each match row
				 * is key(16B) followed by mask(16B) = 32 bytes per row; row
				 * base = idx * 32.  v5 wrote ONLY the key at idx*16 and never
				 * wrote the mask, so the CC engine read uninitialized MURAM as
				 * the mask and could never match -- the confirmed reason HIT
				 * dispatch has never worked.  (16/32 are the CC_KEY_SIZE /
				 * row-stride literals resolved earlier in fman_pcd_cc.c; not
				 * referenced by symbol here because that TU defines them.)
				 *
				 * Key: bytes 0..key_size-1 = real extracted key (13B for v4,
				 * MSB-first SIP DIP PROTO SPORT DPORT), bytes ..15 = 0 pad.
				 * Mask mirrored on the 16B-aligned mask half: 0xff = participate
				 * (exact match) for the key bytes, 0x00 = wildcard for bytes
				 * 13..15.  keySize in group word2 is 16 but KG extracts only
				 * 13B, so bytes 13..15 of the compare window are UNDEFINED
				 * silicon padding; the 0x00 mask makes the comparator ignore
				 * them -- this also resolves the long-standing H2
				 * (padding-bytes) question structurally.
				 */
				for (i = 0; i < key_size && i < 16; i++)
					iowrite8(key[i], mt + nkeys * 32 + i);
				for (; i < 16; i++)
					iowrite8(0, mt + nkeys * 32 + i);
				/* Mask half (row + 16). */
				for (i = 0; i < key_size && i < 16; i++)
					iowrite8(0xff, mt + nkeys * 32 + 16 + i);
				for (; i < 16; i++)
					iowrite8(0x00, mt + nkeys * 32 + 16 + i);

				if (ato && t->pcd->fe_root_ad_off) {
					void __iomem *at = (void __iomem *)(void *)(void *)fman_muram_offset_to_vbase(muram, ato);
					void __iomem *root = (void __iomem *)fman_muram_offset_to_vbase(
						muram, t->pcd->fe_root_ad_off);
					/* Copy the real FE_ENTER AD content (4 words), not the offset. */
					iowrite32be(ioread32be(root + 0), at + nkeys * 16 + 0);
					iowrite32be(ioread32be(root + 4), at + nkeys * 16 + 4);
					iowrite32be(ioread32be(root + 8), at + nkeys * 16 + 8);
					iowrite32be(ioread32be(root + 12), at + nkeys * 16 + 12);
				}

				nkeys++;
				/* F-183(numkeys-pinned): do NOT publish the numKeys bump
				 * to the group word. The walker is proven insensitive
				 * to match rows (frames always take the miss slot);
				 * publishing numKeys=1 would move the miss slot from
				 * ato[0] (FE_ENTER copy) to ato[1] (kernel enq-AD)
				 * and bypass the FE-VM entirely after the first flow
				 * insert. The match-row + ato[0] writes above stay
				 * (inert; ato[0] gets the same FE_ENTER copy).
				 */

				pr_info("fman_pcd: F-148 CC key[%u] written (numKeys pinned 0, F-183)\n",
					 nkeys - 1);
			} else {
				pr_warn_once("fman_pcd: F-148 CC match table full (1 key max -- scaffold not sized for more)\n");	/* F-265 */
			}
		}
	}

	list_add(&flow->node, &t->flows);
	return 0;
}

/*
 * Inverse: clear every bucket head, then free the records and nodes
 * (table free and clear-all; completed FPM SYNC required before reclaim). Bucket heads start
 * at zero, so this restores the table byte-exact (section 8.6).
 */
static int fman_pcd_ehash_flow_drain(struct fman_pcd_ehash_table *t)
{
	struct fman_pcd_ehash_flow *flow, *flow_tmp;
	struct fman_pcd_ehash_cu *cu, *cu_tmp;
	u32 i;
	u32 extc;
	int err;

	t->draining = true;
	for (i = 0; i <= t->hash_mask; i++) {
		u64 *head = (u64 *)((u8 *)t->table_base +
				    (size_t)i * FMAN_EHASH_BUCKET_SIZE);

		WRITE_ONCE(*head, 0);
	}
	dma_wmb();
	err = fman_pcd_ehash_sync(t, &extc);
	if (err)
		return err;

	list_for_each_entry_safe(flow, flow_tmp, &t->flows, node) {
		list_del(&flow->node);
		spin_lock(&t->pcd->fe_stats_lock);	/* F-312 */
		hlist_del(&flow->bnode);
		spin_unlock(&t->pcd->fe_stats_lock);
		fman_pcd_mc_chain_release(flow->mc);	/* F-355 */
		dma_pool_free(t->rec_pool, flow->record, flow->record_dma);
		kfree(flow);
	}
	list_for_each_entry_safe(flow, flow_tmp, &t->quarantined_flows, node) {
		list_del(&flow->node);
		fman_pcd_mc_chain_release(flow->mc);	/* F-355 */
		dma_pool_free(t->rec_pool, flow->record, flow->record_dma);
		kfree(flow);
	}
	for (i = 0; i <= t->hash_mask; i++) {
		fman_pcd_ehash_cu_free(t, t->cu[i]);
		t->cu[i] = NULL;
	}
	list_for_each_entry_safe(cu, cu_tmp, &t->quarantined_cu,
				 quarantine_node) {
		list_del(&cu->quarantine_node);
		fman_pcd_ehash_cu_free(t, cu);
	}
	fman_pcd_mc_quarantine_free(t);	/* F-355 */
	if (t->poisoned)
		ehash_poison_clears++;	/* F-288 */
	t->poisoned = false;
	t->draining = false;
	return 0;
}

/*
 * F-117: delete ONE flow whose key matches @key. O(bucket) since F-264.
 * F-269: rebuild the bucket without the flow and switch its head, then
 * SYNC, then free the record and the replaced nodes.
 * Caller holds pcd->fe_lock (same contract as add_key).
 */
static int fman_pcd_ehash_del_key(struct fman_pcd_ehash_table *t,
				  const u8 *key, u8 key_size)
{
	struct fman_pcd_ehash_flow *x = NULL, *f;
	struct fman_pcd_ehash_cu *old_cu = NULL;
	u32 extc;
	int err;
	bool f307_probe = false;	/* F-307 */
	u64 f307_c0 = 0;

	if (!t || !key || key_size == 0 || key_size != t->key_size)
		return -EINVAL;
	if (t->draining)
		return -ESHUTDOWN;
	err = fman_pcd_ehash_recover(t);
	if (err)
		return err;

	/* F-264: only the key's own bucket can hold it. */
	hlist_for_each_entry(f, &t->bidx[fman_pcd_ehash_bucket_index(key, key_size,
						t->hash_shift, t->hash_mask)], bnode) {
		if (f->key_size == key_size &&
		    !memcmp((u8 *)f->record + FMAN_EHASH_FLOW_KEY_OFF,
			    key, key_size)) {
			x = f;
			break;
		}
	}
	if (!x)
		return -ENOENT;

	if (fman_pcd_ehash_bucket_publish(t, x->index, x, &old_cu)) {
		/* No memory for new nodes: take the bucket out of hardware.
		 * Its other flows stay in software until its next rebuild. */
		WRITE_ONCE(*x->bucket_h, 0);
		old_cu = t->cu[x->index];
		t->cu[x->index] = NULL;
		pr_warn_ratelimited("fman_pcd: F-269 bucket %u rebuild failed: bucket left to software\n",
				    x->index);
	}

	list_del(&x->node);
	spin_lock(&t->pcd->fe_stats_lock);	/* F-312 */
	hlist_del(&x->bnode);	/* F-264 */
	spin_unlock(&t->pcd->fe_stats_lock);

	/* F-307: lab walker probe, HITs counted from the unlink onwards. */
	if (READ_ONCE(ehash_walker_probe)) {
		f307_probe = true;
		f307_c0 = fman_pcd_ehash_rec_hits(x->record);
	}

	/* F-254: a lookup that read the old head may still be in flight. */
	err = fman_pcd_ehash_sync(t, &extc);
	if (err) {
		const u8 *f256_r = x->record;

		/* Keep the record and replaced nodes until a later barrier. */
		pr_warn("fman_pcd: F-256 delete SYNC failed (%d, fmfp_extc=0x%08x): record %pad kept, not freed\n",
			err, extc, &x->record_dma);
		pr_warn("fman_pcd: F-256 record %pad hdr+key %64phN\n",
			&x->record_dma, f256_r);
		pr_warn("fman_pcd: F-256 record %pad stats@256 %24phN\n",
			&x->record_dma, f256_r + 256);
		if (old_cu)
			list_add_tail(&old_cu->quarantine_node,
				      &t->quarantined_cu);
		list_add_tail(&x->node, &t->quarantined_flows);
		t->poisoned = true;
		return err;
	}

	/* F-307: retain the record and the replaced nodes; never freed. */
	if (f307_probe && fman_pcd_ehash_walker_probe_keep(x->record, f307_c0)) {
		kfree(old_cu);
		kfree(x);
		return 0;
	}

	/* The block holds the record and its FE context (F-267). */
	fman_pcd_ehash_cu_free(t, old_cu);
	fman_pcd_mc_chain_release(x->mc);	/* F-355 */
	dma_pool_free(t->rec_pool, x->record, x->record_dma);
	kfree(x);
	return 0;
}

static int fman_pcd_ehash_flow_clear_all(struct fman_pcd *pcd)
{
	struct fman_pcd_ehash_table *t;

	if (!pcd)
		return 0;

	list_for_each_entry(t, &pcd->fe_ehash_tables, node) {
		int err = fman_pcd_ehash_flow_drain(t);

		if (err)
			return err;
	}
	return 0;
}

/* Caller holds fe_lock. Never drain live or quarantined non-debug owners. */
static int fman_pcd_ehash_debug_clear(struct fman_pcd *pcd)
{
	struct fman_pcd_ehash_table *t;
	struct fman_pcd_ehash_flow *flow;

	list_for_each_entry(t, &pcd->fe_ehash_tables, node) {
		if (t->draining || t->poisoned ||
		    !list_empty(&t->quarantined_flows) ||
		    !list_empty(&t->quarantined_cu))
			return -EBUSY;
		list_for_each_entry(flow, &t->flows, node)
			if (flow->owner != FMAN_PCD_FE_OWNER_DEBUGFS)
				return -EBUSY;
	}
	return fman_pcd_ehash_flow_clear_all(pcd);
}

static int fman_pcd_fe_flow_show(struct seq_file *s, void *unused)
{
	enum { FMAN_EHASH_FLOW_DUMP_LEN = 160 };
	/* F-316: bounded FE record action dump; counters start at +256. */
	struct fman_pcd *pcd = s->private;
	struct fman_pcd_ehash_table *t;
	struct fman_pcd_ehash_flow *flow;
	unsigned int ti = 0, total = 0;

	BUILD_BUG_ON(FMAN_EHASH_FLOW_DUMP_LEN > FMAN_EHASH_FLOW_REC_SIZE);
	mutex_lock(&pcd->fe_lock);
	if (list_empty(&pcd->fe_ehash_tables)) {
		seq_puts(s, "no ehash tables (set one via fe_ehash first)\n");
		mutex_unlock(&pcd->fe_lock);
		return 0;
	}
	list_for_each_entry(t, &pcd->fe_ehash_tables, node) {
		unsigned int n = 0;

		list_for_each_entry(flow, &t->flows, node) {
			u64 rec_phys = (u64)flow->record_dma;
			const u8 *r = flow->record;
			const u8 *key = r + FMAN_EHASH_FLOW_KEY_OFF;
			unsigned int i, j;
			u16 flags = be16_to_cpu(*(const __be16 *)r);
			unsigned int opc_off = ((flags & 0x07c0) >> 6) << 2;
			unsigned int param_off = (flags & 0x003f) << 2;

			seq_printf(s,
				   "tbl[%u] flow[%u] bucket=0x%04x rec=0x%llx ",
				   ti, n++, flow->index,
				   (unsigned long long)rec_phys);
			for (i = 0; i < flow->key_size; i++)
				seq_printf(s, "%02x", key[i]);
			seq_printf(s,
				   " flags=0x%04x opc_off=%u param_off=%u opcodes=",
				   (unsigned int)flags, opc_off, param_off);
			for (i = 0; i < 16; i++)
				seq_printf(s, "%02x", r[opc_off + i]);
			seq_puts(s, " record160=");
			for (j = 0; j < FMAN_EHASH_FLOW_DUMP_LEN; j++)
				seq_printf(s, "%02x", r[j]);
			seq_puts(s, "\n");
			total++;
		}
		if (!n)
			seq_printf(s, "tbl[%u] (no flows)\n", ti);
		ti++;
	}
	seq_printf(s, "total flows: %u\n", total);
	mutex_unlock(&pcd->fe_lock);
	return 0;
}


/*
 * F-176: dispatch/FQID-independent HIT discriminator. Dumps, per inserted
 * ehash flow, the hardware-writeback stats fields (packet_count/
 * packet_bytes valid once F-176's flags=0x1000/STATS_EN has been armed and
 * a matching frame has been sent -- timestamp intentionally not populated,
 * see the Phase 1 correction in this file's module docstring) plus the
 * bucket head pointer re-read live (not cached) so a stale/overwritten
 * head is visible without a separate probe.
 */
static int fman_pcd_fe_ehash_stats_show(struct seq_file *s, void *unused)
{
	struct fman_pcd *pcd = s->private;
	struct fman_pcd_ehash_table *t;
	struct fman_pcd_ehash_flow *flow;
	unsigned int ti = 0;

	mutex_lock(&pcd->fe_lock);
	list_for_each_entry(t, &pcd->fe_ehash_tables, node) {
		list_for_each_entry(flow, &t->flows, node) {
			const u8 *r = flow->record;
			u64 head_now = *flow->bucket_h;
			/* F-189(bucket-pad-readback): en_exthash_bucket.u64 pad -- raw
			 * bucket byte-level readback for Phase 3.2 (overwrite check).
			 */
			u64 bucket_pad = *(const u64 *)((const u8 *)flow->bucket_h + 8);
			u64 pkt_count = be64_to_cpu(*(const __be64 *)(r + 256));
			u64 pkt_bytes = be64_to_cpu(*(const __be64 *)(r + 264));
			u32 ts = be32_to_cpu(*(const __be32 *)(r + 272));

			seq_printf(s,
				   "tbl[%u] idx=%u keysz=%u record_dma=0x%llx bucket_head_now=0x%016llx bucket_pad_now=0x%016llx pkt_count=%llu pkt_bytes=%llu timestamp=0x%08x\n",
				   ti, flow->index, flow->key_size,
				   (unsigned long long)flow->record_dma,
				   (unsigned long long)head_now,
				   (unsigned long long)bucket_pad, /* F-189(stats-printf-pad) */
				   (unsigned long long)pkt_count,
				   (unsigned long long)pkt_bytes,
				   ts);
		}
		ti++;
	}
	mutex_unlock(&pcd->fe_lock);
	return 0;
}

static int fman_pcd_fe_ehash_stats_open(struct inode *inode, struct file *file)
{
	return single_open(file, fman_pcd_fe_ehash_stats_show, inode->i_private);
}

static const struct file_operations fman_pcd_fe_ehash_stats_fops = {
	.owner		= THIS_MODULE,
	.open		= fman_pcd_fe_ehash_stats_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

static int fman_pcd_fe_flow_open(struct inode *inode, struct file *file)
{
	return single_open(file, fman_pcd_fe_flow_show, inode->i_private);
}

static ssize_t fman_pcd_fe_flow_write(struct file *file,
				      const char __user *ubuf,
				      size_t count, loff_t *ppos)
{
	struct seq_file *s = file->private_data;
	struct fman_pcd *pcd = s->private;
	struct fman_pcd_ehash_table *t;
	struct fman_pcd_fe_obj *enq_obj;
	unsigned long fqid = 0;	/* F-175: was an ENQ FE MURAM offset */
	unsigned int tbl_idx;
	char buf[160], keytok[2 * FMAN_EHASH_FLOW_KEY_MAX + 2];
	u8 key[FMAN_EHASH_FLOW_KEY_MAX];
	u8 key_size = 0;
	bool stats = false;	/* F-189(stats-decl) */
	bool drop = false;	/* F-248: 'add drop' = the EXIT FE terminal */
	int nf, err;
	const char *k;

	if (count == 0 || count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';

	mutex_lock(&pcd->fe_lock);
	if (fman_pcd_fe_debug_mutation_blocked_locked(pcd)) {
		mutex_unlock(&pcd->fe_lock);
		return -ESHUTDOWN;
	}
	if (pcd->fe_obs_armed) {
		pr_warn_ratelimited("fman_pcd: debugfs FE mutation refused; observer active\n");
		mutex_unlock(&pcd->fe_lock);
		return -EBUSY;
	}
	if (!strncmp(buf, "clear", 5)) {
		err = fman_pcd_ehash_debug_clear(pcd);
		mutex_unlock(&pcd->fe_lock);
		return err ? err : count;
	}

	/*
	 * F-118: per-key delete unit-test hook — "del <keyhex>" removes the one
	 * flow whose key matches (F-117 fman_pcd_ehash_del_key on table 0), so
	 * Fix B's collision-chain unlink is testable without arming the FE VM.
	 */
	if (!strncmp(buf, "del ", 4)) {
		char dkeytok[2 * FMAN_EHASH_FLOW_KEY_MAX + 2];
		u8 dkey[FMAN_EHASH_FLOW_KEY_MAX];
		u8 dks = 0;
		const char *dk;
		struct fman_pcd_ehash_table *dt;
		int derr;

		if (sscanf(buf, "del %113s", dkeytok) != 1) {
			mutex_unlock(&pcd->fe_lock);
			return -EINVAL;
		}
		for (dk = dkeytok; dk[0] && dk[1]; dk += 2) {
			int hi = fman_pcd_hexval(dk[0]);
			int lo = fman_pcd_hexval(dk[1]);

			if (hi < 0 || lo < 0 ||
			    dks >= FMAN_EHASH_FLOW_KEY_MAX) {
				mutex_unlock(&pcd->fe_lock);
				return -EINVAL;
			}
			dkey[dks++] = (u8)((hi << 4) | lo);
		}
		if (dks == 0 || dkeytok[2 * dks] != '\0') {
			mutex_unlock(&pcd->fe_lock);
			return -EINVAL;
		}
		dt = fman_pcd_ehash_table_by_index(pcd, 0);
		if (!dt) {
			mutex_unlock(&pcd->fe_lock);
			return -ENODEV;
		}
		if (fman_pcd_ehash_foreign(dt, dkey, dks,
					   FMAN_PCD_FE_OWNER_DEBUGFS)) {
			mutex_unlock(&pcd->fe_lock);
			return -EBUSY;
		}
		derr = fman_pcd_ehash_del_key(dt, dkey, dks);
		mutex_unlock(&pcd->fe_lock);
		return derr ? derr : count;
	}

	/* F-175: 3rd arg is now the target FQID, not an ENQ FE MURAM
	 * offset -- the real per-flow dispatch target lives in a separate
	 * context buffer (see fman_pcd_ehash_add_key).
	 */
	/* F-189(fe-flow-stats-parse): optional 'add stats' form arms the
	 * hardware-writeback counters on the inserted entry.
	 */
	if (!strncmp(buf, "add drop ", 9)) {
		/* F-248 (0196): the drop terminal - the record's ctx names the
		 * EXIT FE singleton (the DEALLOCATE discard); no FQID. */
		drop = true;
		nf = sscanf(buf + 9, "%u %113s", &tbl_idx, keytok);
	} else if (!strncmp(buf, "add stats ", 10)) {
		stats = true;
		nf = sscanf(buf + 10, "%u %113s %lx", &tbl_idx, keytok, &fqid);
	} else {
		nf = sscanf(buf, "add %u %113s %lx", &tbl_idx, keytok, &fqid);
	}
	if (nf < 2) {
		mutex_unlock(&pcd->fe_lock);
		return -EINVAL;
	}

	/* Parse the hex key string into bytes. */
	for (k = keytok; k[0] && k[1]; k += 2) {
		int hi = fman_pcd_hexval(k[0]);
		int lo = fman_pcd_hexval(k[1]);

		if (hi < 0 || lo < 0 || key_size >= FMAN_EHASH_FLOW_KEY_MAX) {
			mutex_unlock(&pcd->fe_lock);
			return -EINVAL;
		}
		key[key_size++] = (u8)((hi << 4) | lo);
	}
	if (key_size == 0 || keytok[2 * key_size] != '\0') {
		mutex_unlock(&pcd->fe_lock);
		return -EINVAL;		/* odd-length or trailing junk */
	}

	t = fman_pcd_ehash_table_by_index(pcd, tbl_idx);
	if (!t) {
		mutex_unlock(&pcd->fe_lock);
		return -ENODEV;
	}

	enq_obj = list_first_entry_or_null(&pcd->fe_enq,
					   struct fman_pcd_fe_obj, node);
	if (!drop && !enq_obj) {
		mutex_unlock(&pcd->fe_lock);
		return -ENOENT;	/* fe_enq build first */
	}

	if (fman_pcd_ehash_foreign(t, key, key_size,
				   FMAN_PCD_FE_OWNER_DEBUGFS)) {
		mutex_unlock(&pcd->fe_lock);
		return -EEXIST;
	}

	/* F-248: the drop records point at the EXIT singleton instead. */
	err = fman_pcd_ehash_add_key_natwrap_dbgfs(t, key, key_size,
				     drop ? (u32)pcd->fe_exit_off :
					    (u32)enq_obj->muram_off, (u32)fqid,
				     stats, NULL, NULL, 0, NULL);

	if (!err) {
		/* F-177 (T-M3-R Phase 2 item 2): assert FMFP_EXTC[INV0] SYNC
		 * after the bucket-head publish, mirroring F-168's SYNC on
		 * FMBM_RCCB (RM S5.12.14.1: required after changing a live
		 * FMan-controller-walked structure, before dispatch into it
		 * is safe). Best-effort: a timeout is logged but does not
		 * fail the insert -- this is a diagnostic probe of whether
		 * the ehash bucket table needs the same nudge as AC_CC
		 * dispatch did, not a confirmed hardware requirement yet.
		 */
		struct fman *__f177_fman = fman_pcd_get_fman(pcd);

		if (__f177_fman) {
			/* Local constants, not F-167's FMAN_FPM_EXTC_* macros --
			 * those are #defined later in this file (near fe_arm's
			 * fops), after this insertion point, so they are not yet
			 * visible here. Matches F-168's own precedent of a
			 * self-contained local const for the same register.
			 */
			u32 __f177_extc;
			unsigned int __f177_polls;
			int __f177_err;

			__f177_err = fman_fpm_extc_sync(__f177_fman,
							 &__f177_extc,
							 &__f177_polls);
			if (__f177_err) {
				ehash_insert_sync_timeouts++;
				dev_warn(fman_get_dev(pcd->fman),
					 "fe_flow: F-177 FMFP_EXTC SYNC refused or failed (%d, polls=%u, fmfp_extc=0x%08x)\n",
					 __f177_err, __f177_polls, __f177_extc);
			} else {
				dev_dbg(fman_get_dev(pcd->fman),	/* F-265 */
					 "fe_flow: F-177 FMFP_EXTC SYNC cleared after %u poll(s)\n",
					 __f177_polls);
			}
		}
	}
	mutex_unlock(&pcd->fe_lock);

	return err ? err : count;
}

static const struct file_operations fman_pcd_fe_flow_fops = {
	.owner		= THIS_MODULE,
	.open		= fman_pcd_fe_flow_open,
	.read		= seq_read,
	.write		= fman_pcd_fe_flow_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};

/*
 * ---------------------------------------------------------------------------
 * FE-VM core, increment 3 - arch/fman-fe-ehash.md section 5: the EXT_HASH
 * Flow-Entry object (SDK t_ExtHashFe, FmPcdExternalHashTableSet builder).
 *
 * This is the genuine 28-byte external-hash FE that the FE_ENTER root AD
 * dispatches into.  On a hit it hands control to the MUX singleton (which
 * reads the per-flow head FE from the matched record's working store); on a
 * miss it hands control to the Exit singleton (dealloc).  It binds the DDR
 * bucket array (section 5 ehash table) to the FE VM:
 *
 *   word0 misc        = EXT_HASH type | contextOffsetInWS(0) [| aging | stats]
 *   word1             = hashMask:16 | (contextSize-1):8 | hashShift:8
 *   word2             = table bus-addr hi 16 [| LIODN, armed only]
 *   word3             = table bus-addr lo 32
 *   word4 missResult  = miss-result context MURAM offset (0 while dormant)
 *   word5 nextFEPtr   = HIT  link -> MUX singleton MURAM offset
 *   word6 missNextFE  = MISS link -> Exit singleton MURAM offset
 *
 * Ships DORMANT: the object is assembled and byte-verifiable against the M0
 * oracle (arch/fman-fe-ehash.md section 8.6 item 6) while the port is still
 * quiescent, but nothing dispatches a frame into it until the KeyGen scheme
 * is switched to AC_CC and the BMI CC root is pointed at the FE_ENTER root AD
 * (the M2 arm, D9-B, a separate explicitly-approved experiment).  word4
 * (missResult context) and the word2 LIODN are arming-time fields, zero here.
 * ---------------------------------------------------------------------------
 */
#define FMAN_FE_HASH_SIZE		28	/* t_ExtHashFe: 7 words */

#include "fman-pcd-fe-static-asserts.h"
#define FMAN_FE_HASH_CONTEXT_SIZE	256	/* FE_MAX_CONTEXT_SIZE */
/* word0 optional flags - 0 while dormant (no aging, no stats). */
#define FMAN_FE_HASH_UPDATE_TS		0x00020000
#define FMAN_FE_HASH_UPDATE_STATS	0x00010000

/*
 * Encode the t_ExtHashFe image into its MURAM slot (big-endian words).  The
 * table pointer (word2/word3) is the DDR bucket-array bus address - a full
 * physical address, NOT a MURAM offset - because the FE VM DMA-reads the
 * bucket array from DDR.  nextFEPtr/missNextFEPtr ARE MURAM offsets (gen_pool
 * offsets), matching the SDK "phys(FE) - physicalMuramBase" convention.
 */
static void fman_pcd_fe_hash_encode(struct muram_info *muram,
				    unsigned long fe_off,
				    const struct fman_pcd_ehash_table *t,
				    unsigned long mux_off,
				    unsigned long miss_off,
				    unsigned long miss_res_off)
{
	u32 __iomem *fe = (u32 __iomem *)
		(void *)(void *)fman_muram_offset_to_vbase(muram, fe_off);
	u64 tblphys = (u64)t->table_dma;

	iowrite32be(FMAN_FE_TYPE_EXT_HASH, fe + 0);		/* misc       */
	/* word1 = hashMask:16 | (contextSize-1):8 | hashShift:8, per
	 * arch/fman-microcode-210-programming-reference.md sec 7.2 (line
	 * 358 formula, line 638 worked example: word1=0x7fff0c00 decodes
	 * as hashMask=0x7fff, contextSize-1=0x0c, hashShift=0x00). A
	 * same-session hashShift<<24|contextSize<<16|hashMask "fix" was
	 * tried and reverted after checking this reference -- the
	 * original layout below is correct as written.
	 */
	iowrite32be(((u32)(t->hash_mask & 0xffff) << 16) |
		    ((u32)((t->key_size - 1) & 0xff) << 8) |
		    (u32)(t->hash_shift & 0xff), fe + 1);
	iowrite32be((u32)((tblphys >> 32) & 0xffff), fe + 2);	/* tbl hi     */
	iowrite32be((u32)(tblphys & 0xffffffff), fe + 3);	/* tbl lo     */
	iowrite32be((u32)miss_res_off, fe + 4);		/* missResult -> t_ExtHashResult */
	iowrite32be((u32)mux_off, fe + 5);			/* HIT  -> MUX  */
	iowrite32be((u32)miss_off, fe + 6);			/* MISS -> Exit */
}

/*
 * Build the EXT_HASH FE object from a FE-pool slot.  Requires the pool to be
 * engaged, the MUX/Exit singletons built, and at least one section-5 ehash
 * table set (the table the FE binds to).  Parked on the singletons list so
 * fe_pool teardown reclaims it; the dedicated _free returns the slot and
 * re-zeros the MURAM so pcd-snapshot gen_pool "used" returns to baseline.
 */
static int fman_pcd_fe_hash_build(struct fman_pcd *pcd)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);
	struct fman_pcd_ehash_table *t;
	struct fman_pcd_fe_obj *obj;

	if (!muram)
		return -ENXIO;
	if (pcd->fe_refcount == 0)
		return -ENXIO;			/* engage the pool first */
	if (pcd->fe_hash_off)
		return -EEXIST;
	if (!pcd->fe_mux_off || !pcd->fe_exit_off)
		return -ENXIO;			/* build the singletons first */
	t = list_last_entry_or_null(&pcd->fe_ehash_tables,
				     struct fman_pcd_ehash_table, node);
	if (!t)
		return -ENXIO;			/* set an ehash table first */

	obj = list_first_entry_or_null(&pcd->fe_available,
				       struct fman_pcd_fe_obj, node);
	if (!obj)
		return -ENOSPC;

	list_del(&obj->node);
		/* F-069: allocate 256B DDR miss context + 16B MURAM t_ExtHashResult */
	pcd->miss_ctx = dma_alloc_coherent(t->dev, 256, &pcd->miss_ctx_phys, GFP_KERNEL);
	if (!pcd->miss_ctx)
		return -ENOMEM;
	pcd->miss_res_off = fman_pcd_muram_alloc(pcd, 16);
	if (IS_ERR_VALUE(pcd->miss_res_off)) {
		dma_free_coherent(t->dev, 256, pcd->miss_ctx, pcd->miss_ctx_phys);
		pcd->miss_ctx = NULL;
		return -ENOMEM;
	}
	/* Write t_ExtHashResult: {LIODN=0|phys_hi, phys_lo, 0, 0} */
	{
		void __iomem *mr = (void __iomem *)(void *)(void *)fman_muram_offset_to_vbase(muram, pcd->miss_res_off);
		u32 plo = (u32)(pcd->miss_ctx_phys & 0xFFFFFFFF);
		u32 phi = (u32)((pcd->miss_ctx_phys >> 32) & 0xFFFF);
		iowrite32be(phi, mr + 0);
		iowrite32be(plo, mr + 4);
		iowrite32be(0, mr + 8);
		iowrite32be(0, mr + 12);
	}
	fman_pcd_fe_hash_encode(muram, obj->muram_off, t,
				pcd->fe_mux_off, pcd->fe_exit_off, pcd->miss_res_off);
	pcd->fe_hash_off = obj->muram_off;
	list_add_tail(&obj->node, &pcd->fe_singletons);
	return 0;
}

/* Inverse: re-zero the FE-hash MURAM and return its slot to the pool. */
static void fman_pcd_fe_hash_free(struct fman_pcd *pcd)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);
	struct fman_pcd_fe_obj *obj, *tmp;

	if (!pcd->fe_hash_off)
		return;
	list_for_each_entry_safe(obj, tmp, &pcd->fe_singletons, node) {
		if (obj->muram_off != pcd->fe_hash_off)
			continue;
		list_del(&obj->node);
		if (muram)
			memset_io((void __iomem *)
				  (void *)(void *)fman_muram_offset_to_vbase(muram,
							     obj->muram_off),
				  0, FMAN_PCD_FE_MAX_SIZE);
		list_add_tail(&obj->node, &pcd->fe_available);
		break;
	}
	/* F-187(hash-free-miss-res): release the miss-result allocations
	 * made by fe_hash_build -- the 16 B MURAM t_ExtHashResult and the
	 * 256 B DMA miss context. fe_hash_free previously returned only
	 * the FE object to the pool, leaking exactly 16 B MURAM + 256 B
	 * DMA per build/clear cycle (measured on .185, E26). The hash AD
	 * was already zeroed above (FMAN_PCD_FE_MAX_SIZE memset), so the
	 * missResult pointer reference is gone before we free the target.
	 */
	if (pcd->miss_res_off) {
		fman_pcd_muram_free(pcd, pcd->miss_res_off, 16);
		pcd->miss_res_off = 0;
	}
	if (pcd->miss_ctx) {
		struct fman_pcd_ehash_table *__t =
			list_last_entry_or_null(&pcd->fe_ehash_tables,
				struct fman_pcd_ehash_table, node);
		if (__t)
			dma_free_coherent(__t->dev, 256, pcd->miss_ctx,
					  pcd->miss_ctx_phys);
		pcd->miss_ctx = NULL;
	}
	pcd->fe_hash_off = 0;
}

static int fman_pcd_fe_hashfe_show(struct seq_file *s, void *unused)
{
	struct fman_pcd *pcd = s->private;
	struct muram_info *muram = fman_get_muram(pcd->fman);
	u32 __iomem *fe;
	unsigned int i;

	mutex_lock(&pcd->fe_lock);
	if (!muram || pcd->fe_refcount == 0) {
		seq_puts(s, "fe pool not engaged\n");
		mutex_unlock(&pcd->fe_lock);
		return 0;
	}
	if (!pcd->fe_hash_off) {
		seq_puts(s, "hash_fe    (not built)\n");
		mutex_unlock(&pcd->fe_lock);
		return 0;
	}
	fe = (u32 __iomem *)(void *)(void *)fman_muram_offset_to_vbase(muram, pcd->fe_hash_off);
	seq_printf(s, "hash_fe    off=0x%05lx ", pcd->fe_hash_off);
	for (i = 0; i < FMAN_FE_HASH_SIZE / 4; i++)
		seq_printf(s, "%08x ", ioread32be(fe + i));
	seq_puts(s, "\n");
	mutex_unlock(&pcd->fe_lock);
	return 0;
}

static int fman_pcd_fe_hashfe_open(struct inode *inode, struct file *file)
{
	return single_open(file, fman_pcd_fe_hashfe_show, inode->i_private);
}

static ssize_t fman_pcd_fe_hashfe_write(struct file *file,
					const char __user *ubuf,
					size_t count, loff_t *ppos)
{
	struct seq_file *s = file->private_data;
	struct fman_pcd *pcd = s->private;
	char buf[16];
	char *cmd;
	int err = 0;

	if (count == 0 || count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';
	cmd = strim(buf);

	mutex_lock(&pcd->fe_lock);
	if (fman_pcd_fe_debug_mutation_blocked_locked(pcd)) {
		mutex_unlock(&pcd->fe_lock);
		return -ESHUTDOWN;
	}
	if (pcd->fe_obs_armed) {
		pr_warn_ratelimited("fman_pcd: debugfs FE mutation refused; observer active\n");
		mutex_unlock(&pcd->fe_lock);
		return -EBUSY;
	}
	if (!strcmp(cmd, "build"))
		err = fman_pcd_fe_hash_build(pcd);
	else if (!strcmp(cmd, "clear"))
		fman_pcd_fe_hash_free(pcd);
	else
		err = -EINVAL;
	mutex_unlock(&pcd->fe_lock);

	return err ? err : count;
}

static const struct file_operations fman_pcd_fe_hashfe_fops = {
	.owner		= THIS_MODULE,
	.open		= fman_pcd_fe_hashfe_open,
	.read		= seq_read,
	.write		= fman_pcd_fe_hashfe_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};

/*
 * ---------------------------------------------------------------------------
 * FE-VM observation canary (0169) - make the EXT_HASH comparator's execution
 * observable from the host.
 *
 * The first-order question (decomp/experiments.md 2026-08-10 audit) is
 * whether a frame that reaches KeyGen ever enters the hashfe and produces a
 * comparator verdict, or is delivered straight to the tree's miss row (RSS
 * fall-through) without the FE chain dispatching.  pkt_count is NOT a valid
 * verdict signal here: the flow record is 256 B while the SDK stores stats
 * at +256 (MAX_EN_EHASH_EXT_ENTRY_SIZE=320) and the hashfe word0 carries no
 * UPDATE_STATS flag, so the record counters can never move even on a true
 * HIT (and setting the flag would make the FE-VM write past the record).
 *
 * Instead the canary redirects the hashfe's own dispositions - nextFEPtr
 * (w5, HIT) and missNextFEPtr (w6, MISS) - at two freshly built ENQ FEs
 * targeting caller-supplied FQIDs, saving the originals (MUX/EXIT) for a
 * byte-exact restore.  Counting frames at each canary FQ yields the verdict:
 *
 *   miss-canary count > 0  -> frame REACHED the hashfe and took the MISS
 *                             path (comparator ran, no match)
 *   hit-canary  count > 0  -> comparator HIT
 *   both 0, rx tracks spc  -> frame never dispatched to the FE chain
 *                             (the FE_ENTER/hashfe entry gap)
 *
 * FQIDs are supplied by the caller (kernel RX FQs of idle ports are the
 * natural countable targets; eth3 RX FQ 0x200 works without a wire peer).
 * The canary FEs are pool slots parked on fe_singletons so teardown
 * reclaims them.  Readback-verified per S6 §10.2.
 * ---------------------------------------------------------------------------
 */

/* Build one canary ENQ FE (type ENQ, FQID flag, chain terminates). */
static int fman_pcd_fe_obs_enq_one(struct fman_pcd *pcd, u32 fqid,
				   unsigned long *out_off)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);
	struct fman_pcd_fe_context_params c = {};
	struct fman_pcd_fe_params p;
	struct fman_pcd_fe_obj *obj;

	if (!muram || pcd->fe_refcount == 0)
		return -ENXIO;
	if (fqid & ~FMAN_FE_ENQ_NIA_MASK)
		return -EINVAL;		/* FQIDs are 24-bit */

	obj = list_first_entry_or_null(&pcd->fe_available,
				       struct fman_pcd_fe_obj, node);
	if (!obj)
		return -ENOSPC;

	memset(&p, 0, sizeof(p));
	p.type = FMAN_FE_TYPE_ENQ;
	p.flags = FMAN_FE_ENQ_FQID;
	p.nia = fqid;			/* word1: 24-bit target FQID */
	p.next_fe_off = 0;		/* chain terminates at the enqueue */
	fman_pcd_fe_build(muram, obj->muram_off, &p);
	/* ENQ context at bytes 8-15: (rspid<<24)|fqid, ppid<<16. */
	c.type = FMAN_FE_TYPE_ENQ;
	c.u.enq.fqid = fqid;
	fman_pcd_fe_context_build((void __iomem *)
				  (void *)(void *)fman_muram_offset_to_vbase(muram,
							     obj->muram_off),
				  FMAN_FE_ENQ_CTX_OFF, &c);
	*out_off = obj->muram_off;
	/* F-184: obj came from list_first_entry_or_null(), which does NOT
	 * unlink -- list_del is required before list_add_tail, exactly as
	 * every other fe_available consumer in this file does (singletons,
	 * enq, hashfe builders). Without it the node stays on fe_available
	 * and the add is a double-add: CONFIG_DEBUG_LIST BUGs at
	 * lib/list_debug.c:35, panicking the kernel on every fe_obs arm.
	 * Reproduced twice on .185 (2026-08-12): trace
	 * fman_pcd_fe_obs_enq_one -> __list_add_valid_or_report, panic=60
	 * reboot both times.
	 */
	list_del(&obj->node);
	list_add_tail(&obj->node, &pcd->fe_singletons);
	return 0;
}

/* Inverse: re-zero the canary FE's MURAM and return its slot to the pool. */
static void fman_pcd_fe_obs_free_one(struct fman_pcd *pcd,
				     unsigned long off)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);
	struct fman_pcd_fe_obj *obj, *tmp;

	list_for_each_entry_safe(obj, tmp, &pcd->fe_singletons, node) {
		if (obj->muram_off != off)
			continue;
		list_del(&obj->node);
		if (muram)
			memset_io((void __iomem *)
				  (void *)(void *)fman_muram_offset_to_vbase(muram, off),
				  0, FMAN_PCD_FE_MAX_SIZE);
		list_add_tail(&obj->node, &pcd->fe_available);
		break;
	}
}

static int fman_pcd_fe_obs_arm(struct fman_pcd *pcd, unsigned int port_id,
			       u32 hit_fqid, u32 miss_fqid)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);
	u32 __iomem *fe;
	u32 saved_hit, saved_miss;
	unsigned long hit_off = 0, miss_off = 0;
	int err;

	if (pcd->fe_obs_armed)
		return -EBUSY;
	if (pcd->fe_refcount == 0 || !pcd->fe_hash_off)
		return -ENXIO;		/* pool + hashfe required */
	/* NB: no per-port armed check here — the armed-port representation
	 * is rewritten by the F-107 fixup (u8 fe_armed_port -> bitmap
	 * fe_port_armed) which runs AFTER the patch stack; referencing
	 * either name would dangle in the other tree.  fe_hash_off (built
	 * only when a port is armed) is the authoritative guard. */
	if (!muram)
		return -ENXIO;
	if ((hit_fqid & ~FMAN_FE_ENQ_NIA_MASK) ||
	    (miss_fqid & ~FMAN_FE_ENQ_NIA_MASK))
		return -EINVAL;

	fe = (u32 __iomem *)(void *)(void *)fman_muram_offset_to_vbase(muram,
						      pcd->fe_hash_off);
	saved_hit = ioread32be(fe + 5);
	saved_miss = ioread32be(fe + 6);

	err = fman_pcd_fe_obs_enq_one(pcd, hit_fqid, &hit_off);
	if (err)
		return err;
	err = fman_pcd_fe_obs_enq_one(pcd, miss_fqid, &miss_off);
	if (err) {
		fman_pcd_fe_obs_free_one(pcd, hit_off);
		return err;
	}

	iowrite32be((u32)hit_off, fe + 5);
	iowrite32be((u32)miss_off, fe + 6);
	/* Readback (S6 §10.2): restore on mismatch, nothing committed. */
	if (ioread32be(fe + 5) != (u32)hit_off ||
	    ioread32be(fe + 6) != (u32)miss_off) {
		iowrite32be(saved_hit, fe + 5);
		iowrite32be(saved_miss, fe + 6);
		fman_pcd_fe_obs_free_one(pcd, hit_off);
		fman_pcd_fe_obs_free_one(pcd, miss_off);
		return -EIO;
	}

	pcd->fe_obs_hit_off = hit_off;
	pcd->fe_obs_miss_off = miss_off;
	pcd->fe_obs_saved_hit = saved_hit;
	pcd->fe_obs_saved_miss = saved_miss;
	pcd->fe_obs_hit_fqid = hit_fqid;
	pcd->fe_obs_miss_fqid = miss_fqid;
	pcd->fe_obs_armed = true;
	pr_info("fman_pcd fe_obs: port 0x%02x CANARY hit->0x%05lx(fq 0x%x) "
		"miss->0x%05lx(fq 0x%x)\n", port_id, hit_off, hit_fqid,
		miss_off, miss_fqid);
	return 0;
}

static int fman_pcd_fe_obs_disarm(struct fman_pcd *pcd, unsigned int port_id)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);
	u32 __iomem *fe;

	if (!pcd->fe_obs_armed)
		return 0;
	if (!muram)
		return -EINVAL;

	if (!pcd->fe_refcount || !pcd->fe_hash_off) {
		pr_err("fman_pcd: observer pool or hash missing; disarm refused\n");
		return -ESHUTDOWN;
	}

	fe = (u32 __iomem *)(void *)(void *)fman_muram_offset_to_vbase(muram,
						      pcd->fe_hash_off);
	iowrite32be(pcd->fe_obs_saved_hit, fe + 5);
	iowrite32be(pcd->fe_obs_saved_miss, fe + 6);
	if (ioread32be(fe + 5) != pcd->fe_obs_saved_hit ||
	    ioread32be(fe + 6) != pcd->fe_obs_saved_miss)
		return -EIO;	/* leave armed state for inspection */
	fman_pcd_fe_obs_free_one(pcd, pcd->fe_obs_hit_off);
	fman_pcd_fe_obs_free_one(pcd, pcd->fe_obs_miss_off);
	pcd->fe_obs_armed = false;
	pr_info("fman_pcd fe_obs: port 0x%02x canary DISARMED\n", port_id);
	return 0;
}

static int fman_pcd_fe_obs_show(struct seq_file *s, void *unused)
{
	struct fman_pcd *pcd = s->private;
	struct muram_info *muram = fman_get_muram(pcd->fman);
	u32 __iomem *fe;
	unsigned int i;

	mutex_lock(&pcd->fe_lock);
	if (!muram || pcd->fe_refcount == 0) {
		seq_puts(s, "fe pool not engaged\n");
		mutex_unlock(&pcd->fe_lock);
		return 0;
	}
	seq_printf(s, "armed:       %s\n", pcd->fe_obs_armed ? "YES" : "NO");
	seq_printf(s, "hash_fe off: 0x%05lx\n", pcd->fe_hash_off);
	if (pcd->fe_obs_armed) {
		seq_printf(s, "canary hit:  off=0x%05lx fqid=0x%x\n",
			   pcd->fe_obs_hit_off, pcd->fe_obs_hit_fqid);
		seq_printf(s, "canary miss: off=0x%05lx fqid=0x%x\n",
			   pcd->fe_obs_miss_off, pcd->fe_obs_miss_fqid);
		seq_printf(s, "saved w5:    0x%08x  saved w6: 0x%08x\n",
			   pcd->fe_obs_saved_hit, pcd->fe_obs_saved_miss);
	}
	if (pcd->fe_hash_off) {
		fe = (u32 __iomem *)(void *)(void *)fman_muram_offset_to_vbase(muram,
							      pcd->fe_hash_off);
		seq_puts(s, "hashfe:      ");
		for (i = 0; i < FMAN_FE_HASH_SIZE / 4; i++)
			seq_printf(s, "%08x ", ioread32be(fe + i));
		seq_puts(s, "\n");
	}
	mutex_unlock(&pcd->fe_lock);
	seq_puts(s, "verbs: arm <port_hex> <hit_fqid_hex> <miss_fqid_hex> | disarm <port_hex>\n");
	return 0;
}

static int fman_pcd_fe_obs_open(struct inode *inode, struct file *file)
{
	return single_open(file, fman_pcd_fe_obs_show, inode->i_private);
}

static ssize_t fman_pcd_fe_obs_write(struct file *file,
				     const char __user *ubuf,
				     size_t count, loff_t *ppos)
{
	struct seq_file *s = file->private_data;
	struct fman_pcd *pcd = s->private;
	unsigned int port_id = 0, hit_fqid = 0, miss_fqid = 0;
	char buf[64];
	char *cmd;
	int err;

	if (count == 0 || count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';
	cmd = strim(buf);

	mutex_lock(&pcd->fe_lock);
	if (fman_pcd_fe_debug_mutation_blocked_locked(pcd)) {
		mutex_unlock(&pcd->fe_lock);
		return -ESHUTDOWN;
	}
	if (!strncmp(cmd, "disarm", 6)) {
		if (sscanf(cmd, "disarm %x", &port_id) != 1)
			err = -EINVAL;
		else
			err = fman_pcd_fe_obs_disarm(pcd, port_id);
	} else if (!strncmp(cmd, "arm", 3)) {
		if (sscanf(cmd, "arm %x %x %x", &port_id, &hit_fqid,
			   &miss_fqid) != 3)
			err = -EINVAL;
		else
			err = fman_pcd_fe_obs_arm(pcd, port_id, hit_fqid,
						  miss_fqid);
	} else {
		err = -EINVAL;
	}
	mutex_unlock(&pcd->fe_lock);

	return err ? err : count;
}

static const struct file_operations fman_pcd_fe_obs_fops = {
	.owner		= THIS_MODULE,
	.open		= fman_pcd_fe_obs_open,
	.read		= seq_read,
	.write		= fman_pcd_fe_obs_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};

/*
 * Build FE-VM runtime contexts after the full dormant chain is assembled.
 * Called by fe_arm engage before reprogramming KeyGen/BMI.
 * Contexts live in each FE object's MURAM working-store area.
 */
static __maybe_unused void fman_pcd_fe_build_contexts(struct fman_pcd *pcd)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);
	struct fman_pcd_fe_obj *enq;
	void __iomem *fe;

	if (!muram)
		return;

	/* The HIT context is built in the separate per-flow DMA buffer by
	 * fman_pcd_ehash_add_key().  enq->muram_off points at the ENQ FE
	 * descriptor, whose word 3 is the next-FE offset; do not write context
	 * words into that descriptor.
	 */
	enq = list_first_entry_or_null(&pcd->fe_enq,
				       struct fman_pcd_fe_obj, node);

	/* MUX context: HIT -> ENQ */
	if (pcd->fe_mux_off && enq) {
		fe = (void *)(void *)fman_muram_offset_to_vbase(muram, pcd->fe_mux_off);
		/* F-054+F-055: MUX AD word 1 = next-FE offset.
		 * AD+0 overwriting the type header, crashing hardware. */
		iowrite32be(FMAN_FE_TYPE_MUX | (u32)pcd->fe_transition_off, fe);	/* F-153: MUX -> TRANSITION (was -> ENQ) */
	}

	/* Transition: MISS -> Exit (deallocate) */
	if (pcd->fe_transition_off && pcd->fe_exit_off) {
		fe = (void *)(void *)fman_muram_offset_to_vbase(muram,
					pcd->fe_transition_off);
		/* F-054: Transition AD word 1 = next-AD offset.
		 * Same context_build corruption bug as MUX. */
		iowrite32be((u32)enq->muram_off, (u32 __iomem *)fe + 1);	/* F-153: TRANSITION -> ENQ (was -> EXIT) */
	}
}


/*
 * Free the CONT_LOOKUP scaffold MURAM blocks allocated by fe_arm engage.
 * NULL-safe — callable with all-zero offsets (no-op).
 */
static void fman_pcd_fe_arm_free_scaffold(struct fman_pcd *pcd)
{
	/* F-139: Scaffold is now per-port, freed in fman_pcd_fe_port_del().
	 * This function is retained as a no-op for any legacy callers.
	 */
}

/*
 * fe_arm - arm the FE-VM datapath on a single FMan RX port (Phase 1
 * D9-B, patch 0132).  Reprograms the port's KGSE scheme to next_engine=CC
 * with KGSE_CCBS = FE_ENTER root-AD offset and sets the BMI fmbm_rccb, via
 * the KeyGen helpers in fman_pcd_kg.c (HW-proven KGSE_CCBS approach, 0118).
 * eth3 / hw port 0x10 only in practice.  The node lives here (not in a
 * separate TU) so it can read pcd->fe_refcount / pcd->fe_root_ad_off
 * directly - struct fman_pcd is private to this file.
 *
 * Verbs:  engage <port_hex> <fe_enter_off_hex> [miss_fqid_hex]  |  disengage <port_hex>
 */

/*
 * Typed engage — called by both the debugfs wrapper and the exported
 * fman_pcd_fe_engage() (0153).  No string parsing.
 */
static int fman_pcd_fe_verify_internal(struct fman_pcd *pcd, u8 hw_port_id);

/* F-255: FE key profiles. ekfc is what kg_port_arm_fe() programs; for
 * ROUTED it is only the non-zero trigger, F-224 then replaces it with the
 * dual-lane GECs (ekfc_only false). */
static const struct {
	u32  ekfc;
	bool ekfc_only;
	u8   key_size;
} fman_pcd_fe_profiles[FMAN_PCD_FE_PROFILE_NR] = {
	[FMAN_PCD_FE_PROFILE_ROUTED] = { 0x801C0006, false,
					 FMAN_PCD_FE_ROUTED_KEY_SIZE }, /* F-259 */
	[FMAN_PCD_FE_PROFILE_L2_DA]  = { 0x74000000 /* KG_SCH_KN_MACDST|MACSRC|TCI1|ETYPE */,
					 true, FMAN_PCD_FE_L2_DA_KEY_SIZE },
};

/* F-262: vendor advanced-offload RX-port triple for an engaged port (see
 * fman_port_adv_offload()); the microcode IP fragmenter needs it. Applied
 * on engage, restored on disengage. */
static int fman_pcd_fe_adv_offload(struct fman_pcd *pcd, u8 hw_port_id,
				   bool on)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);
	struct fman_port *port = fman_port_lookup_rx(pcd->fman, hw_port_id);
	u32 off = port ? fman_port_get_params_page(port) : 0;

	if (!muram || !off)
		return -ENODEV;
	return fman_port_adv_offload(port, (void __iomem *)(void *)
				     fman_muram_offset_to_vbase(muram, off),
				     on);
}

static u8 fman_pcd_fe_port_profile(struct fman_pcd *pcd, u8 hw_port_id)
{
	return (pcd && hw_port_id < ARRAY_SIZE(pcd->fe_port_profile)) ?
		pcd->fe_port_profile[hw_port_id] : FMAN_PCD_FE_PROFILE_ROUTED;
}

bool fman_pcd_fe_port_ekfc_only(struct fman_pcd *pcd, u8 hw_port_id)
{
	return fman_pcd_fe_profiles[fman_pcd_fe_port_profile(pcd, hw_port_id)].ekfc_only;
}

/*
 * A failed arm may have made FE dispatch live. Stop admitting RX work where
 * possible, but retain every allocation: a port stop is not a walker barrier.
 */
static void fman_pcd_fe_fault_arm(struct fman_pcd *pcd, u8 port_id,
				  bool kg_programming_started)
{
	struct fman *fman;
	struct fman_port *rxport;
	int err;

	set_bit(port_id, pcd->fe_port_faulted);
	if (!kg_programming_started) {
		pr_err("fman_pcd: FE arm failed before KG programming on port 0x%02x; state retained\n",
		       port_id);
		return;
	}
	fman = fman_pcd_get_fman(pcd);
	rxport = fman ? fman_port_lookup_rx(fman, port_id) : NULL;
	if (!rxport) {
		pr_err("fman_pcd: failed FE arm on port 0x%02x; RX port unavailable, hardware may remain active\n",
		       port_id);
		return;
	}
	err = fman_port_disable(rxport);
	if (err)
		pr_err("fman_pcd: failed FE arm on port 0x%02x; RX stop uncertain (%d)\n",
		       port_id, err);
}

static int __fman_pcd_fe_arm_engage(struct fman_pcd *pcd,
				    unsigned int port_id,
				    unsigned long fe_enter_off,
				    unsigned int miss_fqid,
				    u32 ekfc,
				    const struct fman_pcd_plcr_hw_profile *punt)
{
	u8 saved_engine = 0;
	bool kg_programming_started = false;
	int err;

	if (port_id < 0x08 || port_id >= 0x28)
		return -EINVAL;
	if (pcd->fe_arming_v4_table || test_bit(port_id, pcd->fe_port_faulted))
		return -ESHUTDOWN;
	{
		struct muram_info *muram = fman_get_muram(pcd->fman);

		if (!muram) {
			pr_err("fman_pcd: FE arm has no MURAM; engage refused\n");
			return -ENXIO;
		}
		{
			unsigned long gro, mto, ato;

			gro = fman_pcd_muram_alloc(pcd, 256);
			mto = fman_pcd_muram_alloc(pcd, 64);
			ato = fman_pcd_muram_alloc(pcd, 32);
			if (IS_ERR_VALUE(gro) || IS_ERR_VALUE(mto) ||
			    IS_ERR_VALUE(ato)) {
				/*
				 * F-125: unwind the partial allocation. The old
				 * code only guarded the *use* of these offsets, so
				 * whichever of the three succeeded was stranded for
				 * the lifetime of the module.
				 */
				if (!IS_ERR_VALUE(gro))
					fman_pcd_muram_free(pcd, gro, 256);
				if (!IS_ERR_VALUE(mto))
					fman_pcd_muram_free(pcd, mto, 64);
				if (!IS_ERR_VALUE(ato))
					fman_pcd_muram_free(pcd, ato, 32);
				pr_warn("fman_pcd fe_arm: FE_ENTER scaffold alloc failed (needs 352 B of PCD MURAM)\n");
				return -ENOMEM;
			}
			if (1) {
				void __iomem *c;

				c = (void __iomem *)
					(void *)(void *)fman_muram_offset_to_vbase(muram, gro);
								/* F-185(vendor-node): the 210.10.1 CC engine's CONT_LOOKUP
				 * path is the enhanced external-hash machine -- it parses
				 * the 16B AD at RCCB+CCOBASE*16 as an en_exthash_node
				 * VARIANT B (Ghidra decode E23, 2026-08-12; .106 row
				 * confirmed 4 ways). F-183's RM-8.7.4.1 group AD parses
				 * as garbage-as-node (miss_action DONE, keysize 0,
				 * table_base = MURAM-off-as-DDR, pool out of range) ->
				 * frames terminated with no disposition (E23 root
				 * cause). Write the vendor node: HIT = the DDR entry's
				 * opcode script ENQUEUE_PKT -> param.fqid (F-181/F-182
				 * records); MISS = word3 NIA, patched by arm_fe
				 * (KG-direct|CC_EN|scheme, byte-exact the .106
				 * 0x0048030x encoding). Needs the fe_ehash table +
				 * fe_int_buf pool; without them fall back to the
				 * numKeys=0 miss-enq group (production pass-through).
				 */
				{
					/* F-220(arm-alloc): allocate THIS port's own routed-IPv4
					 * table (identical mask/key_size/shift to the global
					 * template) and stash it for hand-off to fe_port_set.
					 * list_last_entry is the just-appended table (list_add_tail;
					 * engage-serialized). Failure aborts before dispatch.
					 * Declared-after-nothing: this reuses the existing et decl
					 * line as the anchor and inserts the alloc immediately after
					 * it, keeping all declarations before statements.
					 */
					struct fman_pcd_ehash_table *et;

					/* F-291: per-port table allocation must succeed before dispatch. */
					err = fman_pcd_ehash_table_set(pcd, 0x7FFF,
						fman_pcd_fe_profiles[fman_pcd_fe_port_profile(pcd, (u8)port_id)].key_size,
						0);
					if (err) {
						fman_pcd_muram_free(pcd, gro, 256);
						fman_pcd_muram_free(pcd, mto, 64);
						fman_pcd_muram_free(pcd, ato, 32);
						pr_warn("fman_pcd fe_arm: port 0x%02x per-port table allocation failed: %d\n",
							port_id, err);
						return err;
					}
					pcd->fe_arming_v4_table =
						list_last_entry(&pcd->fe_ehash_tables,
							struct fman_pcd_ehash_table, node);
					pcd->fe_arming_port_id = (u8)port_id;
					et = pcd->fe_arming_v4_table;
					et->per_port = true;	/* F-321 */
					dev_info(fman_get_dev(pcd->fman),
						 "fman_pcd: F-220 per-port v4 table for port 0x%02x DDR %pad\n",
						 port_id, &et->table_dma);

					if (et && pcd->fe_int_buf_off) {
						u64 tb = (u64)et->table_dma;

						/* F-186(enque-miss): word0 bits[31:30] = 0b10 =
						 * EN_EHASH_MISS_ACTION_ENQUE (E25, 2026-08-12): word3
						 * is then an fqid and the miss is a DIRECT enqueue --
						 * loop-free. F-185's 0b01 (NIA) made word3 a
						 * KG-direct NIA which INFINITELY LOOPS on an empty
						 * bucket on 210.10.1 (~4.5M class/sec, no hop limit,
						 * no stall; KG-direct to a foreign scheme instead =
						 * FM_FD_ERR_NO_SCHEME 0x00004000 -> error FQ). The
						 * fallback RM group form is untouched (not a node).
						 */
						iowrite32be((2U << 30) |
							    ((u32)(et->key_size & 0x3f) << 24) |
							    (4U << 20) |
							    ((u32)(et->hash_shift & 0x7) << 16) |
							    ((u32)(tb >> 32) & 0xffU), c + 0);
						iowrite32be((u32)(tb & 0xffffffffU), c + 4);
						iowrite32be(((u32)((pcd->fe_int_buf_off >> 8) &
								   0xffffU) << 16) |
							    (0x80U << 4) |
							    (u32)(et->hash_mask_bits & 0xfU),
							    c + 8);
						/* word3 = miss NIA: patched by arm_fe via
						 * fman_pcd_fe_node_set_miss_nia() before the
						 * EXTC SYNC in fman_port_set_cc_base().
						 */
						iowrite32be(0, c + 12);
						/* F-210(v6-node): when v6 is enabled, also write
						 * table1's (38-byte, F-140) en_exthash_node at
						 * c+16 = gro+16 (CCOBASE=1). The v6 scheme
						 * (F-211, cc_base_offset=1 -> KGSE_MODE
						 * 0x81000006 via F-209) dispatches to this node.
						 * Same VARIANT-B encoding as table0 above; word3
						 * (v6 miss NIA) patched by F-211's v6 arm. gro is
						 * a 256-byte alloc so gro+16..+28 is in-bounds.
						 * Silicon-proven 2026-08-19 (exp-ccobase).
						 */
						/* F-226(no-gro16): dual-lane 46B key uses ONE
						 * match-all scheme at CCOBASE 0, so v6 rides the
						 * gro+0 per-port node above like v4. The CCOBASE=1
						 * gro+16 node (-> 38B table1) is never selected and
						 * is no longer written. */
					} else {
						iowrite32be((0U << 24) | (mto & 0xFFFFFF), c + 0);
						iowrite32be((ato & 0xFFFFFF), c + 4);
						iowrite32be(0x4F000000, c + 8);
						iowrite32be(0, c + 12);
						c = (void __iomem *)
							(void *)(void *)fman_muram_offset_to_vbase(muram, ato);
						iowrite32be((u32)miss_fqid, c + 0);
						iowrite32be(0, c + 4);
						iowrite32be(0, c + 8);
						iowrite32be(0, c + 12);
					}
				}
				/* F-185: RCCB always points at gro (node or group). */
				fe_enter_off = gro;

				pcd->fe_scaffold_gro = gro;
				pcd->fe_scaffold_mto = mto;
				pcd->fe_scaffold_ato = ato;
			}
		}
	}

	/*
	 * F-180: FE_ENTER ALLOCATE requires a valid FM_CTL params page.
	 * The production path (fman_pcd_fe_engage) ensures it before
	 * calling us, but the debugfs fe_arm harness does not — without
	 * it, ALLOCATE performs RMW bookkeeping at MURAM offset 0 and
	 * carves per-frame workspaces at garbage offsets, corrupting
	 * MURAM cumulatively (permanent port RX wedge after frame 1).
	 * Idempotent: no-op when the port already has a params page
	 * (F-072, patch 0164).
	 */
	{
		struct fman *fman = fman_pcd_get_fman(pcd);
		struct fman_port *rxport = fman_port_lookup_rx(fman,
							       (u8)port_id);

		if (!rxport) {
			fman_pcd_fe_fault_arm(pcd, (u8)port_id, false);
			return -ENODEV;
		}
		err = fman_pcd_port_ensure_params_page(pcd, rxport);
		if (err) {
			fman_pcd_fe_fault_arm(pcd, (u8)port_id, false);
			return err;
		}
	}

	/* C2 readback gate (F-008): validate MURAM before KG arm.
	 * Catches silent-write defects before frames hit silicon. */
	{		int _verify_err = fman_pcd_fe_verify_internal(pcd, (u8)port_id);
		if (_verify_err) {
			pr_err("fman_pcd: arm_engage 0x%02x ABORTED — verify failed\n",
			       (u8)port_id);
			fman_pcd_fe_fault_arm(pcd, (u8)port_id, false);
			return _verify_err;
		}	}

	/* F-291: publish a verified per-port workspace before KG dispatch. */
	err = fman_pcd_fe_port_set(pcd, (u8)port_id);
	if (err) {
		fman_pcd_fe_fault_arm(pcd, (u8)port_id, false);
		return err;
	}

		err = fman_pcd_kg_port_arm_fe(pcd, (u8)port_id,
				      (u32)fe_enter_off, &saved_engine, ekfc,
				      &kg_programming_started, punt);
	if (err) {
		if (punt && !kg_programming_started) {
			int cleanup = fman_pcd_fe_port_del(pcd, (u8)port_id);

			if (!cleanup)
				return err;
			pr_err("fman_pcd: FE port 0x%02x punt arm failed (%d), workspace cleanup failed (%d)\n",
			       port_id, err, cleanup);
			err = cleanup;
		}
		fman_pcd_fe_fault_arm(pcd, (u8)port_id, kg_programming_started);
		/*
		 * F-125: release the scaffold we just built. Returning with
		 * pcd->fe_scaffold_* still populated meant the next engage
		 * re-entered the fe_enter_off == 0 path and OVERWROTE those
		 * fields, orphaning this triple permanently — 304 bytes per
		 * failed attempt, monotonic, reclaimable only by reboot.
		 *
		 * Freed unconditionally: the scaffold is single-owner in this
		 * driver — __fman_pcd_fe_arm_disengage() already releases it for
		 * whichever port disengages, without a per-port guard — so a
		 * failed arm has no other owner to protect. An earlier revision
		 * guarded on pcd->fe_armed_port, but that member does not exist
		 * in the staged tree and broke the build (run 30238415728).
		 */
		/* F-139: scaffold now freed in fe_port_del */
		return err;
	}

	set_bit(port_id, pcd->fe_port_armed);	/* F-107: per-port engagement guard */
	pcd->fe_miss_fqid = miss_fqid;
	/* F-096 / 0146: Build FE-VM runtime contexts so MUX can
	 * read its next-FE pointer from the working store.
	 * Without this, the FE-VM parks on first frame under load.
	 */
	fman_pcd_fe_build_contexts(pcd);

	/* F-185(engaged-dmesg): vendor AC_CC + VARIANT B node model. */
	pr_info("fman_pcd fe_arm: port 0x%02x ENGAGED (AC_CC vendor-node)\n", port_id);
	return 0;
}

/* F-185(miss-nia-setter): write word3 (miss NIA) of the vendor node
 * at node_off. No-op unless the node form was built (ehash table
 * present) -- the fallback RM group needs word3 = 0. Called from
 * arm_fe after scheme-id resolution, before fman_port_set_cc_base()
 * asserts EXTC SYNC.
 */
void fman_pcd_fe_node_set_miss_nia(struct fman_pcd *pcd, u32 node_off,
				   u32 nia)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);
	void __iomem *nd;

	if (!muram || !node_off || list_empty(&pcd->fe_ehash_tables))
		return;
	nd = (void __iomem *)(void *)
		(void *)fman_muram_offset_to_vbase(muram, node_off);
	iowrite32be(nia, nd + 12);
}

/* F-332: program row-0 en_exthash_node miss action to EN_EHASH_MISS_ACTION_NIA
 * (w0[31:30]=0b01) -> 0x00480100 | rss_sid (4-core direct-enqueue RSS).
 * Writes w3 before w0 and verifies both by readback.
 */
static int fman_pcd_fe_node_set_miss_action(struct fman_pcd *pcd,
						 u32 node_off, u32 nia)
{
	struct muram_info *muram;
	void __iomem *nd;
	u32 w0, w0_new, w3;

	if (!pcd || !pcd->fman || !node_off)
		return -EINVAL;
	muram = fman_get_muram(pcd->fman);
	if (!muram || list_empty(&pcd->fe_ehash_tables) || !pcd->fe_int_buf_off)
		return 0;
	nd = (void __iomem *)(void *)fman_muram_offset_to_vbase(muram, node_off);
	w0 = ioread32be(nd + 0);
	if ((w0 & 0xC0000000U) != (2U << 30) &&
	    (w0 & 0xC0000000U) != (1U << 30))
		return -EINVAL;
	w3 = nia;
	w0_new = (w0 & ~0xC0000000U) | (1U << 30);
	iowrite32be(w3, nd + 12);
	iowrite32be(w0_new, nd + 0);
	if (ioread32be(nd + 12) != w3 || ioread32be(nd + 0) != w0_new) {
		pr_err("fman_pcd: F-332 node @0x%x miss NIA readback mismatch\n",
		       node_off);
		return -EIO;
	}
	return 0;
}

int fman_pcd_fe_node_set_miss_kg(struct fman_pcd *pcd, u32 node_off,
				 u8 rss_sid)
{
	if (rss_sid >= FM_KG_MAX_NUM_OF_SCHEMES)
		return -EINVAL;
	return fman_pcd_fe_node_set_miss_action(pcd, node_off, 0x00480100U | rss_sid);
}

/* F-352: absolute profile, not the per-port FMPL_PMR window. */
#define FE_MISS_PLCR_NIA	0x004C8000U

int fman_pcd_fe_prepare_punt(struct fman_pcd *pcd, u8 port_id, u32 node_off,
			    u8 rss_sid,
			    const struct fman_pcd_plcr_hw_profile *punt,
			    bool *unowned)
{
	struct fman_pcd_plcr_hw_profile hw = *punt;
	struct fman_pcd_fe_port *fp;
	int err;

	lockdep_assert_held(&pcd->fe_lock);
	*unowned = false;
	fp = fman_pcd_fe_port_find(pcd, port_id);
	if (!fp || !node_off || fp->scaffold_gro != node_off ||
	    !pcd->fe_int_buf_off || list_empty(&pcd->fe_ehash_tables))
		return -ENXIO;
	if (test_bit(port_id, pcd->fe_port_armed) || fp->miss_plcr_profile_id)
		return -EBUSY;
	if (rss_sid >= FM_KG_MAX_NUM_OF_SCHEMES)
		return -EINVAL;

	hw.next_nia = 0x00480100U | rss_sid;
	err = fman_pcd_plcr_alloc_punt(pcd, port_id, &hw, &fp->miss_plcr_profile_id);
	if (err) {
		*unowned = !fp->miss_plcr_profile_id;
		return err;
	}
	return fman_pcd_fe_node_set_miss_action(pcd, node_off,
					       FE_MISS_PLCR_NIA | fp->miss_plcr_profile_id);
}

int fman_pcd_fe_retire_punt(struct fman_pcd *pcd, u8 port_id)
{
	struct fman_pcd_fe_port *fp;
	int err;

	lockdep_assert_held(&pcd->fe_lock);
	fp = fman_pcd_fe_port_find(pcd, port_id);
	if (!fp || !fp->miss_plcr_profile_id)
		return 0;

	/* The caller has detached every MISS producer and cleared RCCB. A SYNC
	 * issued now stalls until all FPM tasks ahead of it finish (RM 5.7.2),
	 * so no old frame is left between PLCR and the secondary RSS SID. BMI
	 * BSY proves nothing here because RX stays enabled. On failure keep
	 * the profile and the SID.
	 */
	err = fman_pcd_fe_teardown_sync(pcd);
	if (err)
		return err;
	err = fman_pcd_plcr_destroy_punt(pcd, port_id, fp->miss_plcr_profile_id);
	if (!err)
		fp->miss_plcr_profile_id = 0;
	return err;
}

int fman_pcd_fe_punt_read_counters(struct fman *fm, u8 port_id, u8 *profile_id,
				  u32 *green, u32 *yellow, u32 *red)
{
	struct fman_pcd_fe_port *fp;
	struct fman_pcd *pcd;
	int err = -ENOENT;

	if (!fm || !profile_id)
		return -EINVAL;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -ENXIO;
	mutex_lock(&pcd->fe_lock);
	fp = fman_pcd_fe_port_find(pcd, port_id);
	if (fp && fp->miss_plcr_profile_id) {
		*profile_id = fp->miss_plcr_profile_id;
		if (test_bit(port_id, pcd->fe_port_faulted))
			err = -ESHUTDOWN;
		else
			err = fman_pcd_plcr_read_counters(pcd, port_id, *profile_id,
							green, yellow, red);
	}
	mutex_unlock(&pcd->fe_lock);
	return err;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_punt_read_counters);

/* F-211(v6-miss-nia): write word3 (miss NIA) of the IPv6 vendor node,
 * which F-210 places at node_off+16 (gro+16, CCOBASE=1). Its word3 is
 * therefore at node_off+28. No-op unless v6 is enabled and the node form
 * was built (table1 present). Mirror of fman_pcd_fe_node_set_miss_nia()
 * for the v4 node at +12.
 */
void fman_pcd_fe_v6node_set_miss_nia(struct fman_pcd *pcd, u32 node_off,
				     u32 nia)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);
	void __iomem *nd;

	if (!fman_pcd_v6_enabled() || !muram || !node_off ||
	    list_empty(&pcd->fe_ehash_tables))
		return;
	nd = (void __iomem *)(void *)
		fman_muram_offset_to_vbase(muram, node_off);
	iowrite32be(nia, nd + 28);
}

/* F-072 v3: Port FmPortSetFESupport. Internal FE buffer pool + mgmt index in MURAM.
 * SDK 999-patch ~L14545. tnums*512B pool (256-align auto via gen_pool granule),
 * (5+tnums) byte index. Params page +0x54=index MURAM off, +0x58=0.
 * port_id is u8 hw port number (not port->port_id — struct fman_port is opaque).
 */
static int fman_pcd_fe_buffer_setup(struct fman_pcd *pcd,
                                    struct fman_port *port, u8 port_id)
{
    struct muram_info *muram = fman_get_muram(pcd->fman);
    u8 tnums;
    unsigned long pool_off, idx_off;
    u32 pp_off;
    void __iomem *pp, *idx;
    int i;

    static const unsigned int BMI_FIFO_UNITS = 0x100;

    if (!muram || !port)
        return -EINVAL;

    tnums = fman_port_get_total_tnums(port);
    if (!tnums)
        return -EINVAL;

    pp_off = fman_port_get_params_page(port);
    if (IS_ERR_VALUE(pp_off))
        return (int)pp_off;

    /* gen_pool MURAM granule is 256 (MURAM_ORDER=8), so alloc is 256-aligned */
    pool_off = fman_pcd_muram_alloc(pcd, tnums * BMI_FIFO_UNITS * 2);
    if (IS_ERR_VALUE(pool_off))
        return (int)pool_off;

    memset_io((void *)(void *)fman_muram_offset_to_vbase(muram, pool_off), 0,
              tnums * BMI_FIFO_UNITS * 2);

    idx_off = fman_pcd_muram_alloc(pcd, 5 + tnums);
    if (IS_ERR_VALUE(idx_off)) {
        fman_pcd_muram_free(pcd, pool_off, tnums * BMI_FIFO_UNITS * 2);
        return (int)idx_off;
    }

    idx = (void *)(void *)fman_muram_offset_to_vbase(muram, idx_off);
    iowrite32be(pool_off, idx);
    iowrite8(4, idx);
    for (i = 0; i < tnums; i++)
        iowrite8(i, (void __iomem *)((u8 __iomem *)idx + 4 + i));
    iowrite8(0xFF, (void __iomem *)((u8 __iomem *)idx + 4 + tnums));

    pp = (void *)(void *)fman_muram_offset_to_vbase(muram, pp_off);
    iowrite32be((u32)idx_off, (void __iomem *)((u8 __iomem *)pp + 0x54));
    iowrite32be(0,          (void __iomem *)((u8 __iomem *)pp + 0x58));

    pr_info("fman_pcd: F-072 port 0x%02x FE buffer pool=%#lx idx=%#lx tnums=%u\n",
            port_id, pool_off, idx_off, tnums);
    return 0;
}

static void fman_pcd_fe_buffer_teardown(struct fman_pcd *pcd,
                                       struct fman_port *port)
{
    struct muram_info *muram = fman_get_muram(pcd->fman);
    u32 pp_off;
    void __iomem *pp;

    if (!muram || !port)
        return;
    pp_off = fman_port_get_params_page(port);
    if (IS_ERR_VALUE(pp_off))
        return;
    pp = (void *)(void *)fman_muram_offset_to_vbase(muram, pp_off);
    iowrite32be(0, (void __iomem *)((u8 __iomem *)pp + 0x54));
}



/*
 * Typed disengage — called by both the debugfs wrapper and the exported
 * fman_pcd_fe_disengage() (0153).  No string parsing.
 */
static int fman_pcd_fe_disarm_preflight_locked(struct fman_pcd *pcd,
					      unsigned int port_id)
{
	struct fman_pcd_fe_port *fp;
	struct fman_pcd_ehash_table *table;
	bool owner_listed = false;

	if (port_id < 0x02 || port_id >= 0x28)	/* F-339 */
		return -EINVAL;
	if (test_bit(port_id, pcd->fe_port_faulted))
		return -ESHUTDOWN;
	if (pcd->fe_arming_v4_table) {
		pr_warn("fman_pcd: FE disarm refused while staging owner is unresolved\n");
		return -ESHUTDOWN;
	}
	/* F-291: disarm requires a verified per-port owner. */
	fp = fman_pcd_fe_port_find(pcd, (u8)port_id);
	if (!test_bit(port_id, pcd->fe_port_armed)) {
		if (fp) {
			pr_warn("fman_pcd: unarmed port 0x%02x retains FE state\n",
				port_id);
			return -ESHUTDOWN;
		}
		return 0;
	}
	if (!fp || !fp->table_v4) {
		set_bit(port_id, pcd->fe_port_faulted);
		pr_err("fman_pcd: armed port 0x%02x lacks its FE owner; state retained\n",
		       port_id);
		return -ESHUTDOWN;
	}
	/* F-321/F-323: require this port's primary + active class tables and any
	 * shared (!per_port) table to be idle; unrelated ports do not block. */
	{
		int c;

		for (c = 0; c < FMAN_PCD_FE_MAX_CLASSES; c++) {
			if (fp->classes[c].active && !fp->classes[c].table) {
				set_bit(port_id, pcd->fe_port_faulted);
				pr_err("fman_pcd: FE port 0x%02x class %d lacks its table; state retained\n",
				       port_id, c + 1);
				return -ESHUTDOWN;
			}
		}
	}
	list_for_each_entry(table, &pcd->fe_ehash_tables, node) {
		bool own_class = false;
		int c;

		if (table == fp->table_v4)
			owner_listed = true;
		for (c = 0; c < FMAN_PCD_FE_MAX_CLASSES; c++)
			if (fp->classes[c].active && fp->classes[c].table == table)
				own_class = true;
		if (table != fp->table_v4 && !own_class && table->per_port)
			continue;
		if (!list_empty(&table->flows) ||
		    !list_empty(&table->quarantined_flows) ||
		    !list_empty(&table->quarantined_cu) ||
		    table->poisoned || table->draining) {
			pr_warn_ratelimited("fman_pcd: FE disarm port 0x%02x has live or uncertain ehash owners\n",
					    port_id);
			return -EBUSY;
		}
	}
	if (!owner_listed) {
		set_bit(port_id, pcd->fe_port_faulted);
		pr_err("fman_pcd: FE port 0x%02x table not registered; state retained\n",
		       port_id);
		return -ESHUTDOWN;
	}
	return 0;
}

/* F-332: atomically verify no TCP RSS punt active and clear fe_port_armed. */
static int fman_pcd_fe_begin_disarm_punt_fence(struct fman_pcd *pcd,
					       unsigned int port_id);

static int __fman_pcd_fe_arm_disengage(struct fman_pcd *pcd,
				       unsigned int port_id)
{
	int err;

	if (port_id < 0x08)	/* F-339: fman_pcd_fe_oh_detach() */
		return -EINVAL;
	err = fman_pcd_fe_disarm_preflight_locked(pcd, port_id);
	if (err)
		return err;
	if (!test_bit(port_id, pcd->fe_port_armed))
		return 0;
	/* F-332: check TCP RSS punt and clear fe_port_armed atomically under
	 * fman_pcd_punt_lock so ctl_punt_set() cannot race with miss_rss teardown.
	 */
	if (fman_pcd_fe_begin_disarm_punt_fence(pcd, port_id)) {
		pr_warn_ratelimited("fman_pcd: F-332 port 0x%02x disarm refused while TCP RSS punt active\n",
				    port_id);
		return -EBUSY;
	}
	/* F-323: detach idle G4 classes before kg_port_disarm_fe() so the legacy
	 * v6 clone detector (cc_base_offset == 1) never sees a G4 scheme. */
	err = fman_pcd_fe_class_detach_port_locked(pcd, (u8)port_id);
	if (err)
		goto fault;
	err = fman_pcd_kg_port_disarm_fe(pcd, (u8)port_id, 0);
	if (err)
		goto fault;
	fsleep(5000);
	err = fman_pcd_fe_adv_offload(pcd, (u8)port_id, false);
	if (err)
		goto fault;
	err = fman_pcd_fe_port_del(pcd, (u8)port_id);
	if (err)
		goto fault;
	pr_info("fman_pcd fe_arm: port 0x%02x DISENGAGED\n", port_id);
	return 0;
fault:
	set_bit(port_id, pcd->fe_port_faulted);
	pr_err("fman_pcd fe_arm: port 0x%02x disarm uncertain (%d); state retained\n",
	       port_id, err);
	return err;
}

static int fman_pcd_fe_buffer_show(struct seq_file *s, void *unused)
{
	struct fman_pcd *pcd = s->private;
	struct muram_info *muram = fman_get_muram(pcd->fman);
	int port_id;
	void __iomem *pp;
	u32 v54, v58;

	for (port_id = 0x08; port_id <= 0x11; port_id++) {
		struct fman_port *port = fman_port_lookup_rx(pcd->fman, port_id);
		u32 pp_off;
		u8 tnums;
		if (!port)
			continue;
		pp_off = fman_port_get_params_page(port);
		if (IS_ERR_VALUE(pp_off))
			continue;
		pp = (void *)(void *)fman_muram_offset_to_vbase(muram, pp_off);
		v54 = ioread32be((void __iomem *)((u8 __iomem *)pp + 0x54));
		v58 = ioread32be((void __iomem *)((u8 __iomem *)pp + 0x58));
		tnums = fman_port_get_total_tnums(port);
		seq_printf(s, "port 0x%02x: +0x54=%#010x +0x58=%#010x tnums=%u\n",
			   port_id, v54, v58, tnums);

		/*
		 * T-M6-8 VLAN-freeze dig: dump the raw (5+tnums)-byte
		 * management-index array v54 points at (FmPortSetFESupport,
		 * SDK 999-patch ~L14545 / F-072): byte 0 = cursor, bytes
		 * 1-3 = low bytes of the FE internal buffer pool's MURAM
		 * offset, bytes 4..4+tnums-1 = the free-list of tnum
		 * indices (0..tnums-1), byte 4+tnums = 0xFF terminator.
		 * Nobody has read this array's live contents before - every
		 * prior probe only read the +0x54/+0x58 pointer/counter
		 * pair, never what the pointer actually points at. v54 is
		 * only valid once FE support has been armed on this port.
		 */
		if (v54) {
			void __iomem *idx = (void *)(void *)
				fman_muram_offset_to_vbase(muram, v54);
			int n = 5 + tnums;
			int i;

			seq_printf(s, "  idx[%#06x] cursor=%u:",
				   v54, ioread8(idx));
			for (i = 0; i < n; i++)
				seq_printf(s, " %02x", ioread8(
					(void __iomem *)((u8 __iomem *)idx + i)));
			seq_puts(s, "\n");
		}
	}
	return 0;
}

static int fman_pcd_fe_buffer_open(struct inode *inode, struct file *file)
{
	return single_open(file, fman_pcd_fe_buffer_show, inode->i_private);
}

static const struct file_operations fman_pcd_fe_buffer_fops = {
	.owner		= THIS_MODULE,
	.open		= fman_pcd_fe_buffer_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

/* F-158: ground-truth dump of the CC CONT_LOOKUP scaffold MURAM.
 * STRICT_DEVMEM blocks /dev/mem, so this kernel node is the only way
 * to see what F-148 actually wrote vs what the CC comparator reads.
 */
static void fman_pcd_fe_dump_bytes(struct seq_file *s, void __iomem *base,
				  int len)
{
	int i;

	for (i = 0; i < len; i++) {
		if (i % 16 == 0)
			seq_printf(s, "\n  %04x:", i);
		seq_printf(s, " %02x", ioread8((u8 __iomem *)base + i));
	}
	seq_puts(s, "\n");
}

static int fman_pcd_fe_scaffold_show(struct seq_file *s, void *unused)
{
	struct fman_pcd *pcd = s->private;
	struct fman_pcd_fe_port *fp;
	struct muram_info *muram = fman_get_muram(pcd->fman);

	if (!muram)
		return 0;

	seq_puts(s, "fe_scaffold dump (per armed port)\n");
	list_for_each_entry(fp, &pcd->fe_ports, node) {
		if (!fp->scaffold_gro && !fp->scaffold_mto && !fp->scaffold_ato)
			continue;

		seq_printf(s, "\nport 0x%02x\n", fp->port_id);
		seq_printf(s, "  gro=0x%lx mto=0x%lx ato=0x%lx root_ad=0x%lx\n",
			   fp->scaffold_gro, fp->scaffold_mto, fp->scaffold_ato,
			   pcd->fe_root_ad_off);

		/* group table: 4 words */
		if (fp->scaffold_gro) {
			void __iomem *gt = (void __iomem *)
				fman_muram_offset_to_vbase(muram, fp->scaffold_gro);
			u32 w0 = ioread32be(gt + 0);
			u32 w1 = ioread32be(gt + 4);
			u32 w2 = ioread32be(gt + 8);
			u32 w3 = ioread32be(gt + 12);

			seq_printf(s, "  group: w0=%08x w1=%08x w2=%08x w3=%08x\n",
				   w0, w1, w2, w3);
			seq_printf(s, "    numKeys=%u matchTableAddr=0x%06x "
				   "adTableAddr=0x%06x keySize8=%u\n",
				   (w0 >> 24) & 0xff, w0 & 0xffffff, w1 & 0xffffff,
				   ((w2 >> 24) & 0xff) + 1);
		}

		/* match table: 2 rows x 32B (key16+mask16), 64 B */
		if (fp->scaffold_mto) {
			void __iomem *mt = (void __iomem *)
				fman_muram_offset_to_vbase(muram, fp->scaffold_mto);
			seq_puts(s, "  match table (64 B = row0 key+mask, row1 key+mask):");
			fman_pcd_fe_dump_bytes(s, mt, 64);
			/* decode row0 key bytes 0..12 as the likely EKFC 5-tuple */
			{
				u8 k[16];
				int j;
				for (j = 0; j < 16; j++)
					k[j] = ioread8((u8 __iomem *)mt + j);
				seq_printf(s, "    row0.key: %02x%02x%02x%02x %02x%02x%02x%02x "
					   "%02x %02x%02x %02x%02x [%02x%02x%02x]\n",
					   k[0],k[1],k[2],k[3], k[4],k[5],k[6],k[7], k[8],
					   k[9],k[10], k[11],k[12], k[13],k[14],k[15]);
				seq_printf(s, "    row0.mask: %02x%02x%02x%02x %02x%02x%02x%02x "
					   "%02x %02x%02x %02x%02x [%02x%02x%02x]\n",
					   ioread8((u8 __iomem *)mt+16), ioread8((u8 __iomem *)mt+17),
					   ioread8((u8 __iomem *)mt+18), ioread8((u8 __iomem *)mt+19),
					   ioread8((u8 __iomem *)mt+20), ioread8((u8 __iomem *)mt+21),
					   ioread8((u8 __iomem *)mt+22), ioread8((u8 __iomem *)mt+23),
					   ioread8((u8 __iomem *)mt+24), ioread8((u8 __iomem *)mt+25),
					   ioread8((u8 __iomem *)mt+26), ioread8((u8 __iomem *)mt+27),
					   ioread8((u8 __iomem *)mt+28), ioread8((u8 __iomem *)mt+29),
					   ioread8((u8 __iomem *)mt+30), ioread8((u8 __iomem *)mt+31));
			}
		}

		/* AD table: 2 x 16B AD entries */
		if (fp->scaffold_ato) {
			void __iomem *at = (void __iomem *)
				fman_muram_offset_to_vbase(muram, fp->scaffold_ato);
			seq_puts(s, "  AD table (32 B):");
			fman_pcd_fe_dump_bytes(s, at, 32);
		}
	}
	return 0;
}

static int fman_pcd_fe_scaffold_open(struct inode *inode, struct file *file)
{
	return single_open(file, fman_pcd_fe_scaffold_show, inode->i_private);
}

static const struct file_operations fman_pcd_fe_scaffold_fops = {
	.owner		= THIS_MODULE,
	.open		= fman_pcd_fe_scaffold_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

static int fman_pcd_fe_arm_show(struct seq_file *s, void *unused)
{
	struct fman_pcd *pcd = s->private;
	struct fman_pcd_fe_port *fp;
	bool any = false, unresolved;
	int i;

	mutex_lock(&pcd->fe_lock);
	seq_printf(s, "fe_pool engaged:  %s\n",
		   pcd->fe_refcount ? "YES" : "NO");
	seq_printf(s, "FE_ENTER root AD: 0x%lx\n", pcd->fe_root_ad_off);
	seq_printf(s, "MISS FQID: 0x%x\n", pcd->fe_miss_fqid);
	seq_puts(s, "Armed ports:");
	for (i = 0; i < 0x28; i++) {
		if (test_bit(i, pcd->fe_port_armed)) {
			seq_printf(s, " 0x%02x", i);
			any = true;
		}
	}
	if (!any)
		seq_puts(s, " (none)");
	seq_putc(s, '\n');
	seq_puts(s, "Faulted ports:");
	any = false;
	for (i = 0; i < 0x28; i++) {
		if (test_bit(i, pcd->fe_port_faulted)) {
			seq_printf(s, " 0x%02x", i);
			any = true;
		}
	}
	if (!any)
		seq_puts(s, " (none)");
	seq_putc(s, '\n');
	unresolved = pcd->fe_vm_chain_faulted || pcd->fe_arming_v4_table ||
		     !bitmap_empty(pcd->fe_port_faulted, 0x28);
	for (i = 0; i < 0x28; i++) {
		bool armed = test_bit(i, pcd->fe_port_armed);

		fp = fman_pcd_fe_port_find(pcd, (u8)i);
		if ((fp && !armed) || (armed && (!fp || !fp->table_v4)))
			unresolved = true;
	}
	seq_printf(s, "FE fault/staging: %s\n",
		   unresolved ? "yes" : "no");
	mutex_unlock(&pcd->fe_lock);
	seq_puts(s, "debugfs FE arm changes disabled: ownership unresolved\n");
	return 0;
}

static int fman_pcd_fe_arm_open(struct inode *inode, struct file *file)
{
	return single_open(file, fman_pcd_fe_arm_show, inode->i_private);
}

/* F-291: debugfs FE arm mutations disabled until ownership is proven. */
static ssize_t fman_pcd_fe_arm_write(struct file *file,
				     const char __user *ubuf,
				     size_t count, loff_t *ppos)
{
	struct seq_file *s = file->private_data;
	char buf[64];

	if (!s || !s->private || !count || count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';
	if (strncmp(buf, "engage ", 7) && strncmp(buf, "disengage ", 10))
		return -EINVAL;
	pr_warn_ratelimited("fman_pcd: debugfs FE arm changes disabled; ownership unresolved\n");
	return -EOPNOTSUPP;
}


/* ── fe_hash_probe: E2 workspace KG-hash readback (§11 Step 3) ── */

#define FMAN_FE_IC_KG_HASH_OFF 0x48

static int fman_pcd_fe_hash_probe_show(struct seq_file *s, void *unused)
{
	struct fman_pcd *pcd = s->private;
	struct fman *fman = fman_pcd_get_fman(pcd);
	struct muram_info *muram;
	void __iomem *pool_base = NULL;
	u64 hw_hash = 0;
	unsigned long pool_raw_off = 0;

	if (!fman || !(muram = fman_get_muram(fman))) {
		seq_puts(s, "MURAM not available\n");
		return 0;
	}

	mutex_lock(&pcd->fe_lock);
	if (!list_empty(&pcd->fe_ports)) {
		struct fman_pcd_fe_port *fp;
		fp = list_first_entry(&pcd->fe_ports, struct fman_pcd_fe_port, node);
		pool_raw_off = fp->pool_raw_off;
		pool_base = (void __iomem *)(void *)fman_muram_offset_to_vbase(muram, fp->pool_raw_off);
	}
	mutex_unlock(&pcd->fe_lock);

	seq_printf(s, "pool_raw_off:   0x%lx\n", pool_raw_off);

	if (!pool_base) {
		seq_puts(s, "hw_hash:    (none — fe_port set first)\n");
	} else {
		hw_hash  = ((u64)ioread32be((u32 __iomem *)((u8 __iomem *)pool_base + FMAN_FE_IC_KG_HASH_OFF + 0)) << 32);
		hw_hash |= ((u64)ioread32be((u32 __iomem *)((u8 __iomem *)pool_base + FMAN_FE_IC_KG_HASH_OFF + 4)));
		seq_printf(s, "hw_hash:    0x%016llx\n", hw_hash);
	}

	if (pcd->fe_probe_key_len > 0) {
		u64 sw = fman_pcd_crc64(pcd->fe_probe_key, pcd->fe_probe_key_len);
		seq_printf(s, "probe_key:  %*phN\n", pcd->fe_probe_key_len, pcd->fe_probe_key);
		seq_printf(s, "sw_crc:     0x%016llx\n", sw);
		seq_printf(s, "match:      %s\n",
			   (pool_base && hw_hash == sw) ? "YES" : "NO (or no hw_hash)");
	} else {
		seq_puts(s, "probe_key:  (none — echo hex bytes)\n");
	}

	return 0;
}

static int fman_pcd_fe_hash_probe_open(struct inode *inode, struct file *file)
{
	return single_open(file, fman_pcd_fe_hash_probe_show, inode->i_private);
}

static ssize_t fman_pcd_fe_hash_probe_write(struct file *file,
					    const char __user *ubuf,
					    size_t count, loff_t *ppos)
{
	struct seq_file *s = file->private_data;
	struct fman_pcd *pcd = s->private;
	char raw[64];
	u8 bytes[32];
	int i, nb = 0;

	if (count >= sizeof(raw))
		return -EINVAL;
	if (copy_from_user(raw, ubuf, count))
		return -EFAULT;
	raw[count] = '\0';

	for (i = 0; i < (int)count && nb < 32; i++) {
		char c = raw[i];
		u8 v;
		if (c >= '0' && c <= '9')      v = c - '0';
		else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
		else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
		else if (c == ' ' || c == '\n' || c == '\r') continue;
		else return -EINVAL;

		if (i + 1 < (int)count) {
			char c2 = raw[i+1];
			u8 v2;
			if (c2 >= '0' && c2 <= '9')      v2 = c2 - '0';
			else if (c2 >= 'a' && c2 <= 'f') v2 = c2 - 'a' + 10;
			else if (c2 >= 'A' && c2 <= 'F') v2 = c2 - 'A' + 10;
			else return -EINVAL;
			bytes[nb++] = (v << 4) | v2;
			i++;
		} else {
			return -EINVAL;
		}
	}

	memcpy(pcd->fe_probe_key, bytes, nb);
	pcd->fe_probe_key_len = nb;
	return count;
}

static const struct file_operations fman_pcd_fe_hash_probe_fops = {
	.owner		= THIS_MODULE,
	.open		= fman_pcd_fe_hash_probe_open,
	.read		= seq_read,
	.write		= fman_pcd_fe_hash_probe_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};

/* ── fe_extc: FMFP_EXTC (FPM External Requests Control, CCSR 0x074)
 * SYNC probe -- F-167, Task #26 follow-up. See arch/fman-microcode-210-
 * programming-reference.md §5.3.4. Standalone: does not touch any
 * existing fe_* code path. `cat fe_extc` reads the live register;
 * `echo sync > fe_extc` is disabled until global SYNC ownership
 * and pending-request handling are established.
 */
#define FMAN_FPM_EXTC_INV0	0x80000000U

static int fman_pcd_fe_extc_show(struct seq_file *s, void *unused)
{
	struct fman_pcd *pcd = s->private;
	struct fman *fman = fman_pcd_get_fman(pcd);
	u32 val;

	if (!fman) {
		seq_puts(s, "fman not available\n");
		return 0;
	}
	val = fman_get_fpm_extc(fman);
	seq_printf(s, "fmfp_extc: 0x%08x (INV0=%u)\n", val,
		   !!(val & FMAN_FPM_EXTC_INV0));
	seq_puts(s, "sync writes disabled: global INV0 ownership unresolved\n");
	return 0;
}

static int fman_pcd_fe_extc_open(struct inode *inode, struct file *file)
{
	return single_open(file, fman_pcd_fe_extc_show, inode->i_private);
}

/* F-291: debugfs INV0 sync disabled until global ownership is proven. */
static ssize_t fman_pcd_fe_extc_write(struct file *file,
				      const char __user *ubuf,
				      size_t count, loff_t *ppos)
{
	(void)file;
	(void)ubuf;
	(void)count;
	(void)ppos;
	pr_warn_ratelimited("fman_pcd: fe_extc SYNC writes disabled until INV0 ownership is proven\n");
	return -EOPNOTSUPP;
}

static const struct file_operations fman_pcd_fe_extc_fops = {
	.owner		= THIS_MODULE,
	.open		= fman_pcd_fe_extc_open,
	.read		= seq_read,
	.write		= fman_pcd_fe_extc_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};


/* ── fe_kg_ekfc: reconfigure a live KeyGen scheme's EKFC -- F-169,
 * Task #26 / T-M3-R attempt 2. See arch/fman-microcode-210-programming-
 * reference.md §5.4. `echo "set <scheme_id_hex> <ekfc_hex>" >
 * fe_kg_ekfc` disables the scheme, mutates its cached EKFC, and
 * re-enables it -- the two-step dance keygen_scheme_setup() requires
 * for an already-bound scheme (a single enable=true call against an
 * in-use scheme is rejected with -EINVAL, confirmed by reading
 * fman_keygen.c). Intended to be run immediately before `fe_arm
 * engage`, before any traffic dispatch is turned on.
 */
static int fman_pcd_fe_kg_ekfc_show(struct seq_file *s, void *unused)
{
	seq_puts(s, "usage: echo \"set <scheme_id_hex> <ekfc_hex>\" > fe_kg_ekfc\n");
	return 0;
}

static int fman_pcd_fe_kg_ekfc_open(struct inode *inode, struct file *file)
{
	return single_open(file, fman_pcd_fe_kg_ekfc_show, inode->i_private);
}

static int fman_pcd_fe_kg_ekfc_reconfig(struct fman_pcd *pcd, u8 scheme_id,
					u32 ekfc)
{
	struct fman *fman = fman_pcd_get_fman(pcd);
	struct fman_keygen *keygen;
	struct mutex *lock;
	struct keygen_scheme *scheme;
	int err;

	if (!fman || !fman->keygen)
		return -ENXIO;
	if (scheme_id >= FM_KG_MAX_NUM_OF_SCHEMES)
		return -EINVAL;

	keygen = fman->keygen;
	scheme = &keygen->schemes[scheme_id];
	lock = fman_pcd_get_lock(pcd);

	mutex_lock(lock);

	if (!scheme->used) {
		mutex_unlock(lock);
		return -ENODEV;		/* nothing bound here to reconfigure */
	}

	err = keygen_scheme_setup(keygen, scheme_id, false);
	if (err) {
		mutex_unlock(lock);
		return err;
	}

	scheme->ekfc = ekfc;

	err = keygen_scheme_setup(keygen, scheme_id, true);
	mutex_unlock(lock);
	return err;
}

static ssize_t fman_pcd_fe_kg_ekfc_write(struct file *file,
					 const char __user *ubuf,
					 size_t count, loff_t *ppos)
{
	struct seq_file *s = file->private_data;
	struct fman_pcd *pcd = s->private;
	char buf[48];
	unsigned int scheme_id, ekfc;
	int err;

	if (!pcd || count == 0 || count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';

	if (sscanf(buf, "set %x %x", &scheme_id, &ekfc) != 2)
		return -EINVAL;

	mutex_lock(&pcd->fe_lock);
	if (fman_pcd_fe_debug_mutation_blocked_locked(pcd)) {
		mutex_unlock(&pcd->fe_lock);
		return -ESHUTDOWN;
	}
	if (pcd->fe_obs_armed) {
		pr_warn_ratelimited("fman_pcd: debugfs FE mutation refused; observer active\n");
		mutex_unlock(&pcd->fe_lock);
		return -EBUSY;
	}
	err = fman_pcd_fe_kg_ekfc_reconfig(pcd, (u8)scheme_id, (u32)ekfc);
	mutex_unlock(&pcd->fe_lock);
	return err ? err : count;
}

static const struct file_operations fman_pcd_fe_kg_ekfc_fops = {
	.owner		= THIS_MODULE,
	.open		= fman_pcd_fe_kg_ekfc_open,
	.read		= seq_read,
	.write		= fman_pcd_fe_kg_ekfc_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};


/* ── fe_group: wrap the existing FE_ENTER chain in a genuine
 * CONT_LOOKUP group AD (numKeys=1, all-wildcard match) -- F-171,
 * T-M3-R attempt 5. See arch/fman-microcode-210-programming-reference.md
 * §7.11/§10.5a. Build order: fe_enter build (already exists) must run
 * first; this wraps pcd->fe_root_ad_off, it does not replace it.
 */
#define FMAN_GROUP_MTO_SIZE	64	/* 2 rows x (16B key + 16B mask) */
#define FMAN_GROUP_ATO_SIZE	32	/* 2 entries x 16B */
#define FMAN_GROUP_AD_SIZE	16	/* group AD itself */

static int fman_pcd_fe_group_build(struct fman_pcd *pcd, u32 miss_fqid,
				   const u8 *key, const u8 *mask)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);
	u32 __iomem *fe_ad, *ato, *gro;
	unsigned long mto, ato_off, gro_off;
	unsigned int i;

	if (!muram)
		return -ENXIO;
	if (!pcd->fe_root_ad_off)
		return -ENOENT;		/* fe_enter build must run first */
	if (pcd->fe_group_off)
		return -EEXIST;

	mto = fman_pcd_muram_alloc(pcd, FMAN_GROUP_MTO_SIZE);
	if (IS_ERR_VALUE(mto))
		return (int)mto;

	ato_off = fman_pcd_muram_alloc(pcd, FMAN_GROUP_ATO_SIZE);
	if (IS_ERR_VALUE(ato_off)) {
		fman_pcd_muram_free(pcd, mto, FMAN_GROUP_MTO_SIZE);
		return (int)ato_off;
	}

	gro_off = fman_pcd_muram_alloc(pcd, FMAN_GROUP_AD_SIZE);
	if (IS_ERR_VALUE(gro_off)) {
		fman_pcd_muram_free(pcd, ato_off, FMAN_GROUP_ATO_SIZE);
		fman_pcd_muram_free(pcd, mto, FMAN_GROUP_MTO_SIZE);
		return (int)gro_off;
	}

	/* F-172: match table row0 = caller-supplied key+mask (16B each),
	 * or all-zero/wildcard when key/mask are NULL (F-171's original
	 * default, preserved). Row1 unused (numKeys=1, per F-156/F-158).
	 */
	{
		void __iomem *mtov = (void __iomem *)
			fman_muram_offset_to_vbase(muram, mto);

		memset_io(mtov, 0, FMAN_GROUP_MTO_SIZE);
		if (key)
			memcpy_toio(mtov, key, 16);
		if (mask)
			memcpy_toio(mtov + 16, mask, 16);
	}

	/* AD table: ato[0] = verbatim copy of the already-built FE_ENTER
	 * root AD (HIT path); ato[1] = miss AD, word0=miss_fqid (F-158's
	 * board-confirmed miss-AD shape).
	 */
	ato = (u32 __iomem *)fman_muram_offset_to_vbase(muram, ato_off);
	fe_ad = (u32 __iomem *)fman_muram_offset_to_vbase(muram,
							   pcd->fe_root_ad_off);
	for (i = 0; i < 4; i++)
		iowrite32be(ioread32be(fe_ad + i), ato + i);
	iowrite32be(miss_fqid, ato + 4);
	iowrite32be(0, ato + 5);
	iowrite32be(0, ato + 6);
	iowrite32be(0, ato + 7);

	/* Group AD itself, RM 8.7.4.1 / §7.11: numKeys=1, matchTableAddr,
	 * adTableAddr, keySize=16 (0x4f000000 = 0x40000000|((16-1)<<24),
	 * matching F-158's board-confirmed decode).
	 */
	gro = (u32 __iomem *)fman_muram_offset_to_vbase(muram, gro_off);
	iowrite32be((1u << 24) | (mto & 0xFFFFFF), gro + 0);
	iowrite32be((u32)(ato_off & 0xFFFFFF), gro + 1);
	iowrite32be(0x4F000000, gro + 2);
	iowrite32be(0, gro + 3);

	pcd->fe_group_mto_off = mto;
	pcd->fe_group_ato_off = ato_off;
	pcd->fe_group_off = gro_off;
	return 0;
}

static void fman_pcd_fe_group_free(struct fman_pcd *pcd)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);

	if (!pcd->fe_group_off)
		return;
	if (muram) {
		memset_io((void __iomem *)
			  fman_muram_offset_to_vbase(muram, pcd->fe_group_off),
			  0, FMAN_GROUP_AD_SIZE);
		memset_io((void __iomem *)
			  fman_muram_offset_to_vbase(muram,
						     pcd->fe_group_ato_off),
			  0, FMAN_GROUP_ATO_SIZE);
		memset_io((void __iomem *)
			  fman_muram_offset_to_vbase(muram,
						     pcd->fe_group_mto_off),
			  0, FMAN_GROUP_MTO_SIZE);
	}
	fman_pcd_muram_free(pcd, pcd->fe_group_off, FMAN_GROUP_AD_SIZE);
	fman_pcd_muram_free(pcd, pcd->fe_group_ato_off, FMAN_GROUP_ATO_SIZE);
	fman_pcd_muram_free(pcd, pcd->fe_group_mto_off, FMAN_GROUP_MTO_SIZE);
	pcd->fe_group_off = 0;
	pcd->fe_group_ato_off = 0;
	pcd->fe_group_mto_off = 0;
}

static int fman_pcd_fe_group_show(struct seq_file *s, void *unused)
{
	struct fman_pcd *pcd = s->private;
	struct muram_info *muram = fman_get_muram(pcd->fman);
	u32 __iomem *ad;
	unsigned int i;

	mutex_lock(&pcd->fe_lock);
	if (!muram || !pcd->fe_group_off) {
		seq_puts(s, "fe_group   (not built)\n");
		mutex_unlock(&pcd->fe_lock);
		return 0;
	}
	ad = (u32 __iomem *)fman_muram_offset_to_vbase(muram,
						       pcd->fe_group_off);
	seq_printf(s, "group_ad   off=0x%05lx ", pcd->fe_group_off);
	for (i = 0; i < FMAN_GROUP_AD_SIZE / 4; i++)
		seq_printf(s, "%08x ", ioread32be(ad + i));
	seq_printf(s, "\nmto off=0x%05lx ato off=0x%05lx\n",
		  pcd->fe_group_mto_off, pcd->fe_group_ato_off);
	seq_puts(s, "usage: echo \"build <miss_fqid_hex>\" > fe_group | echo clear > fe_group\n");
	seq_puts(s, "arm with: fe_arm engage <port> <group_ad_off_above> <fqid>\n");
	mutex_unlock(&pcd->fe_lock);
	return 0;
}

static int fman_pcd_fe_group_open(struct inode *inode, struct file *file)
{
	return single_open(file, fman_pcd_fe_group_show, inode->i_private);
}

/* F-172: minimal self-contained hex parser -- 2*len hex chars -> len
 * bytes. Returns 0 on success, -EINVAL on any non-hex-digit character.
 */
static int fman_pcd_fe_group_hex2bin(const char *hex, u8 *bin, int len)
{
	int i;

	for (i = 0; i < len; i++) {
		int hi = hex_to_bin(hex[2 * i]);
		int lo = hex_to_bin(hex[2 * i + 1]);

		if (hi < 0 || lo < 0)
			return -EINVAL;
		bin[i] = (u8)((hi << 4) | lo);
	}
	return 0;
}

static ssize_t fman_pcd_fe_group_write(struct file *file,
				       const char __user *ubuf,
				       size_t count, loff_t *ppos)
{
	struct seq_file *s = file->private_data;
	struct fman_pcd *pcd = s->private;
	char buf[96];
	char key_hex[33], mask_hex[33];
	u8 key[16], mask[16];
	unsigned int miss_fqid;
	int err, n;

	if (!pcd || count == 0 || count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';

	mutex_lock(&pcd->fe_lock);
	if (fman_pcd_fe_debug_mutation_blocked_locked(pcd)) {
		mutex_unlock(&pcd->fe_lock);
		return -ESHUTDOWN;
	}
	if (pcd->fe_obs_armed) {
		pr_warn_ratelimited("fman_pcd: debugfs FE mutation refused; observer active\n");
		mutex_unlock(&pcd->fe_lock);
		return -EBUSY;
	}
	n = sscanf(buf, "build %x %32s %32s", &miss_fqid, key_hex, mask_hex);
	if (n == 3) {
		if (strlen(key_hex) != 32 || strlen(mask_hex) != 32) {
			err = -EINVAL;
		} else if (fman_pcd_fe_group_hex2bin(key_hex, key, 16) ||
			   fman_pcd_fe_group_hex2bin(mask_hex, mask, 16)) {
			err = -EINVAL;
		} else {
			err = fman_pcd_fe_group_build(pcd, miss_fqid, key, mask);
		}
	} else if (sscanf(buf, "build %x", &miss_fqid) == 1) {
		err = fman_pcd_fe_group_build(pcd, miss_fqid, NULL, NULL);
	} else if (!strncmp(buf, "clear", 5)) {
		fman_pcd_fe_group_free(pcd);
		err = 0;
	} else {
		err = -EINVAL;
	}
	mutex_unlock(&pcd->fe_lock);
	return err ? err : count;
}

static const struct file_operations fman_pcd_fe_group_fops = {
	.owner		= THIS_MODULE,
	.open		= fman_pcd_fe_group_open,
	.read		= seq_read,
	.write		= fman_pcd_fe_group_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};


static const struct file_operations fman_pcd_fe_arm_fops = {
	.owner		= THIS_MODULE,
	.open		= fman_pcd_fe_arm_open,
	.read		= seq_read,
	.write		= fman_pcd_fe_arm_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};


/*
 * Resolve the port's default RX frame-queue ID from its FM_CTL params
 * page (+0x0C).  Falls back to 0x200 if the page is not set up.
 * Rule T8: FQID from authoritative source, never hardcoded.
 */
static unsigned int fman_pcd_resolve_miss_fqid(struct fman_pcd *pcd,
					       u8 hw_port_id)
{
	struct fman *fman = fman_pcd_get_fman(pcd);
	struct fman_port *port;
	u32 params_off;
	struct muram_info *muram;
	void __iomem *page;
	u32 params_fqid;
	u32 scheme_fqid = 0;
	bool scheme_fqid_ambiguous = false;
	unsigned int i;

	if (!fman)
		return 0x200;

	port = hw_port_id < 0x08 ? fman_port_lookup_oh(fman, hw_port_id) :	/* F-342 */
				   fman_port_lookup_rx(fman, hw_port_id);
	if (!port)
		return 0x200;

	params_off = fman_port_get_params_page(port);
	if (!params_off)
		return 0x200;

	muram = fman_get_muram(fman);
	if (!muram)
		return 0x200;

	page = (void *)fman_muram_offset_to_vbase(muram, params_off);
	if (!page)
		return 0x200;

	params_fqid = ioread32be((u32 __iomem *)((u8 __iomem *)page +
					       FMAN_PP_RX_DEFAULT_FQID_OFF));

	if (fman->keygen) {
		for (i = 0; i < FM_KG_MAX_NUM_OF_SCHEMES; i++) {
			struct keygen_scheme *scheme = &fman->keygen->schemes[i];

			if (READ_ONCE(scheme->used) &&
			    READ_ONCE(scheme->hw_port_id) == hw_port_id) {
				u32 base_fqid = READ_ONCE(scheme->base_fqid);

				if (base_fqid && scheme_fqid &&
				    base_fqid != scheme_fqid)
					scheme_fqid_ambiguous = true;
				else if (base_fqid)
					scheme_fqid = base_fqid;
			}
		}
	}

	/* F-197(resolve-fqid-scheme-fallback): preserve a non-zero FM_CTL
	 * params-page value.  A zero page field falls back only to a unique
	 * non-zero base FQID from a used scheme bound to this ingress port.
	 * Distinct candidates are unsafe: cross-port/wrong-FQ enqueue is a
	 * proven drop path, so retain zero and make the ambiguity visible.
	 */
	if (params_fqid)
		return params_fqid;
	if (scheme_fqid_ambiguous) {
		dev_warn_ratelimited(fman_get_dev(fman),
				     "fe_flow: F-197 ambiguous base FQID hw_port=0x%02x; refusing fallback\n",
				     hw_port_id);
		return 0;
	}
	dev_dbg(fman_get_dev(fman),
		"fe_flow: F-197 resolved hw_port=0x%02x params_fqid=0x0 scheme_fqid=0x%x\n",
		hw_port_id, scheme_fqid);
	return scheme_fqid;
}


/*
 * Build the full FE-VM descriptor chain for hardware flow dispatch.
 * Composes the debugfs-proven verbs in bring-up order.  Non-fatal:
 * returns 0 or -errno; caller decides whether to roll back.
 */
static __maybe_unused int __fman_pcd_fe_build_vm_chain(struct fman_pcd *pcd)
{
	int err;

	/* Defaults: 5-tuple IPv4, CRC-64, 13-byte key, 32K buckets */
	const u32 ehash_mask    = 0x7FFF;
	/* F-188(prod-key-sz): 14-byte PORT_ID form (E25/E26-verified: EKFC
	 * 0x801C0006, PORT_ID=0x00 from the zeroed dv default, records with
	 * byte-0 = 0x00). The previous 13-byte key_size matched EKFC
	 * 0x001C0006 but not the 14-byte ASK_FE_KEY_SIZE records, so the
	 * comparator byte-count and bucket index could never agree.
	 */
	const u8  ehash_key_sz  = FMAN_PCD_FE_ROUTED_KEY_SIZE; /* F-259 */
	const u8  ehash_shift   = 0;

	err = fman_pcd_fe_pool_get_locked(pcd);
	if (err)
		return err;

	err = fman_pcd_fe_singletons_build(pcd);
	if (err)
		return err;

	err = fman_pcd_ehash_table_set(pcd, ehash_mask,
				       ehash_key_sz, ehash_shift);
	if (err)
		return err;

	/* F-140 (T-M6-1 Phase 1): dormant second ehash table for IPv6.
	 * 38-byte key = PORT_ID|SIP16|DIP16|PROTO|SPORT|DPORT, matching
	 * ask_fe_build_key_v6(); EKFC will be 0x801C0006 when the separately
	 * gated v6 KG scheme is implemented. Table index 1; v4 stays table 0.
	 * The table is intentionally unreferenced until the LCV/kgse_mv
	 * dual-scheme selection experiment passes on silicon.
	 */
	err = fman_pcd_ehash_table_set(pcd, ehash_mask,
				       38, ehash_shift);
	if (err)
		return err;

	err = fman_pcd_fe_hash_build(pcd);
	if (err)
		return err;

	err = fman_pcd_fe_enq_build(pcd);	/* F-175: no per-call fqid */
	if (err)
		return err;

	/*
	 * FE_ENTER root AD links the classifier to the FE chain.
	 * Use the first ENQ FE's MURAM offset as the chain head.
	 * TODO: store enq_off for future flow_add() use.
	 */
	{
		struct fman_pcd_fe_obj *e;

		if (list_empty(&pcd->fe_enq))
			return -ENOENT;

		e = list_first_entry(&pcd->fe_enq,
				     struct fman_pcd_fe_obj, node);
		err = fman_pcd_fe_enter_build(pcd, pcd->fe_hash_off);
		if (err)
			return err;
	}

	return 0;
}

/*
 * F-289: a failed rollback can leave a table before port handoff, or
 * a failed disengage can leave an unarmed port entry. Neither proves
 * hardware detachment; refuse re-arm without retrying destruction.
 */
static int fman_pcd_fe_retained_check(struct fman_pcd *pcd, u8 port_id)
{
	if (pcd->fe_arming_v4_table ||
	    test_bit(port_id, pcd->fe_port_faulted) ||
	    (!test_bit(port_id, pcd->fe_port_armed) &&
	     fman_pcd_fe_port_find(pcd, port_id))) {
		pr_warn("fman_pcd: FE port 0x%02x has unresolved state; engage refused\n",
			port_id);
		return -ESHUTDOWN;
	}
	return 0;
}

/* ---- FE-VM engage/flow API for ask.ko (0153) ---- */

int fman_pcd_fe_engage(struct fman *fm, u8 hw_port_id,
			 u32 enq_fqid)
{
	return fman_pcd_fe_engage_profile(fm, hw_port_id, enq_fqid,
					  FMAN_PCD_FE_PROFILE_ROUTED);
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_engage);

static int __fman_pcd_fe_engage_profile_locked(struct fman *fm, u8 hw_port_id,
			       u32 enq_fqid, enum fman_pcd_fe_profile profile,
			       const struct fman_pcd_plcr_hw_profile *punt)
{
	struct fman_pcd *pcd;
	struct fman_port *rxport;
	unsigned int miss_fqid;
	int err;

	if (!fm || hw_port_id < 0x08 || hw_port_id >= 0x28 ||
	    profile >= FMAN_PCD_FE_PROFILE_NR)
		return -EINVAL;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -ENXIO;

	rxport = fman_port_lookup_rx(fm, hw_port_id);
	if (!rxport)
		return -ENODEV;

	err = fman_pcd_fe_retained_check(pcd, hw_port_id);	/* F-289 */
	if (err)
		return err;
	/* F-291: a partial global chain has no safely reusable owner. */
	if (pcd->fe_vm_chain_faulted) {
		pr_err("fman_pcd: incomplete FE chain retained; engage refused\n");
		return -ESHUTDOWN;
	}
	if (pcd->fe_vm_chain_built && list_empty(&pcd->fe_enq)) {
		pcd->fe_vm_chain_faulted = true;
		pr_err("fman_pcd: built FE chain has no ENQ; state retained\n");
		return -ESHUTDOWN;
	}
	if (pcd->fe_obs_armed) {
		pr_err("fman_pcd: diagnostic observer active; engage refused\n");
		return -EBUSY;
	}
	if (!pcd->fe_vm_chain_built &&
	    (pcd->fe_refcount || !list_empty(&pcd->fe_ehash_tables))) {
		pcd->fe_vm_chain_faulted = true;
		pr_err("fman_pcd: unowned FE pool or table retained; engage refused\n");
		return -ESHUTDOWN;
	}
	/* F-107/F-122: idempotent engage — return success if already armed.
	 * F-255: only for the same profile; a different one needs a
	 * disengage first (the scheme and per-port table are profile-shaped). */
	if (test_bit(hw_port_id, pcd->fe_port_armed)) {
		if (punt)
			return -EBUSY;
		if (pcd->fe_port_profile[hw_port_id] != profile) {
			pr_warn("fman_pcd: FE engage port 0x%02x profile %u refused: armed with profile %u\n",
				hw_port_id, profile, pcd->fe_port_profile[hw_port_id]);
			return -EBUSY;
		}
		pr_info("fman_pcd: FE engage port 0x%02x already armed (idempotent)\n",
			hw_port_id);
		return 0;
	}
	pcd->fe_port_profile[hw_port_id] = profile;	/* read by arm_engage/arm_fe */


	miss_fqid = fman_pcd_resolve_miss_fqid(pcd, hw_port_id);

	err = fman_pcd_port_ensure_params_page(pcd, rxport);
	if (err)
		return err;

	/* Build the shared FE-VM chain before arming. */
	pcd->fe_enq_fqid = enq_fqid;	/* F-157: HIT ENQ target */

	if (!pcd->fe_vm_chain_built) {
		err = __fman_pcd_fe_build_vm_chain(pcd);
		if (err) {
			pcd->fe_vm_chain_faulted = true;
			pr_err("fman_pcd: FE VM chain build failed: %d; state retained\n", err);
			return err;
		}
		pcd->fe_vm_chain_built = true;
	}

		/* F-188(prod-ekfc): PORT_ID|5-tuple 14-byte extraction, the
		 * E25/E26-verified form (PORT_ID = 0x00, zeroed dv default).
		 */
		err = __fman_pcd_fe_arm_engage(pcd, hw_port_id, 0, miss_fqid,
					       fman_pcd_fe_profiles[profile].ekfc, punt); /* F-255 */
	if (err) {
		pcd->fe_port_profile[hw_port_id] = FMAN_PCD_FE_PROFILE_ROUTED;
		return err;
	}

	err = fman_pcd_fe_adv_offload(pcd, hw_port_id, true);	/* F-262 */
	if (err) {
		fman_pcd_fe_fault_arm(pcd, hw_port_id, true);
		pr_err("fman_pcd: FE advanced offload setup failed (%d); port retained\n", err);
		return err;
	}
	pr_info("fman_pcd: FE engage port 0x%02x FQ=0x%x (AC_CC) profile %u key %uB\n",
		hw_port_id, miss_fqid, profile,
		fman_pcd_fe_profiles[profile].key_size);
	return 0;
}
int fman_pcd_fe_engage_profile(struct fman *fm, u8 hw_port_id,
			       u32 enq_fqid, enum fman_pcd_fe_profile profile)
{
	struct fman_pcd *pcd;
	int err;

	if (!fm || hw_port_id < 0x08 || hw_port_id >= 0x28 ||
	    profile >= FMAN_PCD_FE_PROFILE_NR)
		return -EINVAL;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -ENXIO;
	mutex_lock(&pcd->fe_lock);
	err = __fman_pcd_fe_engage_profile_locked(fm, hw_port_id, enq_fqid,
						    profile, NULL);
	mutex_unlock(&pcd->fe_lock);
	return err;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_engage_profile);

int fman_pcd_fe_engage_routed_punt(struct fman *fm, u8 port_id,
				  const struct fman_pcd_plcr_hw_profile *punt)
{
	struct fman_pcd *pcd;
	int err;

	if (!fm || !punt || port_id < 0x08 || port_id >= 0x28)
		return -EINVAL;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -ENXIO;
	mutex_lock(&pcd->fe_lock);
	err = __fman_pcd_fe_engage_profile_locked(fm, port_id, 0,
						FMAN_PCD_FE_PROFILE_ROUTED, punt);
	mutex_unlock(&pcd->fe_lock);
	return err;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_engage_routed_punt);

static int __fman_pcd_fe_disengage_locked(struct fman *fm, u8 hw_port_id)
{
	struct fman_pcd *pcd;
	int err;

	if (!fm)
		return -EINVAL;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -ENXIO;
	if (hw_port_id < 0x08 || hw_port_id >= 0x28)
		return -EINVAL;

	/* F-289: a failed teardown does not establish that KG is disarmed. */
	err = __fman_pcd_fe_arm_disengage(pcd, hw_port_id);
	if (err) {
		fe_disengage_retained++;
		pr_err("fman_pcd: FE disengage port 0x%02x incomplete (%d): FE state retained\n",
		       hw_port_id, err);
		return err;
	}
	if (hw_port_id < ARRAY_SIZE(pcd->fe_port_profile))	/* F-255 */
		pcd->fe_port_profile[hw_port_id] = FMAN_PCD_FE_PROFILE_ROUTED;
	/* F-129: Tear down shared FE-VM chain on last port disengage.
	 * Gate on fe_refcount (set by fe_pool_get, cleared by fe_pool_put).
	 * When the last port disengages and fe_ports is empty, tear down
	 * the shared chain (pool, singletons, ehash, hashfe, enq).
	 */
	if (list_empty(&pcd->fe_ports) && pcd->fe_refcount) {
		pr_info("fman_pcd: F-129 last port disengaged — keeping FE-VM chain warm\n");
		/* F-136: Keep the FE-VM chain (ehash, pool, singletons, enq, hash)
		 * allocated across disengage/re-engage cycles.  Freeing and
		 * re-allocating the ehash int_buf (33280 B) fragments the arena
		 * and causes -12 ENOMEM on the second port's re-engage.
		 * The chain stays warm; F-092 v3 detects it on re-engage and
		 * skips re-allocation.  Per-port resources (buffer pools, mgmt)
		 * are freed by fman_pcd_fe_port_del() called earlier.
		 *
		 * The chain is freed on module unload via ask_hw_pcd_teardown().
		 */
		/* fman_pcd_fe_enq_free(pcd); */
		/* fman_pcd_fe_hash_free(pcd); */
		/* fman_pcd_ehash_drain(pcd); */
		/* fman_pcd_fe_singletons_free(pcd); */
		/* fman_pcd_fe_pool_put(pcd); */
		/* pcd->fe_vm_chain_built = false; */
	}


	pr_info("fman_pcd: FE disengage port 0x%02x\n", hw_port_id);
	return 0;
}
int fman_pcd_fe_disengage(struct fman *fm, u8 hw_port_id)
{
	struct fman_pcd *pcd;
	int err;

	if (!fm)
		return -EINVAL;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -ENXIO;
	if (hw_port_id < 0x08 || hw_port_id >= 0x28)
		return -EINVAL;
	mutex_lock(&pcd->fe_lock);
	err = __fman_pcd_fe_disengage_locked(fm, hw_port_id);
	mutex_unlock(&pcd->fe_lock);
	return err;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_disengage);
/*
 * The callback runs under fe_lock.  It must not call an FE API or take a
 * lock whose holder can enter an FE API.  A preflight error leaves it uncalled.
 */
int fman_pcd_fe_disengage_prepared(struct fman *fm, u8 hw_port_id,
				    int (*prepare)(void *), void *data)
{
	struct fman_pcd *pcd;
	int err;

	if (!fm || !prepare || hw_port_id < 0x08 || hw_port_id >= 0x28)
		return -EINVAL;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -ENXIO;
	mutex_lock(&pcd->fe_lock);
	err = fman_pcd_fe_disarm_preflight_locked(pcd, hw_port_id);
	if (err)
		goto out;
	if (!test_bit(hw_port_id, pcd->fe_port_armed)) {
		err = -ENODEV;
		goto out;
	}
	err = prepare(data);
	if (!err)
		err = __fman_pcd_fe_disengage_locked(fm, hw_port_id);
out:
	mutex_unlock(&pcd->fe_lock);
	return err;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_disengage_prepared);


/* F-242 (0194): keysize accessor for the ntuple bridge. */
int fman_pcd_fe_ehash_keysize(struct fman *fm, u8 hw_port_id)
{
	struct fman_pcd *pcd;
	struct fman_pcd_ehash_table *t;
	int ks;

	if (!fm)
		return -EINVAL;
	pcd = fm->pcd;
	if (!pcd)
		return -ENXIO;

	spin_lock(&pcd->fe_stats_lock);	/* F-313 */
	t = fman_pcd_ehash_table_for_port(pcd, hw_port_id);
	ks = t ? t->key_size : -ENODEV;
	spin_unlock(&pcd->fe_stats_lock);
	return ks;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_ehash_keysize);

/* F-286: tokens never repeat during the lifetime of the built-in FMan. */
static atomic64_t fman_pcd_fe_token_seq = ATOMIC64_INIT(0);

u64 fman_pcd_fe_alloc_token(void)
{
	s64 old = atomic64_read(&fman_pcd_fe_token_seq);

	while (old < S64_MAX) {
		s64 observed = atomic64_cmpxchg(&fman_pcd_fe_token_seq,
						 old, old + 1);

		if (observed == old)
			return (u64)(old + 1);
		old = observed;
	}
	return 0;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_alloc_token);

/* F-280: the live flow for @key in @t, or NULL. Caller holds fe_lock. */
static struct fman_pcd_ehash_flow *
fman_pcd_ehash_lookup(struct fman_pcd_ehash_table *t, const u8 *key,
		      u8 key_size)
{
	struct fman_pcd_ehash_flow *f;

	if (!key || key_size == 0 || key_size != t->key_size)
		return NULL;
	hlist_for_each_entry(f, &t->bidx[fman_pcd_ehash_bucket_index(key,
					key_size, t->hash_shift, t->hash_mask)],
			     bnode)
		if (f->key_size == key_size &&
		    !memcmp((u8 *)f->record + FMAN_EHASH_FLOW_KEY_OFF, key,
			    key_size))
			return f;
	return NULL;
}

/* F-280: true when another owner holds @key. F-219 evicts a same-key
 * record on insert and delete matches by key alone, so without this one
 * subsystem (ASK, tc-flower, ntuple, WGFP) could replace or remove a
 * record that another subsystem still tracks as its own. */
static bool fman_pcd_ehash_foreign(struct fman_pcd_ehash_table *t,
				   const u8 *key, u8 key_size, u32 owner)
{
	struct fman_pcd_ehash_flow *f = fman_pcd_ehash_lookup(t, key, key_size);

	return f && f->owner != (owner & FMAN_PCD_FE_OWNER_MASK);
}

static int fman_pcd_ehash_token_add_check(struct fman_pcd_ehash_table *t,
					  const u8 *key, u8 key_size,
					  u32 owner, u64 owner_token)
{
	struct fman_pcd_ehash_flow *f = fman_pcd_ehash_lookup(t, key, key_size);

	if (!f)
		return 0;
	if (f->owner != (owner & FMAN_PCD_FE_OWNER_MASK))
		return -EEXIST;
	if (f->owner_token && !owner_token)
		return -EEXIST;
	if (f->owner_token && owner_token < f->owner_token)
		return -ESTALE;
	return 0;
}

/* F-291: caller holds fe_lock across this check and publication. */
static int fman_pcd_fe_flow_ready_locked(struct fman_pcd *pcd, u8 port_id)
{
	struct fman_pcd_fe_port *fp;

	if (port_id < 0x02 || port_id >= 0x28)	/* F-339 */
		return -EINVAL;
	if (test_bit(port_id, pcd->fe_port_faulted))
		return -ESHUTDOWN;
	if (!test_bit(port_id, pcd->fe_port_armed))
		return -ENODEV;
	fp = fman_pcd_fe_port_find(pcd, port_id);
	if (!fp || !fp->table_v4)
		return -ENODEV;
	return 0;
}

/* F-355 (W3-5): members are encoded last to first so every record links an
 * already encoded successor; the caller publishes after dma_wmb(). */
static int fman_pcd_mc_chain_build(struct fman_pcd_ehash_table *t, u32 enq_off,
				   const struct fman_pcd_mc_member *m,
				   unsigned int n,
				   struct fman_pcd_mc_chain **out)
{
	struct fman_pcd_mc_chain *c;
	unsigned int i;
	int err = fman_pcd_mc_members_check(m, n);

	if (err)
		return err;
	c = kzalloc(sizeof(*c), GFP_KERNEL);
	if (!c)
		return -ENOMEM;
	c->pool = t->rec_pool;
	INIT_LIST_HEAD(&c->qnode);
	for (i = 0; i < n; i++) {
		c->rec[i] = dma_pool_zalloc(t->rec_pool, GFP_KERNEL, &c->dma[i]);
		if (!c->rec[i]) {
			fman_pcd_mc_chain_release(c);
			return -ENOMEM;
		}
		c->n++;
		if (!fman_pcd_mc_addr_ok((u64)c->dma[i])) {
			fman_pcd_mc_chain_release(c);
			return -ERANGE;
		}
	}
	for (i = n; i-- > 0;) {
		u8 *ctx = c->rec[i] + FMAN_EHASH_FLOW_REC_SIZE;
		u64 next = i + 1 < n ? (u64)c->dma[i + 1] : 0;

		*(__be32 *)(ctx + FMAN_FE_CTX_MUX_OFF) = cpu_to_be32(enq_off);
		*(__be32 *)(ctx + FMAN_FE_CTX_ENQ_OFF) =
			cpu_to_be32(m[i].tx_fqid & 0x00ffffff);
		err = fman_pcd_mc_encode_member(c->rec[i], &m[i], next,
						(u64)c->dma[i] +
						FMAN_EHASH_FLOW_REC_SIZE);
		if (err) {
			fman_pcd_mc_chain_release(c);
			return err;
		}
	}
	*out = c;
	return 0;
}

/* F-355: the routed table of an armed port, refusing what row 0 cannot
 * reach (F-323: a G4 class owns the UDP HXS). Caller holds fe_lock. */
static int fman_pcd_mc_table_locked(struct fman_pcd *pcd, u8 hw_port_id,
				    const u8 *key,
				    struct fman_pcd_ehash_table **tp)
{
	struct fman_pcd_fe_port *fp;
	struct fman_pcd_ehash_table *t;
	u8 hxs;
	int c, err;

	err = fman_pcd_fe_flow_ready_locked(pcd, hw_port_id);
	if (err)
		return err;
	hxs = fman_pcd_fe_hxs_for_l4_proto(key[41]);
	fp = fman_pcd_fe_port_find(pcd, hw_port_id);
	for (c = 0; hxs && fp && c < FMAN_PCD_FE_MAX_CLASSES; c++)
		if (fp->classes[c].active && fp->classes[c].hxs_slot == hxs)
			return -EBUSY;
	t = fman_pcd_ehash_table_for_port(pcd, hw_port_id);
	if (!t)
		return -ENODEV;
	if (t->key_size != FMAN_PCD_FE_ROUTED_KEY_SIZE)
		return -EINVAL;
	if (t->draining)
		return -ESHUTDOWN;
	if (fman_fpm_inv0_faulted(fman_pcd_get_fman(pcd)))
		return -ESHUTDOWN;
	err = fman_pcd_ehash_recover(t);
	if (err)
		return err;
	*tp = t;
	return 0;
}

static int fman_pcd_mc_args_ok(struct fman *fm, const u8 *key, u8 key_size,
			       const struct fman_pcd_mc_member *m,
			       unsigned int n, u64 owner_token)
{
	if (!fm || !key || key_size != FMAN_PCD_FE_ROUTED_KEY_SIZE ||
	    !owner_token || key[41] != 17)	/* UDP */
		return -EINVAL;
	return fman_pcd_mc_members_check(m, n);
}

int fman_pcd_fe_mc_root_add(struct fman *fm, u8 hw_port_id, const u8 *key,
			    u8 key_size, const struct fman_pcd_mc_member *m,
			    unsigned int n, u64 owner_token)
{
	struct fman_pcd_ehash_cu *old_cu = NULL;
	struct fman_pcd_mc_chain *c = NULL;
	struct fman_pcd_ehash_flow *flow;
	struct fman_pcd_ehash_table *t;
	struct fman_pcd_fe_obj *enq_obj;
	struct fman_pcd *pcd;
	unsigned int miss_fqid;
	dma_addr_t rdma;
	u32 extc;
	u16 index;
	u8 *r, *ctx;
	int err;

	err = fman_pcd_mc_args_ok(fm, key, key_size, m, n, owner_token);
	if (err)
		return err;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -ENXIO;

	mutex_lock(&pcd->fe_lock);
	err = fman_pcd_mc_table_locked(pcd, hw_port_id, key, &t);
	if (err)
		goto out;
	err = fman_pcd_ehash_token_add_check(t, key, key_size,
					     FMAN_PCD_FE_OWNER_MC, owner_token);
	if (err)
		goto out;
	enq_obj = list_first_entry_or_null(&pcd->fe_enq,
					   struct fman_pcd_fe_obj, node);
	miss_fqid = fman_pcd_resolve_miss_fqid(pcd, hw_port_id);
	if (!enq_obj || !pcd->fe_stats_off || !miss_fqid) {
		err = -ENOENT;
		goto out;
	}
	/* F-219: at most one live record per key (our own older root). */
	err = fman_pcd_ehash_del_key(t, key, key_size);
	if (err && err != -ENOENT)
		goto out;
	err = fman_pcd_mc_chain_build(t, (u32)enq_obj->muram_off, m, n, &c);
	if (err)
		goto out;

	flow = kzalloc(sizeof(*flow), GFP_KERNEL);
	r = flow ? dma_pool_zalloc(t->rec_pool, GFP_KERNEL, &rdma) : NULL;
	if (!r) {
		kfree(flow);
		fman_pcd_mc_chain_release(c);
		err = -ENOMEM;
		goto out;
	}
	ctx = r + FMAN_EHASH_FLOW_REC_SIZE;
	*(__be32 *)(ctx + FMAN_FE_CTX_MUX_OFF) = cpu_to_be32((u32)enq_obj->muram_off);
	*(__be32 *)(ctx + FMAN_FE_CTX_ENQ_OFF) = cpu_to_be32(miss_fqid & 0x00ffffff);
	err = fman_pcd_mc_encode_root(r, key, m[0].eth_type,
				      (u32)pcd->fe_stats_off, (u64)c->dma[0],
				      (u64)rdma + FMAN_EHASH_FLOW_REC_SIZE);
	if (err) {
		dma_pool_free(t->rec_pool, r, rdma);
		kfree(flow);
		fman_pcd_mc_chain_release(c);
		goto out;
	}
	index = fman_pcd_ehash_bucket_index(key, key_size, t->hash_shift,
					    t->hash_mask);
	flow->owner = FMAN_PCD_FE_OWNER_MC;
	flow->owner_token = owner_token;
	flow->record = r;
	flow->record_dma = rdma;
	flow->ctx = ctx;
	flow->ctx_dma = rdma + FMAN_EHASH_FLOW_REC_SIZE;
	flow->bucket_h = (u64 *)((u8 *)t->table_base +
				 (size_t)index * FMAN_EHASH_BUCKET_SIZE);
	flow->index = index;
	flow->key_size = key_size;
	flow->mc = c;

	/* The publish's barrier orders the chain and root before the head. */
	dma_wmb();
	spin_lock(&pcd->fe_stats_lock);
	hlist_add_head(&flow->bnode, &t->bidx[index]);
	spin_unlock(&pcd->fe_stats_lock);
	err = fman_pcd_ehash_bucket_publish(t, index, NULL, &old_cu);
	if (err) {
		spin_lock(&pcd->fe_stats_lock);
		hlist_del(&flow->bnode);
		spin_unlock(&pcd->fe_stats_lock);
		dma_pool_free(t->rec_pool, r, rdma);
		kfree(flow);
		fman_pcd_mc_chain_release(c);
		goto out;
	}
	list_add(&flow->node, &t->flows);
	if (fman_pcd_ehash_sync(t, &extc)) {
		ehash_insert_sync_timeouts++;
		if (old_cu)
			list_add_tail(&old_cu->quarantine_node,
				      &t->quarantined_cu);
		t->poisoned = true;
		pr_warn_ratelimited("fman_pcd: F-355 mc root insert SYNC failed (fmfp_extc=0x%08x): bucket %u generation quarantined\n",
				    extc, index);
	} else if (old_cu) {
		fman_pcd_ehash_cu_free(t, old_cu);
	}
out:
	mutex_unlock(&pcd->fe_lock);
	return err;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_mc_root_add);

int fman_pcd_fe_mc_root_update(struct fman *fm, u8 hw_port_id,
			       const u8 *key, u8 key_size,
			       const struct fman_pcd_mc_member *m,
			       unsigned int n, u64 owner_token)
{
	struct fman_pcd_mc_chain *c = NULL, *old;
	struct fman_pcd_ehash_flow *f;
	struct fman_pcd_ehash_table *t;
	struct fman_pcd_fe_obj *enq_obj;
	struct fman_pcd *pcd;
	u8 l3;
	u32 extc;
	int err;

	err = fman_pcd_mc_args_ok(fm, key, key_size, m, n, owner_token);
	if (err)
		return err;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -ENXIO;

	mutex_lock(&pcd->fe_lock);
	err = fman_pcd_mc_table_locked(pcd, hw_port_id, key, &t);
	if (err)
		goto out;
	f = fman_pcd_ehash_lookup(t, key, key_size);
	if (!f) {
		err = -ENOENT;
		goto out;
	}
	l3 = m[0].eth_type == 0x0800 ? FMAN_PCD_MC_OPC_UPDATE_TTL :
				       FMAN_PCD_MC_OPC_UPDATE_HOPLIMIT;
	if (f->owner != FMAN_PCD_FE_OWNER_MC || f->owner_token != owner_token ||
	    !f->mc || ((u8 *)f->record)[FMAN_PCD_MC_ROOT_OPC_OFF + 3] != l3) {
		err = -ESTALE;
		goto out;
	}
	enq_obj = list_first_entry_or_null(&pcd->fe_enq,
					   struct fman_pcd_fe_obj, node);
	if (!enq_obj) {
		err = -ENOENT;
		goto out;
	}
	err = fman_pcd_mc_chain_build(t, (u32)enq_obj->muram_off, m, n, &c);
	if (err)
		goto out;
	/* One aligned 64-bit store: a lookup sees the old or the new chain. */
	dma_wmb();
	WRITE_ONCE(*(__be64 *)((u8 *)f->record + FMAN_PCD_MC_ROOT_REPL_OFF),
		   cpu_to_be64((u64)c->dma[0]));
	old = f->mc;
	f->mc = c;
	err = fman_pcd_ehash_sync(t, &extc);
	if (err) {
		list_add_tail(&old->qnode, &t->quarantined_mc);
		t->poisoned = true;
		pr_warn_ratelimited("fman_pcd: F-355 mc chain swap SYNC failed (%d, fmfp_extc=0x%08x): old chain quarantined\n",
				    err, extc);
	} else {
		fman_pcd_mc_chain_release(old);
	}
out:
	mutex_unlock(&pcd->fe_lock);
	return err;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_mc_root_update);

int fman_pcd_fe_flow_add(struct fman *fm, u8 hw_port_id,
			 const struct fman_pcd_fe_flow_action *action)
{
	struct fman_pcd *pcd;
	struct fman_pcd_ehash_table *t;
	struct fman_pcd_fe_obj *enq_obj;
	u32 target_fqid;
	int err;

	if (!fm || !action || action->key_size == 0)
		return -EINVAL;
	if (action->vlan_flags & FMAN_PCD_VLANF_NATT_INBOUND)
		return -EINVAL;
	if ((action->flags & FMAN_PCD_FE_OWNER_MASK) ==
	    FMAN_PCD_FE_OWNER_DEBUGFS)
		return -EINVAL;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -ENXIO;

	/* F-202(flow-api-lock): serialize production add/delete/clear.
	 * fman_pcd_ehash_{add,del}_key require pcd->fe_lock. */
	mutex_lock(&pcd->fe_lock);
	err = fman_pcd_fe_flow_ready_locked(pcd, hw_port_id);
	if (err) {
		mutex_unlock(&pcd->fe_lock);
		return err;
	}

	/* F-204: select the ehash table by the explicit action->table_idx
	 * (0=IPv4, 1=dormant IPv6). NOT hw_port_id -- that stays the ingress
	 * FMan port for own-port miss-FQID resolution (F-195). */
	/* F-221(add-v4-perport): route IPv4 (table_idx 0) to this ingress
	 * port's own table instance; IPv6 (table_idx 1) stays the global v6
	 * table. hw_port_id is the ingress port passed by ask.ko. */
	/* F-323: strict per-port lookup across primary (0) and G4 classes (1..MAX).
	 * Refuse unreachable row-0 UDP/ESP inserts when a G4 class owns that HXS
	 * (protects tc-flower, ntuple, WGFP against silent bypass). */
	if (action->table_idx > FMAN_PCD_FE_MAX_CLASSES) {
		mutex_unlock(&pcd->fe_lock);
		return -EINVAL;
	}
	if (action->table_idx == 0 &&
	    action->key_size == FMAN_PCD_FE_ROUTED_KEY_SIZE) {
		u8 hxs = fman_pcd_fe_hxs_for_l4_proto(action->key[41]);

		if (hxs) {
			struct fman_pcd_fe_port *fp_chk =
				fman_pcd_fe_port_find(pcd, hw_port_id);
			int c;

			for (c = 0; fp_chk && c < FMAN_PCD_FE_MAX_CLASSES; c++)
				if (fp_chk->classes[c].active &&
				    fp_chk->classes[c].hxs_slot == hxs) {
					mutex_unlock(&pcd->fe_lock);
					return -EBUSY;
				}
		}
	}
	t = fman_pcd_ehash_table_for_port_class(pcd, hw_port_id,
						action->table_idx);
	if (!t) {
		mutex_unlock(&pcd->fe_lock);
		return -ENODEV;
	}
	{
		int err = fman_pcd_ehash_token_add_check(t, action->key,
						     action->key_size,
						     action->flags,
						     action->owner_token);

		if (err) {
			mutex_unlock(&pcd->fe_lock);
			return err;
		}
	}

	/* F-339: an O/H port has no receive queue to fall back to. */
	if (hw_port_id < 0x08 && !action->drop_action &&
	    !action->rx_fqid && !action->tx_fqid) {
		mutex_unlock(&pcd->fe_lock);
		return -EINVAL;
	}

	/* F-193(prod-flow-add-target-fqid): resolve the own-port fallback FQID
	 * once so F-198's TX terminal can select tx_fqid || target_fqid. */
	target_fqid = fman_pcd_resolve_miss_fqid(pcd, hw_port_id);

	/* F-175: action->enq_off is now interpreted as the target FQID;
	 * the ENQ singleton offset is looked up here, matching the
	 * fe_flow debugfs path (fman_pcd_fe_flow_write).
	 */
	enq_obj = list_first_entry_or_null(&pcd->fe_enq,
					   struct fman_pcd_fe_obj, node);
	if (!enq_obj) {
		mutex_unlock(&pcd->fe_lock);
		return -ENOENT;
	}

	{
		/* F-188(prod-flow-target): the record's target FQID must be the
		 * frame's OWN-port RX FQID (E25: cross-port enqueues drop in the
		 * dpaa driver; the ask path was passing the ENQ FE's MURAM
		 * offset via action->enq_off -- an invalid FQID). Resolve it
		 * from the port, same source the miss path uses.
		 */
		/* F-241 (0194): per-record RX target first (plain ENQUEUE_PKT),
		 * then the F-198 TX terminal, then the port default (F-188/F-193).
		 * The L2/TX terminal stays gated on tx_fqid alone below. */
		/* F-252 (0200): F-251's live trace showed rec_ctx correctly
		 * resolving to pcd->fe_exit_off, yet matched frames still
		 * deliver -- the debugfs 'add drop' path (0197) that DOES
		 * discard on this silicon never parses an fqid and leaves its
		 * local default at 0 (F-175), while this path was still
		 * writing the record's own embedded ENQUEUE_PKT param with a
		 * real, valid port FQID regardless of drop_action. F-247's
		 * comment ("the enqueue params are irrelevant") was the
		 * unverified assumption -- force the embedded fqid to 0 for
		 * drop records so the only difference from the proven-working
		 * debugfs record is the source (production vs debugfs), not
		 * the record contents. */
		u32 hit_fqid = action->drop_action ? 0 :
			       (action->rx_fqid ? action->rx_fqid :
			       (action->tx_fqid ? action->tx_fqid : target_fqid));
		const u8 *l2_dst = action->tx_fqid ? action->next_hop_mac : NULL;
		const u8 *l2_src = action->tx_fqid ? action->egress_mac : NULL;
		u16 l2_eth = action->tx_fqid ? action->eth_type : 0;
		struct fman_pcd_nat_params _nat = {
			.flags  = action->nat_flags,
			.is_v6  = (action->eth_type == 0x86dd),
			.sport  = action->nat_sport,
			.dport  = action->nat_dport,
		};
		struct fman_pcd_vlan_params _vlan = {
			.flags     = action->vlan_flags,
			.ingress_vid = action->vlan_ingress_vid,
			.push_tci  = action->vlan_push_tci,
			.push_tpid = action->vlan_push_tpid,
			.pppoe_sid = action->pppoe_sid,	/* F-261 */
			.egress_mtu = action->egress_mtu,	/* F-262 */
			.dscp_fq_map = action->dscp_fq_map,	/* F-328 */
			.sec_plcr_pp_no = action->sec_plcr_pp_no,	/* F-344 */
			.sec_police = action->sec_police,	/* F-344 */
			.tnl_type    = action->tnl_type,	/* F-358 */
			.tnl_hdr_len = action->tnl_hdr_len,	/* F-358 */
			.push_tci2   = action->vlan_push_tci2,	/* F-350 */
			.push_tpid2  = action->vlan_push_tpid2,	/* F-350 */
			.dscp_pcp_map = action->dscp_pcp_map,	/* F-350 */
			.natpt_dir = action->natpt_dir,	/* F-357 */
			.natpt_tmpl_len = action->natpt_tmpl_len,
			.natpt_word = action->natpt_word,
		};
		memcpy(_vlan.natpt_tmpl, action->natpt_tmpl,
		       sizeof(_vlan.natpt_tmpl));
		/* F-357 (X2): unlock fe_lock before refusing a NATPT record
		 * that is not a bare L2/TX probe record. */
		if (action->natpt_dir &&
		    (!action->tx_fqid || action->rx_fqid || action->drop_action ||
		     action->nat_flags || action->vlan_flags || action->egress_mtu ||
		     action->sec_police || action->dscp_fq_map ||
		     action->dscp_pcp_map || action->vlan_push_tpid2 ||
		     fman_pcd_natpt_check(&_vlan, action->eth_type))) {
			mutex_unlock(&pcd->fe_lock);
			return -EINVAL;
		}
		if ((_vlan.push_tpid2 &&
		     (!(_vlan.flags & FMAN_PCD_VLANF_PUSH) ||
		      (_vlan.flags & FMAN_PCD_VLANF_PPPOE_INSERT) ||
		      (_vlan.push_tpid2 != 0x88a8 /* ETH_P_8021AD */ &&
		       _vlan.push_tpid2 != 0x8100 /* ETH_P_8021Q */) ||
		      _vlan.push_tpid != 0x8100 /* ETH_P_8021Q */)) ||
		    (_vlan.dscp_pcp_map &&
		     !fman_pcd_pcp_flow_ok_locked(pcd, &_vlan,
						  action->dscp_pcp_port))) {
			/* F-350: unlock fe_lock before returning. F-354: bit 30
			 * needs the verified owner of the FMan-global map. */
			mutex_unlock(&pcd->fe_lock);
			return -EOPNOTSUPP;
		}
		int err;

		memcpy(_vlan.tnl_hdr, action->tnl_hdr, sizeof(_vlan.tnl_hdr));	/* F-358 */
		memcpy(_nat.sip, action->nat_sip, 16);
		memcpy(_nat.dip, action->nat_dip, 16);
		/* F-247 (0196): the drop terminal - the record's ctx names the
		 * EXIT singleton (the DEALLOCATE discard) and the enqueue params
		 * are irrelevant. */
		unsigned long rec_ctx = action->drop_action ?
					pcd->fe_exit_off : (u32)enq_obj->muram_off;
		/* F-251 (0199): live trace of the drop-ctx computation -- is
		 * pcd->fe_exit_off actually the sane nonzero MURAM offset the
		 * debugfs 'add drop' path (0197) observed, at the moment a
		 * production caller (the tc-flower hook, 0198) reaches here? */
		if (action->drop_action)
			pr_debug("fman_pcd: F-251 drop-ctx port=%u fe_exit_off=%#lx enq_muram=%#lx rec_ctx=%#lx hit_fqid=%u key_size=%u tbl_idx=%u\n",
				hw_port_id, pcd->fe_exit_off, enq_obj->muram_off,
				rec_ctx, hit_fqid, action->key_size,
				action->table_idx);
		err = fman_pcd_ehash_add_key(t, action->key, action->key_size,
						 (u32)rec_ctx, hit_fqid,
						 action->natpt_dir != 0 /* F-357: probe counts HITs */,
						 l2_dst, l2_src, l2_eth,
						 &_nat,
						 (action->vlan_flags ||
						  action->egress_mtu ||
						  action->dscp_fq_map ||
						  action->sec_police ||
						  action->natpt_dir ||
						  action->tnl_type) ? &_vlan : NULL,
						 action->flags & FMAN_PCD_FE_OWNER_MASK,
						 action->owner_token);

	if (!err) {
		/* F-177 (T-M3-R Phase 2 item 2): assert FMFP_EXTC[INV0] SYNC
		 * after the bucket-head publish, mirroring F-168's SYNC on
		 * FMBM_RCCB (RM S5.12.14.1: required after changing a live
		 * FMan-controller-walked structure, before dispatch into it
		 * is safe). Best-effort: a timeout is logged but does not
		 * fail the insert -- this is a diagnostic probe of whether
		 * the ehash bucket table needs the same nudge as AC_CC
		 * dispatch did, not a confirmed hardware requirement yet.
		 */
		struct fman *__f177_fman = fman_pcd_get_fman(pcd);

		if (__f177_fman) {
			/* Local constants, not F-167's FMAN_FPM_EXTC_* macros --
			 * those are #defined later in this file (near fe_arm's
			 * fops), after this insertion point, so they are not yet
			 * visible here. Matches F-168's own precedent of a
			 * self-contained local const for the same register.
			 */
			u32 __f177_extc;
			unsigned int __f177_polls;
			int __f177_err;

			__f177_err = fman_fpm_extc_sync(__f177_fman,
							 &__f177_extc,
							 &__f177_polls);
			if (__f177_err) {
				ehash_insert_sync_timeouts++;
				dev_warn(fman_get_dev(pcd->fman),
					 "fe_flow: F-177 FMFP_EXTC SYNC refused or failed (%d, polls=%u, fmfp_extc=0x%08x)\n",
					 __f177_err, __f177_polls, __f177_extc);
			} else {
				dev_dbg(fman_get_dev(pcd->fman),	/* F-265 */
					 "fe_flow: F-177 FMFP_EXTC SYNC cleared after %u poll(s)\n",
					 __f177_polls);
			}
		}
	}
		mutex_unlock(&pcd->fe_lock);
		return err;
	}
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_flow_add);

/* F-328 (G10 Phase 3): update one DSCP->FQID slot in shadow + MURAM. */
int fman_pcd_dscp_map_set(struct fman *fm, u8 dscp, u32 fqid)
{
	struct fman_pcd *pcd;
	struct muram_info *muram;
	u32 val = fqid & 0x00ffffffU;

	if (!fm || dscp >= FMAN_EHASH_DSCP_MAP_COUNT)
		return -EINVAL;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -ENODEV;
	mutex_lock(&pcd->fe_lock);
	pcd->fe_dscp_map[dscp] = val;
	if (pcd->fe_frag_off) {
		muram = fman_get_muram(pcd->fman);
		if (muram) {
			void __iomem *v = (void __iomem *)(void *)
				fman_muram_offset_to_vbase(muram,
					pcd->fe_frag_off +
					FMAN_EHASH_DSCP_MAP_OFF +
					(unsigned long)dscp * 4);
			iowrite32be(val, v);
		}
	}
	mutex_unlock(&pcd->fe_lock);
	return 0;
}
EXPORT_SYMBOL_GPL(fman_pcd_dscp_map_set);

/* F-328 (G10 Phase 3): zero all 64 DSCP->FQID slots in shadow + MURAM. */
void fman_pcd_dscp_map_clear_all(struct fman *fm)
{
	struct fman_pcd *pcd;
	struct muram_info *muram;
	unsigned int i;

	if (!fm)
		return;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return;
	mutex_lock(&pcd->fe_lock);
	memset(pcd->fe_dscp_map, 0, sizeof(pcd->fe_dscp_map));
	if (pcd->fe_frag_off) {
		muram = fman_get_muram(pcd->fman);
		if (muram) {
			void __iomem *v = (void __iomem *)(void *)
				fman_muram_offset_to_vbase(muram,
					pcd->fe_frag_off +
					FMAN_EHASH_DSCP_MAP_OFF);
			for (i = 0; i < FMAN_EHASH_DSCP_MAP_COUNT; i++)
				iowrite32be(0, v + i * 4);
		}
	}
	mutex_unlock(&pcd->fe_lock);
}
EXPORT_SYMBOL_GPL(fman_pcd_dscp_map_clear_all);

/* F-354: any live or quarantined record still carrying bit 30? */
static bool fman_pcd_pcp_flows_live_locked(struct fman_pcd *pcd)
{
	struct fman_pcd_ehash_table *t;
	struct fman_pcd_ehash_flow *flow;

	list_for_each_entry(t, &pcd->fe_ehash_tables, node) {
		list_for_each_entry(flow, &t->flows, node)
			if (flow->dscp_pcp)
				return true;
		list_for_each_entry(flow, &t->quarantined_flows, node)
			if (flow->dscp_pcp)
				return true;
	}
	return false;
}

static int fman_pcd_pcp_map_set_locked(struct fman_pcd *pcd, u8 port,
				       const u8 *in, unsigned int n)
{
	u8 map[FMAN_EHASH_PCP_MAP_COUNT];
	bool usable, flows;
	int err;

	if (port < 0x02 || port >= 0x28)
		return -EINVAL;
	err = fman_pcd_pcp_map_compile(in, n, map, &usable);
	if (err)
		return err;
	if (pcd->fe_pcp_owner && pcd->fe_pcp_owner != port)
		return -EBUSY;
	flows = fman_pcd_pcp_flows_live_locked(pcd);
	if (flows && !usable)
		return -EBUSY;
	memcpy(pcd->fe_pcp_map, map, sizeof(map));
	pcd->fe_pcp_owner = port;
	pcd->fe_pcp_usable = usable;
	err = fman_pcd_pcp_map_sync_locked(pcd, fman_pcd_pcp_map_vbase(pcd));
	if (err && !flows) {
		memset(pcd->fe_pcp_map, 0, sizeof(pcd->fe_pcp_map));
		pcd->fe_pcp_owner = 0;
		pcd->fe_pcp_usable = false;
		fman_pcd_pcp_map_sync_locked(pcd, fman_pcd_pcp_map_vbase(pcd));
	}
	return err;
}

static int fman_pcd_pcp_map_clear_locked(struct fman_pcd *pcd, u8 port)
{
	if (!pcd->fe_pcp_owner || pcd->fe_pcp_owner != port)
		return -ENOENT;
	if (fman_pcd_pcp_flows_live_locked(pcd))
		return -EBUSY;
	memset(pcd->fe_pcp_map, 0, sizeof(pcd->fe_pcp_map));
	pcd->fe_pcp_owner = 0;
	pcd->fe_pcp_usable = false;
	return fman_pcd_pcp_map_sync_locked(pcd, fman_pcd_pcp_map_vbase(pcd));
}

/* F-354 (W3-1): register @hw_port_id as the FMan's DSCP->PCP owner. */
int fman_pcd_dscp_pcp_map_set(struct fman *fm, u8 hw_port_id,
			      const u8 *map, unsigned int n)
{
	struct fman_pcd *pcd;
	int err;

	if (!fm || !map)
		return -EINVAL;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -ENODEV;
	mutex_lock(&pcd->fe_lock);
	err = fman_pcd_pcp_map_set_locked(pcd, hw_port_id, map, n);
	mutex_unlock(&pcd->fe_lock);
	return err;
}
EXPORT_SYMBOL_GPL(fman_pcd_dscp_pcp_map_set);

/* F-354 (W3-1): zero the map and release ownership; -EBUSY while any
 * record with bit 30 is still installed. */
int fman_pcd_dscp_pcp_map_clear(struct fman *fm, u8 hw_port_id)
{
	struct fman_pcd *pcd;
	int err;

	if (!fm)
		return -EINVAL;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -ENODEV;
	mutex_lock(&pcd->fe_lock);
	err = fman_pcd_pcp_map_clear_locked(pcd, hw_port_id);
	mutex_unlock(&pcd->fe_lock);
	return err;
}
EXPORT_SYMBOL_GPL(fman_pcd_dscp_pcp_map_clear);

int fman_pcd_dscp_pcp_port_state(struct fman *fm, u8 hw_port_id)
{
	struct fman_pcd *pcd;
	int state;

	if (!fm)
		return -EINVAL;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -ENODEV;
	mutex_lock(&pcd->fe_lock);
	if (!pcd->fe_pcp_owner || pcd->fe_pcp_owner != hw_port_id)
		state = 0;
	else
		state = pcd->fe_pcp_usable ? 1 : -EOPNOTSUPP;
	mutex_unlock(&pcd->fe_lock);
	return state;
}
EXPORT_SYMBOL_GPL(fman_pcd_dscp_pcp_port_state);

static int fman_pcd_pcp_map_dbg_show(struct seq_file *s, void *unused)
{
	struct fman_pcd *pcd = s->private;

	mutex_lock(&pcd->fe_lock);
	fman_pcd_pcp_map_show_locked(s, pcd);
	mutex_unlock(&pcd->fe_lock);
	return 0;
}

static int fman_pcd_pcp_map_dbg_open(struct inode *inode, struct file *file)
{
	return single_open(file, fman_pcd_pcp_map_dbg_show, inode->i_private);
}

/* "set <port> <8 or 64 PCPs>" or "clear <port>". */
static ssize_t fman_pcd_pcp_map_dbg_write(struct file *file,
					  const char __user *ubuf,
					  size_t count, loff_t *ppos)
{
	struct seq_file *s = file->private_data;
	struct fman_pcd *pcd = s->private;
	char buf[256], *p = buf, *tok, *cmd = NULL;
	unsigned int n = 0, port = 0;
	bool have_port = false;
	u8 vals[64];
	int err;

	if (count == 0 || count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';
	while ((tok = strsep(&p, " \t\n")) != NULL) {
		if (!*tok)
			continue;
		if (!cmd) {
			cmd = tok;
		} else if (!have_port) {
			if (kstrtouint(tok, 0, &port) || port > 0xff)
				return -EINVAL;
			have_port = true;
		} else {
			if (n >= ARRAY_SIZE(vals) || kstrtou8(tok, 0, &vals[n]))
				return -EINVAL;
			n++;
		}
	}
	if (!cmd || !have_port)
		return -EINVAL;

	mutex_lock(&pcd->fe_lock);
	if (!strcmp(cmd, "set"))
		err = fman_pcd_pcp_map_set_locked(pcd, (u8)port, vals, n);
	else if (!strcmp(cmd, "clear") && !n)
		err = fman_pcd_pcp_map_clear_locked(pcd, (u8)port);
	else
		err = -EINVAL;
	mutex_unlock(&pcd->fe_lock);

	return err ? err : count;
}

static const struct file_operations fman_pcd_pcp_map_fops = {
	.owner		= THIS_MODULE,
	.open		= fman_pcd_pcp_map_dbg_open,
	.read		= seq_read,
	.write		= fman_pcd_pcp_map_dbg_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};

static int fman_pcd_fe_flow_del_checked(struct fman *fm, u8 hw_port_id,
					const u8 *key, u8 key_size, u32 owner,
					u64 owner_token, bool check_token)
{
	struct fman_pcd *pcd = fman_get_pcd(fm);
	struct fman_pcd_ehash_table *t;
	static bool f117_announced;

	/* F-221(del-unvoid): hw_port_id now selects the per-port v4 table. */
	if (!pcd)
		return -ENODEV;
	/* F-117 presence marker: one-shot on the first per-key delete. */
	if (!f117_announced) {
		f117_announced = true;
		pr_info("fman_pcd: F-117 per-key ehash delete active\n");
	}
	/* F-202(flow-api-lock): the helper contract requires fe_lock.
	 * Serialize nft async DESTROY against duplicate delete/clear/drain. */
	mutex_lock(&pcd->fe_lock);
	/* F-287: a keyless caller cannot identify the owners to retire. */
	if (!key || key_size == 0) {
		mutex_unlock(&pcd->fe_lock);
		return -EOPNOTSUPP;
	}
	/* F-218: select the ehash table by key length. v6 records (38-byte
	 * key) live in table 1 (F-140/F-204); v4 (14-byte) in table 0.
	 * Without this, a v6 DESTROY scans table 0, misses, and leaks the
	 * table-1 record. Symmetric with the insert-side action->table_idx.
	 */
	/* F-321: strict per-port table lookup only. */
	t = fman_pcd_ehash_table_for_port(pcd, hw_port_id);
	if (!t) {
		mutex_unlock(&pcd->fe_lock);
		return -ENODEV;
	}
	/* A poisoned generation must be settled before a different live
	 * owner can be interpreted as proof that this owner is gone. */
	if (check_token) {
		struct fman_pcd_ehash_flow *f;
		int err;

		if (t->draining) {
			mutex_unlock(&pcd->fe_lock);
			return -ESHUTDOWN;
		}
		err = fman_pcd_ehash_recover(t);
		if (err) {
			mutex_unlock(&pcd->fe_lock);
			return err;
		}
		f = fman_pcd_ehash_lookup(t, key, key_size);
		if (f && (f->owner != (owner & FMAN_PCD_FE_OWNER_MASK) ||
			  f->owner_token != owner_token)) {
			mutex_unlock(&pcd->fe_lock);
			return -ESTALE;
		}
	} else {
		struct fman_pcd_ehash_flow *f =
			fman_pcd_ehash_lookup(t, key, key_size);

		if (f && f->owner == (owner & FMAN_PCD_FE_OWNER_MASK) &&
		    f->owner_token) {
			mutex_unlock(&pcd->fe_lock);
			return -EBUSY;
		}
	}
	/* F-280: another owner's record is not ours to delete; for this
	 * caller the key is already gone. */
	if (fman_pcd_ehash_foreign(t, key, key_size, owner)) {
		mutex_unlock(&pcd->fe_lock);
		return 0;
	}
	{
		int err = fman_pcd_ehash_del_key(t, key, key_size);

		mutex_unlock(&pcd->fe_lock);
		/* A delayed duplicate DESTROY or clear-all winner is a clean
		 * idempotent no-op: no silicon record remains to remove. */
		return err == -ENOENT ? 0 : err;
	}
}
int fman_pcd_fe_flow_del_owner(struct fman *fm, u8 hw_port_id,
			       const u8 *key, u8 key_size, u32 owner)
{
	return fman_pcd_fe_flow_del_checked(fm, hw_port_id, key, key_size,
					    owner, 0, false);
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_flow_del_owner);

int fman_pcd_fe_flow_del_identified(struct fman *fm, u8 hw_port_id,
				    const u8 *key, u8 key_size, u32 owner,
				    u64 owner_token)
{
	if (!key || !key_size || !owner_token)
		return -EINVAL;
	return fman_pcd_fe_flow_del_checked(fm, hw_port_id, key, key_size,
					    owner, owner_token, true);
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_flow_del_identified);

int fman_pcd_fe_flow_del(struct fman *fm, u8 hw_port_id,
			 const u8 *key, u8 key_size)
{
	return fman_pcd_fe_flow_del_owner(fm, hw_port_id, key, key_size,
					  FMAN_PCD_FE_OWNER_FDO);
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_flow_del);

/* F-323: class-aware identified flow delete (0 = primary, 1..MAX = G4 class). */
int fman_pcd_fe_class_flow_del_identified(struct fman *fm, u8 hw_port_id,
					  u8 class_idx, const u8 *key,
					  u8 key_size, u32 owner,
					  u64 owner_token)
{
	struct fman_pcd *pcd;
	struct fman_pcd_ehash_table *t;
	struct fman_pcd_ehash_flow *f;
	int err;

	if (class_idx == 0)
		return fman_pcd_fe_flow_del_identified(fm, hw_port_id, key,
						       key_size, owner,
						       owner_token);
	if (!fm || !key || !key_size || !owner_token ||
	    class_idx > FMAN_PCD_FE_MAX_CLASSES)
		return -EINVAL;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -ENODEV;

	mutex_lock(&pcd->fe_lock);
	t = fman_pcd_ehash_table_for_port_class(pcd, hw_port_id, class_idx);
	if (!t) {
		mutex_unlock(&pcd->fe_lock);
		return -ENODEV;
	}
	if (t->draining) {
		mutex_unlock(&pcd->fe_lock);
		return -ESHUTDOWN;
	}
	err = fman_pcd_ehash_recover(t);
	if (err) {
		mutex_unlock(&pcd->fe_lock);
		return err;
	}
	f = fman_pcd_ehash_lookup(t, key, key_size);
	if (f && (f->owner != (owner & FMAN_PCD_FE_OWNER_MASK) ||
		  f->owner_token != owner_token)) {
		mutex_unlock(&pcd->fe_lock);
		return -ESTALE;
	}
	if (fman_pcd_ehash_foreign(t, key, key_size, owner)) {
		mutex_unlock(&pcd->fe_lock);
		return 0;
	}
	err = fman_pcd_ehash_del_key(t, key, key_size);
	mutex_unlock(&pcd->fe_lock);
	return err == -ENOENT ? 0 : err;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_class_flow_del_identified);

/* F-343 (W1-6c): add or update an inbound NAT-T 0x06+0x17+0x03 FE record. */
int fman_pcd_fe_natt_add(struct fman *fm, u8 hw_port_id, u8 table_idx,
			 const u8 *key, u8 key_size, u32 owner,
			 u64 owner_token, __be32 spi, u32 sec_fqid,
			 u8 *slot_out)
{
	struct fman_pcd *pcd;
	struct fman_pcd_ehash_table *t;
	struct fman_pcd_ehash_flow *f;
	struct fman_pcd_fe_obj *enq_obj;
	struct fman_pcd_vlan_params vlan = {
		.flags = FMAN_PCD_VLANF_NATT_INBOUND,
		.natt_spi = spi,
	};
	struct fman *sync_fm;
	int err;

	BUILD_BUG_ON(FMAN_PCD_FE_NATT_MAX_SPI != FMAN_EHASH_NATT_MAX_SPI);
	if (!fm || !key || !key_size || !spi || !sec_fqid || !slot_out ||
	    !owner_token || hw_port_id < 0x08 ||
	    table_idx > FMAN_PCD_FE_MAX_CLASSES ||
	    (owner & FMAN_PCD_FE_OWNER_MASK) == FMAN_PCD_FE_OWNER_DEBUGFS)
		return -EINVAL;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -ENXIO;

	mutex_lock(&pcd->fe_lock);
	err = fman_pcd_fe_flow_ready_locked(pcd, hw_port_id);
	if (err) {
		mutex_unlock(&pcd->fe_lock);
		return err;
	}
	if (table_idx == 0 && key_size == FMAN_PCD_FE_ROUTED_KEY_SIZE) {
		u8 hxs = fman_pcd_fe_hxs_for_l4_proto(key[41]);

		if (hxs) {
			struct fman_pcd_fe_port *fp_chk =
				fman_pcd_fe_port_find(pcd, hw_port_id);
			int c;

			for (c = 0; fp_chk && c < FMAN_PCD_FE_MAX_CLASSES; c++)
				if (fp_chk->classes[c].active &&
				    fp_chk->classes[c].hxs_slot == hxs) {
					mutex_unlock(&pcd->fe_lock);
					return -EBUSY;
				}
		}
	}
	t = fman_pcd_ehash_table_for_port_class(pcd, hw_port_id, table_idx);
	if (!t) {
		mutex_unlock(&pcd->fe_lock);
		return -ENODEV;
	}
	if (t->draining) {
		mutex_unlock(&pcd->fe_lock);
		return -ESHUTDOWN;
	}
	err = fman_pcd_ehash_recover(t);
	if (err) {
		mutex_unlock(&pcd->fe_lock);
		return err;
	}
	/* Without a working barrier the microcode may still read a slot that a
	 * timed-out delete gave up. */
	sync_fm = fman_pcd_get_fman(pcd);
	if (!sync_fm || fman_fpm_inv0_faulted(sync_fm)) {
		mutex_unlock(&pcd->fe_lock);
		return sync_fm ? -EIO : -ENODEV;
	}
	if (key_size != t->key_size) {
		mutex_unlock(&pcd->fe_lock);
		return -EINVAL;
	}

	f = fman_pcd_ehash_lookup(t, key, key_size);
	if (f) {
		size_t opc_off = FMAN_EHASH_FLOW_KEY_OFF +
				 ALIGN(key_size, sizeof(u32));
		size_t param_off = opc_off + 16;
		struct fman_ehash_ipsec_preempt_op *op;
		u8 *r = f->record;
		u16 mask;
		u8 slot;

		if (f->owner != (owner & FMAN_PCD_FE_OWNER_MASK) ||
		    f->owner_token != owner_token ||
		    r[opc_off] != FMAN_EHASH_OPC_PREEMPT_IPSEC) {
			mutex_unlock(&pcd->fe_lock);
			return -EEXIST;
		}
		op = (struct fman_ehash_ipsec_preempt_op *)(r + param_off);
		mask = be16_to_cpu(op->natt_arr_mask);
		for (slot = 0; slot < FMAN_PCD_FE_NATT_MAX_SPI; slot++)
			if (op->spi_param[slot].spi == spi) {
				mutex_unlock(&pcd->fe_lock);
				return -EEXIST;
			}
		/* Only a completed delete clears the SPI: a slot whose delete
		 * failed still belongs to the SA that will retry it. */
		for (slot = 0; slot < FMAN_PCD_FE_NATT_MAX_SPI; slot++)
			if (!(mask & (1u << slot)) && !op->spi_param[slot].spi)
				break;
		if (slot >= FMAN_PCD_FE_NATT_MAX_SPI) {
			mutex_unlock(&pcd->fe_lock);
			return -ENOSPC;
		}
		op->spi_param[slot].spi = spi;
		op->spi_param[slot].fqid = cpu_to_be32(sec_fqid & 0x00ffffffU);
		dma_wmb();
		op->natt_arr_mask |= cpu_to_be16((u16)(1u << slot));
		wmb();
		*slot_out = slot;
		err = 0;
	} else {
		enq_obj = list_first_entry_or_null(&pcd->fe_enq,
						   struct fman_pcd_fe_obj,
						   node);
		if (!enq_obj) {
			mutex_unlock(&pcd->fe_lock);
			return -ENOENT;
		}
		err = fman_pcd_ehash_add_key(t, key, key_size,
					     (u32)enq_obj->muram_off,
					     sec_fqid, false, NULL, NULL, 0,
					     NULL, &vlan,
					     owner & FMAN_PCD_FE_OWNER_MASK,
					     owner_token);
		if (!err)
			*slot_out = 0;
	}
	if (!err) {
		u32 extc;
		unsigned int polls;
		int serr = fman_fpm_extc_sync(sync_fm, &extc, &polls);

		if (serr) {
			ehash_insert_sync_timeouts++;
			dev_warn(fman_get_dev(pcd->fman),
				 "fe_natt: FMFP_EXTC SYNC failed (%d, polls=%u, fmfp_extc=0x%08x)\n",
				 serr, polls, extc);
		}
	}
	mutex_unlock(&pcd->fe_lock);
	return err;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_natt_add);

int fman_pcd_fe_natt_del(struct fman *fm, u8 hw_port_id, u8 table_idx,
			 const u8 *key, u8 key_size, u32 owner,
			 u64 owner_token, u8 slot)
{
	struct fman_pcd *pcd;
	struct fman_pcd_ehash_table *t;
	struct fman_pcd_ehash_flow *f;
	struct fman_ehash_ipsec_preempt_op *op;
	size_t opc_off, param_off;
	u8 *r;
	u32 extc;
	int err;

	if (!fm || !key || !key_size || !owner_token || hw_port_id < 0x08 ||
	    table_idx > FMAN_PCD_FE_MAX_CLASSES ||
	    slot >= FMAN_PCD_FE_NATT_MAX_SPI)
		return -EINVAL;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -ENODEV;

	mutex_lock(&pcd->fe_lock);
	t = fman_pcd_ehash_table_for_port_class(pcd, hw_port_id, table_idx);
	if (!t) {
		mutex_unlock(&pcd->fe_lock);
		return -ENODEV;
	}
	if (t->draining) {
		mutex_unlock(&pcd->fe_lock);
		return -ESHUTDOWN;
	}
	err = fman_pcd_ehash_recover(t);
	if (err) {
		mutex_unlock(&pcd->fe_lock);
		return err;
	}
	f = fman_pcd_ehash_lookup(t, key, key_size);
	if (!f) {
		mutex_unlock(&pcd->fe_lock);
		return 0;
	}
	if (f->owner != (owner & FMAN_PCD_FE_OWNER_MASK) ||
	    f->owner_token != owner_token) {
		mutex_unlock(&pcd->fe_lock);
		return -ESTALE;
	}
	opc_off = FMAN_EHASH_FLOW_KEY_OFF + ALIGN(key_size, sizeof(u32));
	param_off = opc_off + 16;
	r = f->record;
	if (r[opc_off] != FMAN_EHASH_OPC_PREEMPT_IPSEC) {
		mutex_unlock(&pcd->fe_lock);
		return -EINVAL;
	}
	op = (struct fman_ehash_ipsec_preempt_op *)(r + param_off);
	op->natt_arr_mask &= ~cpu_to_be16((u16)(1u << slot));
	wmb();
	if (!op->natt_arr_mask) {
		err = fman_pcd_ehash_del_key(t, key, key_size);
		mutex_unlock(&pcd->fe_lock);
		return err == -ENOENT ? 0 : err;
	}
	/* The caller retires the SA's SEC FQ next: like a record delete, this
	 * needs the ehash barrier, and fails closed. */
	err = fman_pcd_ehash_sync(t, &extc);
	if (err) {
		t->poisoned = true;
	} else {
		op->spi_param[slot].spi = 0;
		op->spi_param[slot].fqid = 0;
		dma_wmb();
	}
	mutex_unlock(&pcd->fe_lock);
	return err;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_natt_del);

/* F-228 (T-M8-3): read one flow's silicon packet/byte counters by key.
 *
 * The FE engine writes packet_count@record+256 and packet_bytes@record+264
 * (big-endian) into every 320-byte ehash record; timestamp@+272 stays 0 in
 * production (TIMESTAMP_EN + MURAM ts pool not implemented). This getter
 * resolves the same per-port table fman_pcd_fe_flow_del() uses, scans the
 * collision chain for @key exactly like fman_pcd_ehash_del_key(), and reads
 * the counters under pcd->fe_stats_lock (F-312; not fe_lock, which writers
 * hold across FMFP_EXTC SYNC polls) with a dma_rmb() before the loads (the FE
 * engine is a concurrent DMA writer). Read-only: no record mutation.
 */
static int fman_pcd_fe_flow_get_stats_checked(struct fman *fm, u8 hw_port_id,
					      const u8 *key, u8 key_size,
					      u64 *packets, u64 *bytes,
					      u32 *timestamp, u32 owner,
					      u64 owner_token, bool check_token)
{
	struct fman_pcd *pcd = fman_get_pcd(fm);
	struct fman_pcd_ehash_table *t;
	struct fman_pcd_ehash_flow *f, *hit = NULL;
	int rc = -ENOENT;
	u64 crc;

	if (!pcd || !key || key_size == 0)
		return -EINVAL;

	/* F-314: the CRC needs no lock; only the table's shift/mask does. */
	crc = fman_pcd_crc64(key, key_size);
	spin_lock(&pcd->fe_stats_lock);	/* F-312 */
	/* F-321: strict per-port table lookup only. */
	t = fman_pcd_ehash_table_for_port(pcd, hw_port_id);
	if (!t) {
		spin_unlock(&pcd->fe_stats_lock);
		return -ENODEV;
	}

	/* F-264: walk the key's bucket only; nf_flowtable polls every hardware
	 * flow each gc pass, so a whole-table scan here was O(N^2) per pass. */
	if (key_size == t->key_size)
		hlist_for_each_entry(f, &t->bidx[fman_pcd_ehash_bucket_from_crc(crc,
					t->hash_shift, t->hash_mask)], bnode) {
			if (f->key_size == key_size &&
			    !memcmp((u8 *)f->record + FMAN_EHASH_FLOW_KEY_OFF,
				    key, key_size)) {
				hit = f;
				break;
			}
		}

	if (hit && check_token &&
	    (hit->owner != (owner & FMAN_PCD_FE_OWNER_MASK) ||
	     hit->owner_token != owner_token)) {
		spin_unlock(&pcd->fe_stats_lock);
		return -ESTALE;
	}
	if (hit) {
		const u8 *r = hit->record;

		const struct fman_ehash_stats_ext *st =
			(const struct fman_ehash_stats_ext *)(r + FMAN_EHASH_STATS_EXT_OFF);

		/* F-347: Order the counter loads after the DMA writer's stores. */
		dma_rmb();
		if (packets)
			*packets = be64_to_cpu(st->packet_count);
		if (bytes)
			*bytes = be64_to_cpu(st->packet_bytes);
		if (timestamp)
			*timestamp = be32_to_cpu(st->timestamp);
		rc = 0;
	}

	spin_unlock(&pcd->fe_stats_lock);
	return rc;
}
int fman_pcd_fe_flow_get_stats(struct fman *fm, u8 hw_port_id,
			       const u8 *key, u8 key_size,
			       u64 *packets, u64 *bytes, u32 *timestamp)
{
	return fman_pcd_fe_flow_get_stats_checked(fm, hw_port_id, key, key_size,
						 packets, bytes, timestamp,
						 0, 0, false);
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_flow_get_stats);

int fman_pcd_fe_flow_get_stats_identified(struct fman *fm, u8 hw_port_id,
					  const u8 *key, u8 key_size,
					  u32 owner, u64 owner_token,
					  u64 *packets, u64 *bytes,
					  u32 *timestamp)
{
	if (!owner_token)
		return -EINVAL;
	return fman_pcd_fe_flow_get_stats_checked(fm, hw_port_id, key, key_size,
						 packets, bytes, timestamp,
						 owner, owner_token, true);
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_flow_get_stats_identified);

/* F-323: class-aware identified flow stats under fe_stats_lock only. */
int fman_pcd_fe_class_flow_get_stats_identified(struct fman *fm, u8 hw_port_id,
						u8 class_idx, const u8 *key,
						u8 key_size, u32 owner,
						u64 owner_token,
						u64 *packets, u64 *bytes,
						u32 *timestamp)
{
	struct fman_pcd *pcd;
	struct fman_pcd_ehash_table *t;
	struct fman_pcd_ehash_flow *f, *hit = NULL;
	int rc = -ENOENT;
	u64 crc;

	if (class_idx == 0)
		return fman_pcd_fe_flow_get_stats_identified(fm, hw_port_id,
							     key, key_size,
							     owner, owner_token,
							     packets, bytes,
							     timestamp);
	if (!fm || !key || !key_size || !owner_token ||
	    class_idx > FMAN_PCD_FE_MAX_CLASSES)
		return -EINVAL;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -EINVAL;

	crc = fman_pcd_crc64(key, key_size);
	spin_lock(&pcd->fe_stats_lock);
	t = fman_pcd_ehash_table_for_port_class(pcd, hw_port_id, class_idx);
	if (!t) {
		spin_unlock(&pcd->fe_stats_lock);
		return -ENODEV;
	}
	if (key_size == t->key_size)
		hlist_for_each_entry(f, &t->bidx[fman_pcd_ehash_bucket_from_crc(crc,
					t->hash_shift, t->hash_mask)], bnode) {
			if (f->key_size == key_size &&
			    !memcmp((u8 *)f->record + FMAN_EHASH_FLOW_KEY_OFF,
				    key, key_size)) {
				hit = f;
				break;
			}
		}
	if (hit && (hit->owner != (owner & FMAN_PCD_FE_OWNER_MASK) ||
		    hit->owner_token != owner_token)) {
		spin_unlock(&pcd->fe_stats_lock);
		return -ESTALE;
	}
	if (hit) {
		const u8 *r = hit->record;

		dma_rmb();
		if (packets)
			*packets = be64_to_cpu(*(const __be64 *)(r + 256));
		if (bytes)
			*bytes = be64_to_cpu(*(const __be64 *)(r + 264));
		if (timestamp)
			*timestamp = be32_to_cpu(*(const __be32 *)(r + 272));
		rc = 0;
	}
	spin_unlock(&pcd->fe_stats_lock);
	return rc;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_class_flow_get_stats_identified);

/* F-315: batched counter read for the ask.ko stats cache; see fman_pcd.h. */
#define FMAN_PCD_FE_SCAN_MAX_BUCKETS	4096	/* per lock hold, empty buckets included */
int fman_pcd_fe_stats_scan(struct fman *fm, u32 owner, u32 *cursor, u32 budget,
			   fman_pcd_fe_stats_fn fn, void *arg)
{
	struct fman_pcd *pcd = fman_get_pcd(fm);
	struct fman_pcd_ehash_table *t;
	struct fman_pcd_ehash_flow *f;
	u32 tbl, b, seen = 0, visited = 0;
	int rc = 0;

	if (!pcd || !cursor || !fn || !budget)
		return -EINVAL;
	owner &= FMAN_PCD_FE_OWNER_MASK;
	tbl = *cursor >> 16;
	b = *cursor & 0xffff;

	spin_lock(&pcd->fe_stats_lock);	/* F-312: what get_stats_checked() holds */
	t = fman_pcd_ehash_table_by_index(pcd, tbl);
	while (t && seen < budget && visited < FMAN_PCD_FE_SCAN_MAX_BUCKETS) {
		/* also a cursor left by a larger table that has since gone */
		if (b > t->hash_mask) {
			t = fman_pcd_ehash_table_by_index(pcd, ++tbl);
			b = 0;
			continue;
		}
		hlist_for_each_entry(f, &t->bidx[b], bnode) {
			const u8 *r = f->record;

			if (f->owner != owner || !f->owner_token)
				continue;
			/* Order the counter loads after the DMA writer's stores. */
			dma_rmb();
			fn(arg, f->owner_token,
			   be64_to_cpu(*(const __be64 *)(r + 256)),
			   be64_to_cpu(*(const __be64 *)(r + 264)));
			seen++;
		}
		b++;
		visited++;
	}
	if (!t) {		/* past the last table: the pass is complete */
		tbl = 0;
		b = 0;
		rc = 1;
	}
	spin_unlock(&pcd->fe_stats_lock);
	*cursor = (tbl << 16) | b;
	return rc;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_stats_scan);

/* F-109: Return the MURAM offset of the first ENQ FE object.
 * Returns 0 if the FE pool is not engaged (fe_refcount == 0) or
 * the enq list is empty.  Caller does NOT need to hold fe_lock
 * for a read — the list is stable once the pool is engaged. */
unsigned long fman_pcd_fe_enq_get_offset(struct fman *fm)
{
	struct fman_pcd *pcd;
	struct fman_pcd_fe_obj *obj;

	if (!fm)
		return 0;
	pcd = fman_get_pcd(fm);
	if (!pcd || pcd->fe_refcount == 0)
		return 0;

	obj = list_first_entry_or_null(&pcd->fe_enq,
				       struct fman_pcd_fe_obj, node);
	return obj ? obj->muram_off : 0;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_enq_get_offset);

/**
 * fman_pcd_init() - initialise the PCD subsystem for an FMan instance.
 * @fman: parent FMan controller.  Must have a live MURAM pool (mainline
 *        fman_config() calls fman_muram_init() before fman_init(); the
 *        integration patch on fman.c calls fman_pcd_init() AFTER that).
 *
 * Allocates per-FMan PCD state, reserves the scratch MURAM partition,
 * initialises the per-engine list registries, creates the debugfs node.
 *
 * Return: valid handle on success; ERR_PTR(-errno) otherwise.  The
 * caller (fman_probe) is responsible for storing the returned pointer
 * on struct fman and arranging teardown via fman_pcd_release().
 */
static const struct file_operations fman_pcd_fe_chain_fops;
static const struct file_operations fman_pcd_fe_disengage_full_fops;
static const struct file_operations fman_pcd_fe_buffer_fops;

/*
 * fman_pcd_fe_verify_internal - pre-flight FE-VM descriptor graph validation.
 * (F-008 / T-P1-1) Walk the engaged port's FE-VM chain and validate critical
 * descriptor words against known-good encodings.  Returns 0 (PASS) or
 * -EPROTO (FAIL — mismatch logged to dmesg).
 *
 * Called automatically by __fman_pcd_fe_arm_engage() BEFORE the KG arm
 * (C2 readback gate: every un-erroring MURAM write is validated before
 * any frame can reach it).  This catches the F-072…F-079 silent-write
 * defect class in milliseconds instead of hours of board probing.
 */
static int fman_pcd_fe_verify_internal(struct fman_pcd *pcd, u8 hw_port_id)
{
	struct muram_info *muram = fman_get_muram(pcd->fman);
	int errs = 0;

	if (!muram)
		return -ENODEV;

	/* ── Step 1: CC root node ────────────────────────────────── */
	if (pcd->fe_root_ad_off) {
		void __iomem *fe = (void *)(void *)fman_muram_offset_to_vbase(muram, pcd->fe_root_ad_off);
		u32 w0 = ioread32be(fe);

		/* F-186/F-190: the CC root AD is now the vendor en_exthash_node
		 * (miss_action_type 0b10 = ENQUE, E25-verified loop-free), which
		 * supersedes the old FE_ENTER CONT_LOOKUP (ALLOCATE bit 23).
		 * Accept either form so the gate does not false-fail on the
		 * vendor node (w0 e.g. 0x8e400000 has no ALLOCATE bit).
		 */
		if ((w0 & 0xC0000000) != 0x80000000 &&
		    !(w0 & 0x00800000)) {
			pr_warn("fman_pcd: verify 0x%02x: CC root w0=0x%08x (neither vendor node nor FE_ENTER ALLOCATE)\n",
				hw_port_id, w0);
			errs++;
		}
	}

	/* ── Step 2: EXT_HASH FE ─────────────────────────────────── */
	if (pcd->fe_hash_off) {
		void __iomem *fe = (void *)(void *)fman_muram_offset_to_vbase(muram, pcd->fe_hash_off);
		u32 w0 = ioread32be(fe);

		/* type must be 0x06 */
		if ((w0 & 0xFF000000) != 0x06000000) {
			pr_warn("fman_pcd: verify 0x%02x: EXT_HASH type 0x%02x != 0x06\n",
				hw_port_id, (w0 >> 24) & 0xFF);
			errs++;
		}

		/* w5 (HIT nextFE) and w6 (MISS nextFE) must be non-zero */
		if (!ioread32be(fe + 20)) {
			pr_warn("fman_pcd: verify 0x%02x: EXT_HASH HIT nextFE == 0\n", hw_port_id);
			errs++;
		}
		if (!ioread32be(fe + 24)) {
			pr_warn("fman_pcd: verify 0x%02x: EXT_HASH MISS nextFE == 0\n", hw_port_id);
			errs++;
		}
	}

	/* ── Step 3: MUX singleton ────────────────────────────────── */
	if (pcd->fe_mux_off) {
		void __iomem *fe = (void *)(void *)fman_muram_offset_to_vbase(muram, pcd->fe_mux_off);
		if ((ioread32be(fe) & 0xFF000000) != 0x04000000) {
			pr_warn("fman_pcd: verify 0x%02x: MUX type mismatch\n", hw_port_id);
			errs++;
		}
	}

	/* ── Step 4: EXIT singleton ───────────────────────────────── */
	if (pcd->fe_exit_off) {
		void __iomem *fe = (void *)(void *)fman_muram_offset_to_vbase(muram, pcd->fe_exit_off);
		u32 w0 = ioread32be(fe);
		if ((w0 & 0xFF800000) != 0x03800000) {
			pr_warn("fman_pcd: verify 0x%02x: EXIT w0=0x%08x (DEALLOCATE missing?)\n",
				hw_port_id, w0);
			errs++;
		}
	}

	if (errs == 0)
		pr_debug("fman_pcd: verify 0x%02x PASSED\n", hw_port_id);
	else
		pr_err("fman_pcd: verify 0x%02x FAILED (%d errors)\n", hw_port_id, errs);

	return errs ? -EPROTO : 0;
}

static const struct file_operations fman_pcd_fe_recover_fops;
struct fman_pcd *fman_pcd_init(struct fman *fman)
{
	struct fman_pcd *pcd;
	struct muram_info *muram;
	int err;

	if (!fman)
		return ERR_PTR(-EINVAL);

	muram = fman_get_muram(fman);
	if (!muram)
		return ERR_PTR(-ENXIO);

	pcd = kzalloc(sizeof(*pcd), GFP_KERNEL);
	if (!pcd)
		return ERR_PTR(-ENOMEM);

	pcd->fman = fman;
	pcd->muram_reserved = FMAN_PCD_MURAM_RESERVED_BYTES;

	mutex_init(&pcd->lock);
	INIT_LIST_HEAD(&pcd->kg_schemes);
	INIT_LIST_HEAD(&pcd->cc_trees);
	INIT_LIST_HEAD(&pcd->manip_profiles);
	INIT_LIST_HEAD(&pcd->plcr_profiles);
	INIT_LIST_HEAD(&pcd->replic_groups);

	mutex_init(&pcd->fe_lock);
	spin_lock_init(&pcd->fe_stats_lock);	/* F-312 */
	INIT_LIST_HEAD(&pcd->fe_available);
	INIT_LIST_HEAD(&pcd->fe_enq);
	INIT_LIST_HEAD(&pcd->fe_ports);
	INIT_LIST_HEAD(&pcd->fe_singletons);
	INIT_LIST_HEAD(&pcd->fe_ehash_tables);

	pcd->muram_offset = fman_muram_alloc(muram,
					     FMAN_PCD_MURAM_RESERVED_BYTES);
	if (IS_ERR_VALUE(pcd->muram_offset)) {
		err = (int)pcd->muram_offset;
		dev_err(fman_get_dev(fman),
			"fman_pcd: cannot reserve %u bytes MURAM (err %d)\n",
			FMAN_PCD_MURAM_RESERVED_BYTES, err);
		goto err_free;
	}

	/*
	 * Sub-allocate all PCD MURAM from the reserved partition via a
	 * gen_pool seeded with [muram_offset, +RESERVED_BYTES).  The
	 * gen_pool "address" space IS the MURAM byte offset, so
	 * fman_pcd_muram_alloc() returns offsets directly usable with
	 * fman_muram_offset_to_vbase().
	 */
	pcd->muram_pool = gen_pool_create(FMAN_PCD_MURAM_ORDER, -1);
	if (!pcd->muram_pool) {
		dev_err(fman_get_dev(fman),
			"fman_pcd: cannot create MURAM sub-pool\n");
		err = -ENOMEM;
		goto err_unreserve;
	}
	err = gen_pool_add(pcd->muram_pool, pcd->muram_offset,
			   FMAN_PCD_MURAM_RESERVED_BYTES, -1);
	if (err) {
		dev_err(fman_get_dev(fman),
			"fman_pcd: cannot seed MURAM sub-pool (err %d)\n",
			err);
		goto err_destroy_pool;
	}

	if (IS_ENABLED(CONFIG_FMAN_PCD_DEBUG_FS)) {
		/* F-191(reg-block): debugfs surface gated behind CONFIG_FMAN_PCD_DEBUG_FS */
		err = fman_pcd_debugfs_root_get();
		if (err) {
			dev_warn(fman_get_dev(fman),
				 "fman_pcd: debugfs root unavailable (err %d) - continuing\n",
				 err);
			/* non-fatal: PCD works without debugfs */
		} else {
			char name[16];

			snprintf(name, sizeof(name), "%d", fman_get_id(fman));
			pcd->debugfs_dir = debugfs_create_dir(name,
							      fman_pcd_debugfs_root);
			if (!IS_ERR_OR_NULL(pcd->debugfs_dir)) {
				debugfs_create_file("muram_budget", 0444,
						    pcd->debugfs_dir, pcd,
						    &fman_pcd_muram_budget_fops);
				fman_pcd_cc_test_debugfs_init(pcd->debugfs_dir, pcd);
				fman_pcd_dcsr_debugfs_init(pcd->debugfs_dir, pcd);
				fman_pcd_hc_debugfs_init(pcd->debugfs_dir, pcd);
				debugfs_create_file("fe_pool", 0644,
						    pcd->debugfs_dir, pcd,
						    &fman_pcd_fe_pool_fops);
				debugfs_create_file("fe_port", 0644,
						    pcd->debugfs_dir, pcd,
						    &fman_pcd_fe_port_fops);
				debugfs_create_file("fe_singletons", 0644,
						    pcd->debugfs_dir, pcd,
						    &fman_pcd_fe_singletons_fops);
				debugfs_create_file("fe_ehash", 0644,
						    pcd->debugfs_dir, pcd,
						    &fman_pcd_ehash_fops);
				debugfs_create_file("fe_pcp_map", 0644,
						    pcd->debugfs_dir, pcd,
						    &fman_pcd_pcp_map_fops);	/* F-354 */
				debugfs_create_file("fe_enq", 0644,
						    pcd->debugfs_dir, pcd,
						    &fman_pcd_fe_enq_fops);
				debugfs_create_file("fe_enter", 0644,
						    pcd->debugfs_dir, pcd,
						    &fman_pcd_fe_enter_fops);
				debugfs_create_file("fe_flow", 0644,
						    pcd->debugfs_dir, pcd,
						    &fman_pcd_fe_flow_fops);
				debugfs_create_file("fe_ehash_stats", 0444,
							    pcd->debugfs_dir, pcd,
							    &fman_pcd_fe_ehash_stats_fops);
							debugfs_create_file("fe_probe", 0444,
						    pcd->debugfs_dir, pcd,
						    &fman_pcd_fe_probe_fops);

		if (!debugfs_create_file("hash_probe", 0444, pcd->debugfs_dir, pcd,
				       &fman_pcd_hash_probe_fops))
			pr_warn("%s: error creating hash_probe\n", __func__);
				debugfs_create_file("probe2", 0444,
						    pcd->debugfs_dir, pcd,
						    &fman_pcd_probe2_fops);
				debugfs_create_file("ic_probe", 0444,
						    pcd->debugfs_dir, pcd,
						    &fman_pcd_ic_probe_fops);
				debugfs_create_file("fe_hashfe", 0644,
						    pcd->debugfs_dir, pcd,
						    &fman_pcd_fe_hashfe_fops);
				debugfs_create_file("fe_hash_probe", 0600,
						    pcd->debugfs_dir, pcd,
						    &fman_pcd_fe_hash_probe_fops);
						debugfs_create_file("fe_disengage_full", 0200, pcd->debugfs_dir, pcd, &fman_pcd_fe_disengage_full_fops);
	debugfs_create_file("fe_buffer", 0444, pcd->debugfs_dir, pcd, &fman_pcd_fe_buffer_fops);
							debugfs_create_file("fe_recover", 0200, pcd->debugfs_dir, pcd, &fman_pcd_fe_recover_fops);
						debugfs_create_file("fe_scaffold", 0444, pcd->debugfs_dir, pcd, &fman_pcd_fe_scaffold_fops);
		debugfs_create_file("fe_arm", 0600,
						    pcd->debugfs_dir, pcd,
						    &fman_pcd_fe_arm_fops);
		debugfs_create_file("fe_extc", 0644,
					    pcd->debugfs_dir, pcd,
					    &fman_pcd_fe_extc_fops);
		debugfs_create_file("fe_kg_ekfc", 0644,
					    pcd->debugfs_dir, pcd,
					    &fman_pcd_fe_kg_ekfc_fops);
		debugfs_create_file("fe_group", 0644,
					    pcd->debugfs_dir, pcd,
					    &fman_pcd_fe_group_fops);
				debugfs_create_file("fe_obs", 0600,
						    pcd->debugfs_dir, pcd,
						    &fman_pcd_fe_obs_fops);
			}
		}

	}
	dev_info(fman_get_dev(fman),
		 "fman_pcd: ready (%u KiB MURAM reserved at offset 0x%lx)\n",
		 FMAN_PCD_MURAM_RESERVED_BYTES / 1024U,
		 pcd->muram_offset);

	return pcd;

err_destroy_pool:
	gen_pool_destroy(pcd->muram_pool);
err_unreserve:
	fman_muram_free_mem(muram, pcd->muram_offset,
			    FMAN_PCD_MURAM_RESERVED_BYTES);
err_free:
	mutex_destroy(&pcd->lock);
	kfree(pcd);
	return ERR_PTR(err);
}
EXPORT_SYMBOL_GPL(fman_pcd_init);

/*
 * F-356 (W4-2, specs/w4-port-recovery-spec.md): FE workspace recovery is
 * off by default and then keeps the F-291 cold-boot refusal with no
 * hardware access. Port stop plus INV0 quiescence is not board-proven yet.
 */
static bool fman_pcd_fe_port_recover_enable;
module_param_named(fe_port_recover, fman_pcd_fe_port_recover_enable, bool, 0600);
MODULE_PARM_DESC(fe_port_recover,
		 "Lab only: allow debugfs FE workspace recovery (W4-2); 0=refuse, cold boot required.");

#define FMAN_FPM_EXTC_INV0	0x80000000U	/* RM 5.7.3.14 bit 0 */
#define FMAN_FPM_PS_STL		0x00800000U	/* RM 5.7.3.25 FMFP_PSn bit 8 */
#define FMAN_FPM_TS_STL		0x02000000U	/* RM 5.7.3.38 FMFP_TSn bit 6 */
#define FMAN_FPM_TNUMS		128

struct fman_pcd_fe_recover_ws {
	struct fman_port *port;
	void __iomem *page_v;
	void __iomem *mgmt_v;
	void __iomem *pool_v;
	unsigned long pool_off;
	unsigned long mgmt_off;
	u8 tnums;
};

/*
 * Spec 3.2: bind the bytes to be written to this port's own allocation and
 * to the pointer the microcode reads. Offsets come from the arm-time record,
 * never from silicon. -EINVAL: the record does not prove ownership;
 * -ESTALE: the live +0x54 or index no longer names the owned allocation.
 * Caller holds fe_lock; nothing is written.
 */
static int fman_pcd_fe_recover_own(struct fman_pcd *pcd, u8 port_id,
				   struct fman_pcd_fe_recover_ws *ws)
{
	struct fman_pcd_fe_port *fp;
	struct muram_info *muram;
	size_t pool_size;
	unsigned long pool;
	u32 params_off;

	if (test_bit(port_id, pcd->fe_port_faulted) ||
	    !test_bit(port_id, pcd->fe_port_armed))
		return -EINVAL;
	fp = fman_pcd_fe_port_find(pcd, port_id);
	if (!fp)
		return -EINVAL;
	muram = fman_get_muram(fman_pcd_get_fman(pcd));
	ws->port = fman_port_lookup_rx(fman_pcd_get_fman(pcd), port_id);
	if (!muram || !ws->port)
		return -ENODEV;
	params_off = fman_port_get_params_page(ws->port);
	ws->tnums = fman_port_get_total_tnums(ws->port);
	pool_size = (size_t)ws->tnums * FMAN_PCD_BMI_FIFO_UNITS * 2;
	if (!params_off || !pcd->muram_pool || !ws->tnums ||
	    !gen_pool_has_addr(pcd->muram_pool, params_off,
			       FMAN_PCD_FE_PARAMS_PAGE_SIZE) ||
	    !gen_pool_has_addr(pcd->muram_pool, fp->mgmt_off, fp->mgmt_size) ||
	    !gen_pool_has_addr(pcd->muram_pool, fp->pool_raw_off,
			       fp->pool_raw_size) ||
	    fp->mgmt_size != 5 + (size_t)ws->tnums ||
	    fp->pool_raw_size != pool_size + FMAN_PCD_BMI_FIFO_UNITS)
		return -EINVAL;
	ws->page_v = (void __iomem *)(void *)fman_muram_offset_to_vbase(muram, params_off);
	ws->mgmt_v = (void __iomem *)(void *)fman_muram_offset_to_vbase(muram, fp->mgmt_off);
	if (!ws->page_v || !ws->mgmt_v)
		return -ENODEV;
	if (!fp->mgmt_off ||
	    ioread32be((u8 __iomem *)ws->page_v + FMAN_PP_FE_MGMT_IDX_OFF) != fp->mgmt_off)
		return -ESTALE;
	pool = ioread32be(ws->mgmt_v) & 0xFFFFFFUL;
	if (!pool || pool != ALIGN(fp->pool_raw_off, FMAN_PCD_BMI_FIFO_UNITS))
		return -ESTALE;
	if (pool + pool_size > fp->pool_raw_off + fp->pool_raw_size)
		return -EINVAL;
	ws->pool_v = (void __iomem *)(void *)fman_muram_offset_to_vbase(muram, pool);
	if (!ws->pool_v)
		return -ENODEV;
	ws->pool_off = pool;
	ws->mgmt_off = fp->mgmt_off;
	return 0;
}

/*
 * Spec 4.1 A1-A4, read-only: exclude the FMan-wide wedge class, which no
 * per-port rewrite can clear. FMFP_DRA is a write, so a stalled task cannot
 * be attributed to a port; any stalled task refuses (decision D2).
 */
static int fman_pcd_fe_recover_wedged(struct fman *fman, u8 port_id,
				      bool check_extc)
{
	unsigned int n;

	if (fman_fpm_inv0_faulted(fman))
		return -EHOSTDOWN;
	if (check_extc && (fman_get_fpm_extc(fman) & FMAN_FPM_EXTC_INV0))
		return -EHOSTDOWN;
	if (fman_get_fpm_port_status(fman, port_id) & FMAN_FPM_PS_STL)
		return -EHOSTDOWN;
	for (n = 0; n < FMAN_FPM_TNUMS; n++)
		if (fman_get_fpm_task_status(fman, n) & FMAN_FPM_TS_STL)
			return -EHOSTDOWN;
	return 0;
}

static bool fman_pcd_fe_port_recover_verify(const struct fman_pcd_fe_recover_ws *ws)
{
	size_t pool_size = (size_t)ws->tnums * FMAN_PCD_BMI_FIFO_UNITS * 2;
	size_t off;
	u8 i;

	for (off = 0; off < pool_size; off++)
		if (ioread8((u8 __iomem *)ws->pool_v + off))
			return false;
	if (ioread32be(ws->mgmt_v) != (0x04000000U | (u32)ws->pool_off))
		return false;
	for (i = 0; i < ws->tnums; i++)
		if (ioread8((u8 __iomem *)ws->mgmt_v + 4 + i) != i)
			return false;
	if (ioread8((u8 __iomem *)ws->mgmt_v + 4 + ws->tnums) != 0xFF)
		return false;
	return !ioread32be((u8 __iomem *)ws->page_v + FMAN_PP_FE_DEPL_CNT_OFF) &&
	       ioread32be((u8 __iomem *)ws->page_v + FMAN_PP_FE_MGMT_IDX_OFF) == ws->mgmt_off;
}

/*
 * Spec 4.2 / 6: ownership, applicability, RX stop with FMBM_RST.BSY drain
 * (F-274), INV0+HC barrier (F-310), stall rescan, then W1-W5 and a full
 * readback. Before W1 every failure leaves the port as found; after W1 a
 * mismatch latches the port faulted with RX stopped until a cold boot.
 */
int fman_pcd_port_recover(struct fman_pcd *pcd, u8 port_id)
{
	struct fman_pcd_fe_recover_ws ws = {};
	struct fman *fman;
	u32 depl, cursor;
	u8 i;
	int err;

	if (!pcd || port_id < 0x08 || port_id >= 0x28)
		return -EINVAL;
	if (!READ_ONCE(fman_pcd_fe_port_recover_enable)) {
		pr_warn_ratelimited("fman_pcd: FE recovery disabled for port 0x%02x; cold boot required\n",
				    port_id);
		return -EOPNOTSUPP;
	}
	fman = fman_pcd_get_fman(pcd);

	/* Everyone else who stops or starts a port (open, stop, margin reprogram,
	 * AF_XDP) holds RTNL; nothing takes it under fe_lock. */
	rtnl_lock();
	mutex_lock(&pcd->fe_lock);
	err = fman_pcd_fe_recover_own(pcd, port_id, &ws);
	if (err) {
		pr_warn("fman_pcd: FE port 0x%02x recovery refused: workspace not proven owned (%d)\n",
			port_id, err);
		goto out;
	}
	depl = ioread32be((u8 __iomem *)ws.page_v + FMAN_PP_FE_DEPL_CNT_OFF);
	cursor = ioread8(ws.mgmt_v);
	err = fman_pcd_fe_recover_wedged(fman, port_id, true);
	if (!err && !depl)
		err = -ENODATA;
	pr_info("fman_pcd: FE port 0x%02x recovery check: extc 0x%08x ps 0x%08x depl %u cursor 0x%02x (%d)\n",
		port_id, fman_get_fpm_extc(fman),
		fman_get_fpm_port_status(fman, port_id), depl, cursor, err);
	if (err)
		goto out;
	if (!fman_port_rx_enabled(ws.port)) {
		err = -ENETDOWN;
		goto out;
	}

	/* F-274: -EBUSY means a task may still be in flight; write nothing. */
	err = fman_port_disable(ws.port);
	if (!err)
		err = fman_pcd_fe_teardown_sync(pcd);
	if (!err)
		err = fman_pcd_fe_recover_wedged(fman, port_id, false);
	if (err) {
		fman_port_enable(ws.port);
		pr_err("fman_pcd: FE port 0x%02x recovery not quiescent (%d); workspace untouched\n",
		       port_id, err);
		goto out;
	}

	memset_io(ws.pool_v, 0, (size_t)ws.tnums * FMAN_PCD_BMI_FIFO_UNITS * 2);
	iowrite32be((u32)ws.pool_off, ws.mgmt_v);
	iowrite8(4, ws.mgmt_v);
	for (i = 0; i < ws.tnums; i++)
		iowrite8(i, (u8 __iomem *)ws.mgmt_v + 4 + i);
	iowrite8(0xFF, (u8 __iomem *)ws.mgmt_v + 4 + ws.tnums);
	iowrite32be(0, (u8 __iomem *)ws.page_v + FMAN_PP_FE_DEPL_CNT_OFF);
	if (!fman_pcd_fe_port_recover_verify(&ws)) {
		set_bit(port_id, pcd->fe_port_faulted);
		pr_err("fman_pcd: FE port 0x%02x recovery readback failed; RX left stopped\n",
		       port_id);
		err = -EIO;
		goto out;
	}
	err = fman_port_enable(ws.port);
	if (err)
		set_bit(port_id, pcd->fe_port_faulted);
	else
		pr_info("fman_pcd: FE port 0x%02x workspace recovered (pool 0x%lx, %u slots)\n",
			port_id, ws.pool_off, ws.tnums);
out:
	mutex_unlock(&pcd->fe_lock);
	rtnl_unlock();
	return err;
}

/*
 * Spec D3, lab only: mark one owned, healthy port as depleted (+0x58 = 1)
 * so the recovery path can be exercised without a flood. Proves only the
 * recovery path, not recovery from real exhaustion.
 */
static int fman_pcd_port_recover_inject(struct fman_pcd *pcd, u8 port_id)
{
	struct fman_pcd_fe_recover_ws ws = {};
	void __iomem *depl_v;
	int err;

	if (!pcd || port_id < 0x08 || port_id >= 0x28)
		return -EINVAL;
	if (!READ_ONCE(fman_pcd_fe_port_recover_enable))
		return -EOPNOTSUPP;
	mutex_lock(&pcd->fe_lock);
	err = fman_pcd_fe_recover_own(pcd, port_id, &ws);
	if (err)
		goto out;
	depl_v = (u8 __iomem *)ws.page_v + FMAN_PP_FE_DEPL_CNT_OFF;
	if (ioread32be(depl_v)) {
		err = -EEXIST;
		goto out;
	}
	iowrite32be(1, depl_v);
	err = ioread32be(depl_v) ? 0 : -EIO;
	pr_warn("fman_pcd: FE port 0x%02x lab depletion injected (%d)\n", port_id, err);
out:
	mutex_unlock(&pcd->fe_lock);
	return err;
}

EXPORT_SYMBOL_GPL(fman_pcd_port_recover);

static int fman_pcd_fe_recover_open(struct inode *inode, struct file *file)
{
	/* Minimal open for a write-only recovery node. */
	return single_open(file, NULL, inode->i_private);
}

/* F-291: do not partially disengage before refusing unsafe recovery. */
static ssize_t fman_pcd_fe_disengage_full_write(struct file *filp,
    const char __user *buf, size_t count, loff_t *offp)
{
    char kbuf[16];
    unsigned int port_id;

    if (!filp->private_data)
        return -EINVAL;
    if (count >= sizeof(kbuf))
        count = sizeof(kbuf) - 1;
    if (copy_from_user(kbuf, buf, count))
        return -EFAULT;
    kbuf[count] = '\0';
    if (sscanf(kbuf, "%x", &port_id) != 1 ||
        port_id < 0x08 || port_id >= 0x28)
        return -EINVAL;
    pr_warn_ratelimited("fman_pcd: full FE disengage disabled for port 0x%02x\n",
                        port_id);
    return -EOPNOTSUPP;
}

static const struct file_operations fman_pcd_fe_disengage_full_fops = {
    .owner = THIS_MODULE,
    .write = fman_pcd_fe_disengage_full_write,
};

static ssize_t fman_pcd_fe_recover_write(struct file *f,
					  const char __user *ubuf,
					  size_t len, loff_t *pos)
{
	struct seq_file *s = f->private_data;
	struct fman_pcd  *pcd = s->private;
	char buf[24];
	const char *arg = buf;
	bool deplete = false;
	u8   port_id;
	int  ret;

	if (!len || len >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, len))
		return -EFAULT;
	buf[len] = '\0';
	/* F-356: "deplete <port>" is the lab-only D3 depletion injection. */
	if (!strncmp(buf, "deplete ", 8)) {
		deplete = true;
		arg = buf + 8;
	}
	if (kstrtou8(arg, 0, &port_id))
		return -EINVAL;
	ret = deplete ? fman_pcd_port_recover_inject(pcd, port_id) :
			 fman_pcd_port_recover(pcd, port_id);
	return ret ? ret : (ssize_t)len;
}

static const struct file_operations fman_pcd_fe_recover_fops = {
	.owner   = THIS_MODULE,
	.open    = fman_pcd_fe_recover_open,
	.write   = fman_pcd_fe_recover_write,
	.release = single_release,
};

/**
 * fman_pcd_release() - tear down the PCD subsystem.
 * @pcd: handle previously returned by fman_pcd_init(). NULL-safe.
 *
 * Frees the MURAM partition, removes debugfs, frees the handle.  WARN
 * on any non-empty list - a consumer leaking a handle is a bug.  At
 * skeleton stage the lists are always empty so the warnings are
 * dormant; they go live as per-engine modules attach entries.
 */
void fman_pcd_release(struct fman_pcd *pcd)
{
	int err;

	if (!pcd)
		return;

	if (IS_ENABLED(CONFIG_FMAN_PCD_DEBUG_FS)) {
		/* F-191(rel-put): root_put only when root_get ran */
		if (!IS_ERR_OR_NULL(pcd->debugfs_dir))
			debugfs_remove_recursive(pcd->debugfs_dir);
		fman_pcd_debugfs_root_put();
	}

	WARN_ON(!list_empty(&pcd->kg_schemes));
	WARN_ON(!list_empty(&pcd->cc_trees));
	WARN_ON(!list_empty(&pcd->manip_profiles));
	WARN_ON(!list_empty(&pcd->replic_groups));

	/* F-220(teardown-order): drain per-port structs (frees + list-removes
	 * each fp->table_v4) BEFORE ehash_drain, which then frees only the
	 * remaining template/v6 tables. Prevents a double-free of per-port
	 * tables that share the fe_ehash_tables list. */
	err = fman_pcd_fe_port_drain(pcd);
	if (!err)
		err = fman_pcd_ehash_drain(pcd);
	if (err) {
		dev_crit(fman_get_dev(pcd->fman),
			 "fman_pcd: teardown incomplete; retaining PCD and DMA owners (%d)\n",
			 err);
		return;
	}
	/* F-352: all FE owners must be drained before reaping PLCR. */
	fman_pcd_plcr_destroy_all(pcd);
	WARN_ON(!list_empty(&pcd->plcr_profiles));
	WARN_ON(!list_empty(&pcd->fe_ports));
	WARN_ON(!list_empty(&pcd->fe_ehash_tables));
	WARN_ON(pcd->fe_refcount != 0);
	if (pcd->fe_refcount)
		fman_pcd_fe_pool_free(pcd);
	mutex_destroy(&pcd->fe_lock);

	if (pcd->muram_pool)
		gen_pool_destroy(pcd->muram_pool);

	if (!IS_ERR_VALUE(pcd->muram_offset))
		fman_muram_free_mem(fman_get_muram(pcd->fman),
				    pcd->muram_offset,
				    pcd->muram_reserved);

	mutex_destroy(&pcd->lock);
	kfree(pcd);
}
EXPORT_SYMBOL_GPL(fman_pcd_release);

/*
 * fman_pcd_fe_root_get_offset - MURAM offset of the engaged FE_ENTER root AD,
 * or 0 if the FE path is not engaged. T-M6-8 R4c: ask.ko passes this as
 * fman_cc_static_tree.miss_fe_off so a CC miss continues into the
 * enhanced-external-hash routed/NAT path (unified CC front-end).
 */
unsigned long fman_pcd_fe_root_get_offset(struct fman *fm)
{
	struct fman_pcd *pcd;

	if (!fm)
		return 0;
	pcd = fman_get_pcd(fm);
	if (!pcd || pcd->fe_refcount == 0)
		return 0;
	return pcd->fe_root_ad_off;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_root_get_offset);

/**
 * fman_pcd_get_muram_budget() - return MURAM accounting snapshot.
 * @pcd: handle.  NULL-safe (returns zeroed struct).
 *
 * Consumed by the debugfs file and by cli op-mode.  Takes the PCD mutex
 * - not safe from atomic context.
 */
struct fman_pcd_muram_budget fman_pcd_get_muram_budget(struct fman_pcd *pcd)
{
	struct fman_pcd_muram_budget out = { 0 };

	if (!pcd)
		return out;

	mutex_lock(&pcd->lock);
	out.reserved_bytes   = pcd->muram_reserved;
	out.used_bytes       = pcd->muram_used;
	out.free_bytes       = pcd->muram_reserved - pcd->muram_used;
	out.high_water_bytes = pcd->muram_high_water;
	mutex_unlock(&pcd->lock);

	return out;
}
EXPORT_SYMBOL_GPL(fman_pcd_get_muram_budget);

/*
 * ASK offload dataplane mode-switch (S0 mainline/RSS <-> S1 ASK/AC_CC).
 *
 * fman_pcd_offload_engage()/_disengage() are the single coarse entry points
 * the out-of-tree ask.ko calls (mirrored into ask_fman_caps.h) to flip ONE
 * RX port between the mainline RSS path and the AC_CC classifier path.  They
 * wrap the EXACT HW-proven reversible sequence validated by the cc_test
 * debugfs node (board patch 0107) and the 100x S0<->S1 soak: a benign
 * single-key CC tree (a graft target only - M1 carries NO classification
 * semantics, the engaged port is never trafficked in the mode-switch gate)
 * plus the KeyGen RSS->AC_CC graft (KGSE_CCBS), with strict reverse teardown.
 *
 * The pcd handle is resolved internally from struct fman so ask.ko - which
 * holds only an opaque struct fman * from fman_bind() - needs to mirror just
 * these two prototypes, never the CC spec struct.  Both take the FMan-side
 * hardware RX port id (eth3 = 0x10).
 */
int fman_pcd_offload_engage(struct fman *fman, u8 hw_port_id)
{
	struct fman_pcd_cc_hw_spec *spec;
	struct fman_pcd *pcd;
	u32 cc_base;
	int err;

	pcd = fman_get_pcd(fman);
	if (!pcd)
		return -ENODEV;

	spec = kzalloc(sizeof(*spec), GFP_KERNEL);
	if (!spec)
		return -ENOMEM;

	/*
	 * One benign exact-match key (IPv4/TCP): a syntactically valid CC root
	 * for the KGSE_CCBS graft to point at.  miss_fqid 0 keeps non-matching
	 * frames on the port's existing RSS path, so even if the engaged port
	 * saw traffic the silicon would fall through to mainline behaviour.
	 * M1 proves only that the switch reverts cleanly; M2+ replaces this
	 * with real per-flow keys.
	 */
	spec->num_keys = 1;
	spec->miss_qband = 0;
	spec->miss_fqid = 0;
	spec->keys[0].present = FMAN_PCD_CC_HW_F_ETHERTYPE |
				FMAN_PCD_CC_HW_F_PROTO;
	spec->keys[0].ethertype_be = cpu_to_be16(0x0800);	/* ETH_P_IP */
	spec->keys[0].proto = 6;				/* IPPROTO_TCP */

	err = fman_pcd_cc_static_install(pcd, hw_port_id, spec);
	kfree(spec);
	if (err)
		return err;

	err = fman_pcd_cc_static_get_base(pcd, hw_port_id, &cc_base);
	if (!err)
		err = fman_pcd_kg_port_attach_cc(pcd, hw_port_id, cc_base);
	if (err) {
		fman_pcd_cc_static_destroy(pcd, hw_port_id);
		return err;
	}

	dev_info(fman_get_dev(fman),
		 "ask offload ENGAGED on port 0x%02x (CC root 0x%x grafted)\n",
		 hw_port_id, cc_base);
	return 0;
}
EXPORT_SYMBOL_GPL(fman_pcd_offload_engage);

void fman_pcd_offload_disengage(struct fman *fman, u8 hw_port_id)
{
	struct fman_pcd *pcd = fman_get_pcd(fman);

	if (!pcd)
		return;

	/*
	 * Reverse of engage, order-critical: detach the KGSE_CCBS graft FIRST
	 * (restores the port's RSS scheme), then free the CC tree.  Both steps
	 * are idempotent, so a disengage with nothing attached is a safe no-op.
	 */
	(void)fman_pcd_kg_port_detach_cc(pcd, hw_port_id);
	fman_pcd_cc_static_destroy(pcd, hw_port_id);

	dev_info(fman_get_dev(fman),
		 "ask offload DISENGAGED on port 0x%02x (RSS restored)\n",
		 hw_port_id);
}
EXPORT_SYMBOL_GPL(fman_pcd_offload_disengage);

/*
 * F-266 control punt (ask.ko tcp_ctl_punt / ttl_punt): a soft-parser program
 * that sends selected frames on an armed RX port to the port's default FQ
 * (the kernel) instead of KeyGen and the FE, as the vendor's cdx_sp.xml does:
 *
 *  FMAN_PCD_PUNT_TCP_CTL  TCP with SYN, FIN or RST (tcp.flags & 7), so
 *                         conntrack sees offloaded flows open and close.
 *  FMAN_PCD_PUNT_TTL      IPv4 TTL <= 1 and IPv6 hop limit <= 1 (A14). The
 *                         FE's UPDATE_TTL drops these silently and
 *                         UPDATE_HOPLIMIT wraps 1 -> 0 and 0 -> 255; the
 *                         kernel sends ICMP time exceeded instead.
 *
 * A matching routine writes NIA and HPNIA = 0x500002 (BMI enqueue to the
 * default FQ) and ends the parse. The parser hands the frame on by NIA (RM
 * 5.9.4.4.4, result array bytes 93-95); the 2026-10-15 program wrote only
 * HPNIA and never punted. Other frames return to the hard parser unchanged.
 *
 * The code is the vendor fmc --sp_only output for
 * specs/reference/ask2-sp/ctl_punt.xml with -t 0x20 (labels in halfwords:
 * TCP 0x20, IPv4 0x33, IPv6 0x47). It holds absolute jumps, so it must sit
 * at parser byte 0x40. The first armed port loads it and the last disarm
 * restores the previous words. Proven on silicon 2026-10-20 (.156, cold
 * boot, live load of these words): FIN/RST close offloaded IPv4/IPv6 flows,
 * TTL/hop limit 1 and 0 get ICMP time exceeded, bulk data stays in the FE.
 */
#define FMAN_PCD_PRS_RPIMAC		0x844		/* FMPR_RPIMAC, parser block */
#define FMAN_PCD_PRS_RPIMAC_PEN		0x00000001
#define FMAN_PCD_PRS_RPIMAC_PSTAT	0x00000100
#define FMAN_PCD_PRS_IDLE_POLLS		1000		/* x 1 us */
#define FMAN_PCD_PUNT_BASE_LABEL	0x020
#define FMAN_PCD_PUNT_OFF		(FMAN_PCD_PUNT_BASE_LABEL * 2)
#define FMAN_PCD_PUNT_PORTS		16
#define FMAN_PCD_PUNT_NHXS		3

/* F-334: fmc --sp_only -t 0x20 of specs/reference/ask2-sp/ctl_punt.xml
 * (34 words, 0x040..0x0c7 < 0x100): adds IPv4 hlen!=5 and IPv6 nexthdr==0. */
static const u32 fman_pcd_punt_code[] = {
	0x0000b78a, 0x00da0007, 0x00000000, 0x00004031,
	0x0000095f, 0x00020050, 0x094f0002, 0x00500001,
	0x1bff0001, 0x1bfe0000, 0xa38e4040, 0x00010000,
	0xa38e4040, 0x00000000, 0x83865040, 0x00051847,
	0x095f0002, 0x0050094f, 0x00020050, 0x1bff0001,
	0x1bfe0001, 0x1bfe0000, 0x9f8e4058, 0x00010000,
	0x9f8e4058, 0x00000000, 0x9b8e4058, 0x0000185f,
	0x095f0002, 0x0050094f, 0x00020050, 0x1bff0001,
	0x1bfe0001, 0x1bfe0000,
};

/* HXS attachments; attached bit i of a port = entry i. */
static const struct {
	u32 feature;
	u8 hxs;
	u16 label;
} fman_pcd_punt_hxs[FMAN_PCD_PUNT_NHXS] = {
	{ FMAN_PCD_PUNT_TCP_CTL, 10, 0x020 },	/* TCP HXS, pmda+0x50 */
	{ FMAN_PCD_PUNT_TTL, 5, 0x033 },	/* IPv4 HXS, pmda+0x28 */
	{ FMAN_PCD_PUNT_TTL, 6, 0x04b },	/* F-334: IPv6 HXS, pmda+0x30 */
};

#define FMAN_PCD_PUNT_TCP_RSS_WORDS	10U
#define FMAN_PCD_PUNT_TCP_RSS_SLOTS	3U
struct fman_pcd_punt_port {
	struct fman_port *port;		/* set while any HXS is attached */
	u8 hw_port_id;
	u8 attached;
	u32 saved_ssa[FMAN_PCD_PUNT_NHXS];
	/* F-332: per-port TCP HXS 4-core RSS punt state in G4 parser arena. */
	bool tcp_rss_active;
	u8 tcp_rss_sid;
	u16 tcp_prs_off;
	u32 tcp_prev_code[FMAN_PCD_PUNT_TCP_RSS_WORDS];
};

static DEFINE_MUTEX(fman_pcd_punt_lock);
/* Owner while the code is loaded or its restore is pending. */
static struct fman *fman_pcd_punt_fm;
static unsigned int fman_pcd_punt_users;
/* _prev holds the words the code replaced; still to be put back. */
static bool fman_pcd_punt_loaded;
static u32 fman_pcd_punt_prev[ARRAY_SIZE(fman_pcd_punt_code)];
static struct fman_pcd_punt_port fman_pcd_punt_ports[FMAN_PCD_PUNT_PORTS];

/*
 * Write @n words at parser byte @off. RM (FMPR_RPIMAC): parser internal
 * memory may be updated only with PEN cleared and written only while PSTAT
 * is idle. Clearing PEN pauses parse dispatch on every port, so IRQs stay
 * off and the pause lasts only the few microseconds of the write. PEN is put
 * back to its previous value. On readback mismatch the words saved in @prev
 * (if given) are restored inside the same window.
 */
static int fman_pcd_prs_write(struct fman *fm, unsigned int off,
			      const u32 *code, u32 *prev, unsigned int n)
{
	void __iomem *prs = (void __iomem *)fm->hwp_regs;
	void __iomem *rpimac = prs + FMAN_PCD_PRS_RPIMAC;
	unsigned long flags;
	unsigned int i, polls;
	u32 saved, stopped, now;
	int ret = 0;

	local_irq_save(flags);
	saved = ioread32be(rpimac) & ~FMAN_PCD_PRS_RPIMAC_PSTAT;
	iowrite32be(saved & ~FMAN_PCD_PRS_RPIMAC_PEN, rpimac);
	for (polls = 0; polls < FMAN_PCD_PRS_IDLE_POLLS; polls++) {
		stopped = ioread32be(rpimac);
		if (!(stopped & FMAN_PCD_PRS_RPIMAC_PSTAT))
			break;
		udelay(1);
	}
	if (polls == FMAN_PCD_PRS_IDLE_POLLS) {
		ret = -ETIMEDOUT;
		goto restore;
	}
	if (prev)
		for (i = 0; i < n; i++)
			prev[i] = ioread32be(prs + off + i * 4);
	for (i = 0; i < n; i++)
		iowrite32be(code[i], prs + off + i * 4);
	for (i = 0; i < n; i++)
		if (ioread32be(prs + off + i * 4) != code[i])
			ret = -EIO;
	if (ret && prev)
		for (i = 0; i < n; i++)
			iowrite32be(prev[i], prs + off + i * 4);
restore:
	iowrite32be(saved, rpimac);
	now = ioread32be(rpimac);
	local_irq_restore(flags);

	if (ret == -ETIMEDOUT)
		dev_err(fm->dev, "fman_pcd: F-266 parser did not go idle (FMPR_RPIMAC 0x%08x)\n",
			stopped);
	else if (ret)
		dev_err(fm->dev, "fman_pcd: F-266 parser code readback mismatch at 0x%03x\n",
			off);
	if ((now ^ saved) & FMAN_PCD_PRS_RPIMAC_PEN) {
		dev_err(fm->dev, "fman_pcd: F-266 FMPR_RPIMAC not restored (0x%08x, saved 0x%08x)\n",
			now, saved);
		if (!ret)
			ret = -EIO;
	}
	if (!(saved & FMAN_PCD_PRS_RPIMAC_PEN))
		dev_warn(fm->dev, "fman_pcd: F-266 parser was disabled before the load (FMPR_RPIMAC 0x%08x)\n",
			 saved);
	else if (!ret)
		dev_info(fm->dev, "fman_pcd: F-266 %u parser code word(s) written at 0x%03x (PEN 1->0->1, %u idle poll(s))\n",
			 n, off, polls);
	return ret;
}

static bool fman_pcd_punt_resident(struct fman *fm)
{
	void __iomem *prs = (void __iomem *)fm->hwp_regs;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(fman_pcd_punt_code); i++)
		if (ioread32be(prs + FMAN_PCD_PUNT_OFF + i * 4) !=
		    fman_pcd_punt_code[i])
			return false;
	return true;
}

/*
 * Put back the words the first arm replaced; lock held, no port attached.
 * On failure the code stays (inert, nothing jumps to it) together with the
 * saved words, and the next first arm and last disarm reuse them.
 */
/* F-323: HXS mutual exclusion between F-266 punt and G4 class dispatch. */
static bool fman_pcd_g4_hxs_busy_locked(u8 hw_port_id, u8 hxs_slot);
/* F-332: share F-323 parser arena [0x100..0x7fc] for per-port TCP RSS punt. */
static int fman_pcd_g4_prs_alloc_locked(unsigned int nslots, u16 *off_out);
static void fman_pcd_g4_prs_free_locked(u16 off, unsigned int nslots);

/*
 * F-332: emit authentic fmc --sp_only relocated 10-word TCP SYN/FIN/RST punt
 * at @prs_off targeting @rss_sid ($nia=$hpnia=0x00480100|rss_sid) with
 * CLM; JMP RETURN_HXS so the TCP hard parser populates L4Offset/L4R/ports
 * (4-tuple RSS!) and keeps HW L4 checksum verification intact.
 */
static int fman_pcd_punt_build_tcp_rss(u16 prs_off, u8 rss_sid,
				       u32 code[FMAN_PCD_PUNT_TCP_RSS_WORDS])
{
	u32 base_pc, ret_pc, lo;

	if (!code || prs_off < 0x100U || (prs_off & 3U) ||
	    prs_off + FMAN_PCD_PUNT_TCP_RSS_WORDS * 4U > 0x800U ||
	    rss_sid >= 32U)
		return -EINVAL;
	base_pc = prs_off / 2U;
	ret_pc = base_pc + 15U;
	lo = 0x0100U | (u32)(rss_sid & 0x1FU);
	code[0] = 0x0000b78aU;
	code[1] = 0x00da0007U;
	code[2] = 0x00000000U;
	code[3] = 0x00004000U | (ret_pc & 0x3FFU);
	code[4] = 0x0000095fU;
	code[5] = (lo << 16) | 0x0048U;
	code[6] = 0x094f0000U | lo;
	code[7] = 0x00480001U;
	code[8] = 0x1bfe0001U;
	code[9] = 0x1bfe0000U;
	return 0;
}

static int fman_pcd_fe_begin_disarm_punt_fence(struct fman_pcd *pcd,
					       unsigned int port_id)
{
	unsigned int i;
	int ret = 0;

	mutex_lock(&fman_pcd_punt_lock);
	for (i = 0; i < ARRAY_SIZE(fman_pcd_punt_ports); i++) {
		if (fman_pcd_punt_ports[i].port &&
		    fman_pcd_punt_ports[i].hw_port_id == (u8)port_id &&
		    fman_pcd_punt_ports[i].tcp_rss_active) {
			ret = -EBUSY;
			break;
		}
	}
	if (!ret)
		clear_bit(port_id, pcd->fe_port_armed);
	mutex_unlock(&fman_pcd_punt_lock);
	return ret;
}

static void fman_pcd_punt_unload(struct fman *fm)
{
	if (fman_pcd_prs_write(fm, FMAN_PCD_PUNT_OFF, fman_pcd_punt_prev, NULL,
			       ARRAY_SIZE(fman_pcd_punt_prev))) {
		dev_err(fm->dev, "fman_pcd: F-266 parser words at 0x%03x not restored; unused, retried after the next arm\n",
			FMAN_PCD_PUNT_OFF);
		return;
	}
	fman_pcd_punt_loaded = false;
	fman_pcd_punt_fm = NULL;
}

/**
 * fman_pcd_ctl_punt_set() - choose which frames one RX port punts
 * @fm: FMan instance
 * @hw_port_id: BMI hardware port id of an RX port
 * @mask: FMAN_PCD_PUNT_* bits; 0 disarms the port
 *
 * Attaches and detaches the port's TCP/IPv4/IPv6 HXS so that they match
 * @mask. The first armed port loads the program; the last disarm restores
 * the parser words it replaced. Each HXS is tracked on its own, so after an
 * error the port keeps the HXS that did change and a later call with the
 * same or another mask converges. Disarming an unarmed port is a no-op.
 *
 * Return: 0, -EINVAL, -ENODEV (no such RX port), -EBUSY (loaded on another
 * FMan), -ENOSPC, -ETIMEDOUT (parser never idle), or -EIO (readback
 * mismatch or the resident code was overwritten).
 */
int fman_pcd_ctl_punt_set(struct fman *fm, u8 hw_port_id, u32 mask)
{
	struct fman_pcd_punt_port *slot = NULL, *spare = NULL;
	const unsigned int n = ARRAY_SIZE(fman_pcd_punt_code);
	struct fman_port *port;
	bool add = false;
	unsigned int i;
	u8 was;
	int ret = 0;

	if (!fm || !fm->hwp_regs || (mask & ~FMAN_PCD_PUNT_ALL))
		return -EINVAL;

	mutex_lock(&fman_pcd_punt_lock);
	if (fman_pcd_punt_fm && fman_pcd_punt_fm != fm) {
		ret = mask ? -EBUSY : 0;
		goto out;
	}
	for (i = 0; i < ARRAY_SIZE(fman_pcd_punt_ports); i++) {
		struct fman_pcd_punt_port *pp = &fman_pcd_punt_ports[i];

		if (pp->port && pp->hw_port_id == hw_port_id) {
			slot = pp;
			break;
		}
		if (!spare && !pp->port)
			spare = pp;
	}
	if (slot) {
		port = slot->port;
	} else {
		if (!mask)
			goto out;
		port = fman_port_lookup_rx(fm, hw_port_id);
		if (!port) {
			ret = -ENODEV;
			goto out;
		}
		if (!spare) {
			ret = -ENOSPC;
			goto out;
		}
		slot = spare;
		slot->attached = 0;
	}
	was = slot->attached;
	for (i = 0; i < FMAN_PCD_PUNT_NHXS; i++)
		if ((mask & fman_pcd_punt_hxs[i].feature) && !(was & BIT(i))) {
			/* F-323: refuse HXS slots already owned by a G4 class. */
			if (fman_pcd_g4_hxs_busy_locked(hw_port_id,
							fman_pcd_punt_hxs[i].hxs)) {
				ret = -EBUSY;
				goto out;
			}
			add = true;
		}

	if (!fman_pcd_punt_users) {
		/* After a failed restore, _prev already has the original words. */
		ret = fman_pcd_prs_write(fm, FMAN_PCD_PUNT_OFF, fman_pcd_punt_code,
					 fman_pcd_punt_loaded ? NULL :
					 fman_pcd_punt_prev, n);
		if (ret)
			goto out;
		fman_pcd_punt_loaded = true;
		fman_pcd_punt_fm = fm;
	} else if (add && !fman_pcd_punt_resident(fm)) {
		dev_err(fm->dev, "fman_pcd: F-266 punt code at parser 0x%03x was overwritten\n",
			FMAN_PCD_PUNT_OFF);
		ret = -EIO;
		goto out;
	}

	for (i = 0; i < FMAN_PCD_PUNT_NHXS; i++) {
		bool want = mask & fman_pcd_punt_hxs[i].feature;
		bool have = slot->attached & BIT(i);
		u32 label = fman_pcd_punt_hxs[i].label;
		bool used_rss = false;
		u16 prs_off = 0;
		u8 rss_sid = 0;
		int rc;

		if (want == have)
			continue;
		if (want) {
			if (fman_pcd_punt_hxs[i].feature == FMAN_PCD_PUNT_TCP_CTL) {
				struct fman_pcd *pcd = fman_get_pcd(fm);

				if (pcd &&
				    test_bit(hw_port_id, pcd->fe_port_armed) &&
				    !fman_pcd_kg_port_get_miss_rss_scheme(pcd,
								  hw_port_id,
								  &rss_sid)) {
					u32 code[FMAN_PCD_PUNT_TCP_RSS_WORDS];

					rc = fman_pcd_g4_prs_alloc_locked(
						FMAN_PCD_PUNT_TCP_RSS_SLOTS,
						&prs_off);
					if (rc == -ENOSPC) {
						pr_warn_ratelimited("fman_pcd: F-332 port 0x%02x parser arena full; TCP punt falling back to single-FQ\n",
								    hw_port_id);
					} else if (rc) {
						if (!ret)
							ret = rc;
						continue;
					} else {
						rc = fman_pcd_punt_build_tcp_rss(
							prs_off, rss_sid, code);
						if (rc) {
							fman_pcd_g4_prs_free_locked(
								prs_off,
								FMAN_PCD_PUNT_TCP_RSS_SLOTS);
							if (!ret)
								ret = rc;
							continue;
						}
						rc = fman_pcd_prs_write(fm, prs_off,
							code,
							slot->tcp_prev_code,
							FMAN_PCD_PUNT_TCP_RSS_WORDS);
						if (rc) {
							if (rc == -ETIMEDOUT)
								fman_pcd_g4_prs_free_locked(
									prs_off,
									FMAN_PCD_PUNT_TCP_RSS_SLOTS);
							if (!ret)
								ret = rc;
							continue;
						}
						label = prs_off / 2U;
						used_rss = true;
					}
				}
			}
			rc = fman_port_sp_attach(port, fman_pcd_punt_hxs[i].hxs,
						 label, &slot->saved_ssa[i]);
			if (rc && used_rss) {
				if (!fman_pcd_prs_write(fm, prs_off,
						slot->tcp_prev_code, NULL,
						FMAN_PCD_PUNT_TCP_RSS_WORDS))
					fman_pcd_g4_prs_free_locked(
						prs_off,
						FMAN_PCD_PUNT_TCP_RSS_SLOTS);
			}
			if (!rc && used_rss) {
				slot->tcp_rss_active = true;
				slot->tcp_rss_sid = rss_sid;
				slot->tcp_prs_off = prs_off;
			}
		} else {
			rc = fman_port_sp_disarm(port, fman_pcd_punt_hxs[i].hxs,
						 slot->saved_ssa[i]);
			if (!rc &&
			    fman_pcd_punt_hxs[i].feature == FMAN_PCD_PUNT_TCP_CTL &&
			    slot->tcp_rss_active) {
				int rerr = fman_pcd_prs_write(fm,
						slot->tcp_prs_off,
						slot->tcp_prev_code, NULL,
						FMAN_PCD_PUNT_TCP_RSS_WORDS);

				slot->tcp_rss_active = false;
				slot->tcp_rss_sid = 0;
				if (!rerr) {
					fman_pcd_g4_prs_free_locked(
						slot->tcp_prs_off,
						FMAN_PCD_PUNT_TCP_RSS_SLOTS);
					slot->tcp_prs_off = 0;
				} else if (!ret) {
					ret = rerr;
				}
			}
		}
		if (rc) {
			if (!ret)
				ret = rc;
			continue;
		}
		slot->attached ^= BIT(i);
	}

	if (!was && slot->attached) {
		slot->port = port;
		slot->hw_port_id = hw_port_id;
		fman_pcd_punt_users++;
	} else if (was && !slot->attached) {
		slot->port = NULL;
		fman_pcd_punt_users--;
	}
	if (!fman_pcd_punt_users)
		fman_pcd_punt_unload(fm);
	dev_info(fm->dev, "fman_pcd: F-266 control punt on port 0x%02x: HXS mask 0x%x -> 0x%x (%u port(s))\n",
		 hw_port_id, was, slot->attached, fman_pcd_punt_users);
out:
	mutex_unlock(&fman_pcd_punt_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(fman_pcd_ctl_punt_set);

static bool fman_pcd_punt_hxs_busy_locked(u8 hw_port_id, u8 hxs_slot)
{
	unsigned int i, j;

	for (i = 0; i < ARRAY_SIZE(fman_pcd_punt_ports); i++) {
		struct fman_pcd_punt_port *pp = &fman_pcd_punt_ports[i];

		if (!pp->port || pp->hw_port_id != hw_port_id)
			continue;
		for (j = 0; j < FMAN_PCD_PUNT_NHXS; j++)
			if ((pp->attached & BIT(j)) &&
			    fman_pcd_punt_hxs[j].hxs == hxs_slot)
				return true;
	}
	return false;
}

/* F-323-PCD-BEGIN */
/*
 * F-323: G4 multi-table dispatch via soft-parser $nia = 0x480300 | scheme_id
 * and non-zero CCOBASE rows inside each port's 256-byte scaffold_gro.
 *
 * Parser code RAM arena: [0x100..0x7fc] (16-byte / 4-word granularity,
 * 112 slots, clear of F-266 at [0x040..0x0b7]). Lock ordering:
 *   pcd->fe_lock -> pcd->lock -> keygen->indirect_lock
 *   pcd->fe_lock -> fman_pcd_punt_lock
 *   pcd->fe_lock -> pcd->fe_stats_lock
 */
#define FMAN_PCD_G4_PRS_BASE		0x100U
#define FMAN_PCD_G4_PRS_END		0x800U
#define FMAN_PCD_G4_PRS_GRANULE		16U
#define FMAN_PCD_G4_PRS_SLOTS		\
	((FMAN_PCD_G4_PRS_END - FMAN_PCD_G4_PRS_BASE) / FMAN_PCD_G4_PRS_GRANULE)

static DECLARE_BITMAP(fman_pcd_g4_prs_slots, FMAN_PCD_G4_PRS_SLOTS);
static u16 fman_pcd_g4_hxs_mask[0x28];

static bool fman_pcd_g4_hxs_busy_locked(u8 hw_port_id, u8 hxs_slot)
{
	if (hw_port_id >= ARRAY_SIZE(fman_pcd_g4_hxs_mask) || hxs_slot >= 16)
		return false;
	return (fman_pcd_g4_hxs_mask[hw_port_id] & BIT(hxs_slot)) != 0;
}

static int fman_pcd_g4_prs_alloc_locked(unsigned int nslots, u16 *off_out)
{
	unsigned int i, run = 0;

	if (!nslots || nslots > FMAN_PCD_G4_PRS_SLOTS)
		return -EINVAL;
	for (i = 0; i < FMAN_PCD_G4_PRS_SLOTS; i++) {
		if (test_bit((int)i, fman_pcd_g4_prs_slots)) {
			run = 0;
			continue;
		}
		run++;
		if (run == nslots) {
			unsigned int start = i + 1 - nslots;
			unsigned int k;

			for (k = 0; k < nslots; k++)
				set_bit((int)(start + k), fman_pcd_g4_prs_slots);
			*off_out = (u16)(FMAN_PCD_G4_PRS_BASE +
					 start * FMAN_PCD_G4_PRS_GRANULE);
			return 0;
		}
	}
	return -ENOSPC;
}

static void fman_pcd_g4_prs_free_locked(u16 off, unsigned int nslots)
{
	unsigned int start, k;

	if (off < FMAN_PCD_G4_PRS_BASE || off >= FMAN_PCD_G4_PRS_END ||
	    ((off - FMAN_PCD_G4_PRS_BASE) % FMAN_PCD_G4_PRS_GRANULE) != 0)
		return;
	start = (off - FMAN_PCD_G4_PRS_BASE) / FMAN_PCD_G4_PRS_GRANULE;
	for (k = 0; k < nslots && start + k < FMAN_PCD_G4_PRS_SLOTS; k++)
		clear_bit((int)(start + k), fman_pcd_g4_prs_slots);
}

/* F-324 (G5b): validate 1..2 non-zero unicast router MACs for ETH HXS filter. */
static bool fman_pcd_g5b_valid_macs(const u8 macs[][6], u8 mac_cnt)
{
	u8 i;

	if (!macs || mac_cnt == 0 || mac_cnt > FMAN_PCD_FE_CLASS_MAC_MAX)
		return false;
	for (i = 0; i < mac_cnt; i++) {
		const u8 *m = macs[i];

		if (m[0] & 0x01U)
			return false;
		if ((m[0] | m[1] | m[2] | m[3] | m[4] | m[5]) == 0)
			return false;
	}
	return true;
}

/*
 * F-324 (G5b): synthesize and relocate the FMC-verified ETH HXS (slot 0)
 * DA-MAC exclusion program at @prs_off for secondary KeyGen @scheme_id:
 *   WR0 = FW[0..47]
 *   for each mac in macs[0..mac_cnt-1]:
 *     JMP ret_hxs IF WR0 == mac
 *   RA[93:95] = 0x480300 | scheme_id   ($nia)
 *   RA[77:79] = 0x480300 | scheme_id   ($hpnia)
 *   ret_hxs:
 *   CLM
 *   JMP RETURN_HXS
 *
 * Always pads to FMAN_PCD_FE_CLASS_MAC_WORDS (9 u32 words = 3 parser slots)
 * so in-place 1<->2 MAC updates reuse the exact same prs_off/prev_code.
 */
static int fman_pcd_g5b_build_eth_mac_code(u16 prs_off, u8 scheme_id,
					   const u8 macs[][6], u8 mac_cnt,
					   u32 code[FMAN_PCD_FE_CLASS_MAC_WORDS])
{
	u16 hw[FMAN_PCD_FE_CLASS_MAC_WORDS * 2];
	u64 vals[FMAN_PCD_FE_CLASS_MAC_MAX];
	u8 nimms[FMAN_PCD_FE_CLASS_MAC_MAX];
	u32 base_pc, pos, ret_pc;
	unsigned int idx = 0, i;

	if (!code || !fman_pcd_g5b_valid_macs(macs, mac_cnt))
		return -EINVAL;
	if (prs_off < FMAN_PCD_G4_PRS_BASE || prs_off >= FMAN_PCD_G4_PRS_END ||
	    (prs_off & 1U) || scheme_id >= 32U)
		return -EINVAL;

	base_pc = prs_off / 2U;
	pos = 1U;	/* WR0 = FW[0..47] */
	for (i = 0; i < mac_cnt; i++) {
		u64 v = ((u64)macs[i][0] << 40) | ((u64)macs[i][1] << 32) |
			((u64)macs[i][2] << 24) | ((u64)macs[i][3] << 16) |
			((u64)macs[i][4] << 8)  |  (u64)macs[i][5];
		u8 n = v < 0x10000ULL ? 1U : (v < 0x100000000ULL ? 2U : 3U);

		vals[i] = v;
		nimms[i] = n;
		pos += 1U + n;
	}
	pos += 6U;	/* RA[93:95] (3 hw) + RA[77:79] (3 hw) */
	ret_pc = base_pc + pos;
	if (ret_pc + 2U > 0x3FEU || pos + 2U > ARRAY_SIZE(hw))
		return -EINVAL;

	memset(hw, 0, sizeof(hw));
	hw[idx++] = 0x97DEU;	/* LOAD_BITS_FW_TO_WR WR0, FW[0..47] */
	for (i = 0; i < mac_cnt; i++) {
		u64 v = vals[i];
		u8 n = nimms[i];

		/* COMPARE_WR0_TO_IV: op=0 (==), iv_word_size=(n-1), pc=ret_pc */
		hw[idx++] = (u16)(0x4000U | ((u16)(n - 1U) << 10) | (ret_pc & 0x3FFU));
		hw[idx++] = (u16)(v & 0xFFFFU);
		if (n >= 2U)
			hw[idx++] = (u16)((v >> 16) & 0xFFFFU);
		if (n >= 3U)
			hw[idx++] = (u16)((v >> 32) & 0xFFFFU);
	}
	/* STORE_IV_TO_RA RA[93:95] ($nia) = 0x480300 | scheme_id */
	hw[idx++] = 0x095FU;
	hw[idx++] = (u16)(0x0300U | (scheme_id & 0x1FU));
	hw[idx++] = 0x0048U;
	/* STORE_IV_TO_RA RA[77:79] ($hpnia) = 0x480300 | scheme_id */
	hw[idx++] = 0x094FU;
	hw[idx++] = (u16)(0x0300U | (scheme_id & 0x1FU));
	hw[idx++] = 0x0048U;
	/* ret_hxs: CLM + JMP RETURN_HXS */
	hw[idx++] = 0x0001U;
	hw[idx++] = 0x1BFEU;

	for (i = 0; i < FMAN_PCD_FE_CLASS_MAC_WORDS; i++)
		code[i] = ((u32)hw[i * 2U] << 16) | (u32)hw[i * 2U + 1U];
	return 0;
}

static int fman_pcd_fe_class_write_node(struct muram_info *muram,
					unsigned long gro, u8 row,
					struct fman_pcd_ehash_table *t,
					unsigned long int_buf_off,
					bool miss_is_nia, u32 miss_val)
{
	void __iomem *nd;
	u64 tb = (u64)t->table_dma;
	u32 w0, w1, w2, w3;

	nd = (void __iomem *)((u8 __iomem *)fman_muram_offset_to_vbase(muram, gro) +
			      (unsigned long)row * 16U);
	w0 = ((miss_is_nia ? 1U : 2U) << 30) |
	     ((u32)(t->key_size & 0x3fU) << 24) |
	     (4U << 20) |
	     ((u32)(t->hash_shift & 0x7U) << 16) |
	     ((u32)(tb >> 32) & 0xffU);
	w1 = (u32)(tb & 0xffffffffU);
	w2 = ((u32)((int_buf_off >> 8) & 0xffffU) << 16) |
	     (0x80U << 4) |
	     (u32)(t->hash_mask_bits & 0xfU);
	w3 = miss_val;

	iowrite32be(w0, (u8 __iomem *)nd + 0);
	iowrite32be(w1, (u8 __iomem *)nd + 4);
	iowrite32be(w2, (u8 __iomem *)nd + 8);
	iowrite32be(w3, (u8 __iomem *)nd + 12);

	if (ioread32be((u8 __iomem *)nd + 0) != w0 ||
	    ioread32be((u8 __iomem *)nd + 4) != w1 ||
	    ioread32be((u8 __iomem *)nd + 8) != w2 ||
	    ioread32be((u8 __iomem *)nd + 12) != w3) {
		iowrite32be(0, (u8 __iomem *)nd + 0);
		iowrite32be(0, (u8 __iomem *)nd + 4);
		iowrite32be(0, (u8 __iomem *)nd + 8);
		iowrite32be(0, (u8 __iomem *)nd + 12);
		return -EIO;
	}
	return 0;
}

static int fman_pcd_fe_class_zero_node(struct muram_info *muram,
				       unsigned long gro, u8 row)
{
	void __iomem *nd;

	nd = (void __iomem *)((u8 __iomem *)fman_muram_offset_to_vbase(muram, gro) +
			      (unsigned long)row * 16U);
	iowrite32be(0, (u8 __iomem *)nd + 0);
	iowrite32be(0, (u8 __iomem *)nd + 4);
	iowrite32be(0, (u8 __iomem *)nd + 8);
	iowrite32be(0, (u8 __iomem *)nd + 12);
	if (ioread32be((u8 __iomem *)nd + 0) ||
	    ioread32be((u8 __iomem *)nd + 4) ||
	    ioread32be((u8 __iomem *)nd + 8) ||
	    ioread32be((u8 __iomem *)nd + 12))
		return -EIO;
	return 0;
}

static int fman_pcd_fe_class_detach_locked(struct fman_pcd *pcd,
					   struct fman_pcd_fe_port *fp,
					   u8 class_idx)
{
	struct fman_pcd_fe_class *cls;
	struct fman_pcd_ehash_table *t;
	struct fman_port *rxport;
	struct muram_info *muram;
	u8 port_id = fp->port_id;
	int err;

	if (class_idx == 0 || class_idx > FMAN_PCD_FE_MAX_CLASSES)
		return -EINVAL;
	cls = &fp->classes[class_idx - 1];
	if (!cls->active)
		return 0;
	if (test_bit(port_id, pcd->fe_port_faulted))
		return -ESHUTDOWN;
	t = cls->table;
	if (!t) {
		set_bit(port_id, pcd->fe_port_faulted);
		return -ESHUTDOWN;
	}
	if (!list_empty(&t->flows) ||
	    !list_empty(&t->quarantined_flows) ||
	    !list_empty(&t->quarantined_cu) ||
	    t->poisoned || t->draining) {
		pr_warn_ratelimited("fman_pcd: F-323 class %u port 0x%02x has live or uncertain ehash owners\n",
				    class_idx, port_id);
		return -EBUSY;
	}

	rxport = port_id < 0x08 ? fman_port_lookup_oh(pcd->fman, port_id) :	/* F-342 */
				  fman_port_lookup_rx(pcd->fman, port_id);
	muram = fman_get_muram(pcd->fman);
	if (!rxport || !muram) {
		set_bit(port_id, pcd->fe_port_faulted);
		return rxport ? -ENXIO : -ENODEV;
	}

	/* 1. Disarm HXS slot so no new frame enters the soft-parser hook. */
	mutex_lock(&fman_pcd_punt_lock);
	err = fman_port_sp_disarm(rxport, cls->hxs_slot, cls->saved_ssa);
	mutex_unlock(&fman_pcd_punt_lock);
	if (err)
		goto fault;

	/* 2. SYNC #1: drain any in-flight parser/KG task carrying $nia. */
	err = fman_pcd_fe_teardown_sync(pcd);
	if (err)
		goto fault;

	/* 3. Restore original parser code words and release slot/HXS mask. */
	mutex_lock(&fman_pcd_punt_lock);
	err = fman_pcd_prs_write(pcd->fman, cls->prs_off, cls->prev_code, NULL,
				 cls->code_words);
	if (!err) {
		fman_pcd_g4_prs_free_locked(cls->prs_off,
					    DIV_ROUND_UP(cls->code_words, 4));
		fman_pcd_g4_hxs_mask[port_id] &= ~BIT(cls->hxs_slot);
	}
	mutex_unlock(&fman_pcd_punt_lock);
	if (err)
		goto fault;

	/* 4. Unbind and zero-clear KG scheme (byte-exact pcd-snapshot). */
	err = fman_pcd_kg_port_del_class_scheme(pcd, port_id, cls->scheme_id);
	if (err)
		goto fault;

	/* 5. SYNC #2: drain FM_CTL tasks dispatched to CCOBASE row. */
	err = fman_pcd_fe_teardown_sync(pcd);
	if (err)
		goto fault;

	/* 6. Zero MURAM en_exthash_node row with readback verification. */
	err = fman_pcd_fe_class_zero_node(muram, fp->scaffold_gro, class_idx);
	if (err)
		goto fault;

	/* 7. Unpublish class reader state and free DDR ehash table. */
	spin_lock(&pcd->fe_stats_lock);
	cls->active = false;
	spin_unlock(&pcd->fe_stats_lock);
	err = fman_pcd_ehash_table_free(pcd, t);
	if (err)
		goto fault;
	spin_lock(&pcd->fe_stats_lock);
	memset(cls, 0, sizeof(*cls));
	spin_unlock(&pcd->fe_stats_lock);
	return 0;
fault:
	set_bit(port_id, pcd->fe_port_faulted);
	pr_err("fman_pcd: F-323 class %u port 0x%02x detach incomplete (%d); state retained\n",
	       class_idx, port_id, err);
	return err;
}

static int fman_pcd_fe_class_detach_port_locked(struct fman_pcd *pcd,
						u8 port_id)
{
	struct fman_pcd_fe_port *fp = fman_pcd_fe_port_find(pcd, port_id);
	int c, err;

	if (!fp)
		return 0;
	for (c = FMAN_PCD_FE_MAX_CLASSES; c >= 1; c--) {
		if (!fp->classes[c - 1].active)
			continue;
		err = fman_pcd_fe_class_detach_locked(pcd, fp, (u8)c);
		if (err)
			return err;
	}
	return 0;
}

int fman_pcd_fe_class_attach(struct fman *fm, u8 hw_port_id,
			     const struct fman_pcd_fe_class_cfg *cfg,
			     u8 *class_idx_out)
{
	struct fman_pcd *pcd;
	struct fman_pcd_fe_port *fp;
	struct fman_pcd_fe_class *cls;
	struct fman_pcd_ehash_table *t;
	struct fman_port *rxport;
	struct muram_info *muram;
	u32 code[FMAN_PCD_FE_CLASS_CODE_MAX];
	u32 prev_code[FMAN_PCD_FE_CLASS_CODE_MAX];
	u32 saved_ssa = 0, miss_fqid;
	unsigned int nslots;
	u16 prs_off = 0;
	u8 code_words, row = 0, scheme_id = 0;
	bool kg_retained = false;
	int c, free_c = -1, err, rerr;

	if (!fm || !fm->hwp_regs || !cfg || !class_idx_out)
		return -EINVAL;
	if (cfg->hxs_slot >= 16 || cfg->key_size == 0 || cfg->key_size > 56)
		return -EINVAL;
	if (cfg->hash_mask == 0 || cfg->hash_mask > FMAN_EHASH_MASK_MAX ||
	    ((cfg->hash_mask + 1) & cfg->hash_mask) != 0)
		return -EINVAL;
	if (cfg->hash_shift > 3)
		return -EINVAL;
	if (cfg->custom_gec) {
		u32 any = cfg->ekfc;

		for (c = 0; c < 8; c++)
			any |= cfg->gec[c];
		if (!any)
			return -EINVAL;
	} else if (!cfg->ekfc) {
		return -EINVAL;
	}
	if (cfg->code_words > FMAN_PCD_FE_CLASS_CODE_MAX)
		return -EINVAL;
	if (cfg->code_words > 0 && cfg->patch_word_idx != 0xFF &&
	    cfg->patch_word_idx >= cfg->code_words)
		return -EINVAL;
	if (cfg->mac_exclude_cnt > 0) {
		if (cfg->hxs_slot != 0 || cfg->code_words != 0 ||
		    !fman_pcd_g5b_valid_macs(cfg->mac_exclude,
					     cfg->mac_exclude_cnt))
			return -EINVAL;
	}

	pcd = fman_get_pcd(fm);
	muram = fman_get_muram(fm);
	rxport = hw_port_id < 0x08 ? fman_port_lookup_oh(fm, hw_port_id) :	/* F-342 */
				     fman_port_lookup_rx(fm, hw_port_id);
	if (!pcd || !muram)
		return -ENXIO;
	if (!rxport)
		return -ENODEV;

	code_words = cfg->mac_exclude_cnt ? FMAN_PCD_FE_CLASS_MAC_WORDS :
		     (cfg->code_words ? cfg->code_words : 4);
	nslots = DIV_ROUND_UP(code_words, 4);

	mutex_lock(&pcd->fe_lock);
	err = fman_pcd_fe_flow_ready_locked(pcd, hw_port_id);
	if (err)
		goto out_unlock;
	if (fman_pcd_port_wants_v6(pcd, hw_port_id)) {
		err = -EBUSY;
		goto out_unlock;
	}
	fp = fman_pcd_fe_port_find(pcd, hw_port_id);
	if (!fp || !fp->scaffold_gro || !pcd->fe_int_buf_off) {
		err = -ENODEV;
		goto out_unlock;
	}
	miss_fqid = fman_pcd_resolve_miss_fqid(pcd, hw_port_id);
	if (!miss_fqid) {
		err = -EIO;
		goto out_unlock;
	}
	if (fman_pcd_fe_primary_has_hxs_conflict(fp, cfg->hxs_slot)) {
		err = -EBUSY;
		goto out_unlock;
	}
	for (c = 0; c < FMAN_PCD_FE_MAX_CLASSES; c++) {
		if (fp->classes[c].active) {
			u8 cur_hxs = fp->classes[c].hxs_slot;

			/* F-324: ETH HXS (slot 0) RETURN_HXS dispatch must not
			 * coexist with unconditional downstream $nia overrides
			 * (UDP slot 11 / ESP slot 12) on the same port. */
			if (cur_hxs == cfg->hxs_slot ||
			    (cfg->hxs_slot == 0 && (cur_hxs == 11 || cur_hxs == 12)) ||
			    ((cfg->hxs_slot == 11 || cfg->hxs_slot == 12) && cur_hxs == 0)) {
				err = -EBUSY;
				goto out_unlock;
			}
		} else if (free_c < 0) {
			free_c = c;
		}
	}
	if (free_c < 0) {
		err = -ENOSPC;
		goto out_unlock;
	}
	row = (u8)(free_c + 1);
	cls = &fp->classes[free_c];

	/* Reserve HXS slot + parser code RAM atomically against F-266 punt. */
	mutex_lock(&fman_pcd_punt_lock);
	if (fman_pcd_punt_hxs_busy_locked(hw_port_id, cfg->hxs_slot) ||
	    fman_pcd_g4_hxs_busy_locked(hw_port_id, cfg->hxs_slot)) {
		mutex_unlock(&fman_pcd_punt_lock);
		err = -EBUSY;
		goto out_unlock;
	}
	err = fman_pcd_g4_prs_alloc_locked(nslots, &prs_off);
	if (err) {
		mutex_unlock(&fman_pcd_punt_lock);
		goto out_unlock;
	}
	fman_pcd_g4_hxs_mask[hw_port_id] |= BIT(cfg->hxs_slot);
	mutex_unlock(&fman_pcd_punt_lock);

	/* 1. Allocate per-port secondary DDR ehash table. */
	err = fman_pcd_ehash_table_set(pcd, cfg->hash_mask, cfg->key_size,
				       cfg->hash_shift);
	if (err)
		goto err_release_prs;
	t = list_last_entry(&pcd->fe_ehash_tables,
			    struct fman_pcd_ehash_table, node);
	t->per_port = true;

	/* 2. Write MURAM en_exthash_node at scaffold_gro + row*16 + readback.
	 * F-332: prefer EN_EHASH_MISS_ACTION_NIA -> port's 4-core miss_rss
	 * scheme when armed; fall back to direct ENQUE miss_fqid otherwise. */
	{
		u8 miss_rss_sid = 0;
		bool miss_is_nia = !fman_pcd_kg_port_get_miss_rss_scheme(pcd,
						hw_port_id, &miss_rss_sid);
		u32 miss_val = miss_is_nia ?
			       (0x00480100U | (u32)(miss_rss_sid & 0x1FU)) :
			       miss_fqid;

		if (fp->miss_plcr_profile_id) {
			miss_is_nia = true;
			miss_val = FE_MISS_PLCR_NIA | fp->miss_plcr_profile_id;
		}
		err = fman_pcd_fe_class_write_node(muram, fp->scaffold_gro, row,
						   t, pcd->fe_int_buf_off,
						   miss_is_nia, miss_val);
	}
	if (err)
		goto err_free_table;

	/* 3. Allocate + verify + bind secondary KeyGen scheme top-down. */
	err = fman_pcd_kg_port_add_class_scheme(pcd, hw_port_id, row,
						cfg->ekfc, cfg->gec,
						cfg->custom_gec, &scheme_id,
						&kg_retained);
	if (err) {
		if (kg_retained) {
			set_bit(hw_port_id, pcd->fe_port_faulted);
			pr_err("fman_pcd: F-323 port 0x%02x attach KG scheme clear failed (%d); row/table/prs retained\n",
			       hw_port_id, err);
			goto out_unlock;
		}
		goto err_zero_node;
	}

	/* 4. Prepare soft-parser bytecode (F-324 ETH MAC-exclude filter,
	 *    4-word direct-dispatch, or caller custom words). */
	if (cfg->mac_exclude_cnt > 0) {
		err = fman_pcd_g5b_build_eth_mac_code(prs_off, scheme_id,
						      cfg->mac_exclude,
						      cfg->mac_exclude_cnt,
						      code);
		if (err)
			goto err_del_scheme;
	} else if (cfg->code_words == 0) {
		code[0] = 0x095F0300U | (scheme_id & 0x1FU);
		code[1] = 0x00480001U;
		code[2] = 0x1BFF0001U;
		code[3] = 0x1BFE0000U;
	} else {
		memcpy(code, cfg->code, sizeof(u32) * code_words);
		if (cfg->patch_word_idx != 0xFF)
			code[cfg->patch_word_idx] =
				(code[cfg->patch_word_idx] & ~0x1FU) |
				(scheme_id & 0x1FU);
	}

	/* 5. Load parser code RAM and attach HXS slot (enable last). */
	mutex_lock(&fman_pcd_punt_lock);
	err = fman_pcd_prs_write(fm, prs_off, code, prev_code, code_words);
	if (err) {
		mutex_unlock(&fman_pcd_punt_lock);
		goto err_del_scheme;
	}
	err = fman_port_sp_attach(rxport, cfg->hxs_slot, prs_off / 2U,
				  &saved_ssa);
	if (err) {
		rerr = fman_pcd_prs_write(fm, prs_off, prev_code, NULL,
					  code_words);
		mutex_unlock(&fman_pcd_punt_lock);
		if (rerr) {
			set_bit(hw_port_id, pcd->fe_port_faulted);
			pr_err("fman_pcd: F-323 port 0x%02x attach unwind parser restore failed (%d); state retained\n",
			       hw_port_id, rerr);
			goto out_unlock;
		}
		goto err_del_scheme;
	}
	mutex_unlock(&fman_pcd_punt_lock);

	spin_lock(&pcd->fe_stats_lock);
	cls->hxs_slot = cfg->hxs_slot;
	cls->scheme_id = scheme_id;
	cls->code_words = code_words;
	cls->prs_off = prs_off;
	cls->saved_ssa = saved_ssa;
	memcpy(cls->prev_code, prev_code, sizeof(u32) * code_words);
	cls->mac_filter = cfg->mac_exclude_cnt > 0;
	cls->mac_exclude_cnt = cfg->mac_exclude_cnt;
	if (cfg->mac_exclude_cnt > 0)
		memcpy(cls->mac_exclude, cfg->mac_exclude,
		       sizeof(cls->mac_exclude[0]) * cfg->mac_exclude_cnt);
	cls->table = t;
	cls->active = true;
	spin_unlock(&pcd->fe_stats_lock);

	*class_idx_out = row;
	pr_info("fman_pcd: F-323 port 0x%02x class %u attached (hxs=%u scheme=%u key=%uB prs=0x%03x)\n",
		hw_port_id, row, cfg->hxs_slot, scheme_id, cfg->key_size,
		prs_off);
	mutex_unlock(&pcd->fe_lock);
	return 0;

err_del_scheme:
	rerr = fman_pcd_kg_port_del_class_scheme(pcd, hw_port_id, scheme_id);
	if (rerr) {
		set_bit(hw_port_id, pcd->fe_port_faulted);
		pr_err("fman_pcd: F-323 port 0x%02x attach unwind KG scheme %u delete failed (%d); state retained\n",
		       hw_port_id, scheme_id, rerr);
		goto out_unlock;
	}
err_zero_node:
	rerr = fman_pcd_fe_class_zero_node(muram, fp->scaffold_gro, row);
	if (rerr) {
		set_bit(hw_port_id, pcd->fe_port_faulted);
		pr_err("fman_pcd: F-323 port 0x%02x attach unwind MURAM row %u zero failed (%d); table retained\n",
		       hw_port_id, row, rerr);
		goto out_unlock;
	}
err_free_table:
	rerr = fman_pcd_ehash_table_free(pcd, t);
	if (rerr) {
		set_bit(hw_port_id, pcd->fe_port_faulted);
		pr_err("fman_pcd: F-323 port 0x%02x attach unwind table free failed (%d); state retained\n",
		       hw_port_id, rerr);
		goto out_unlock;
	}
err_release_prs:
	mutex_lock(&fman_pcd_punt_lock);
	fman_pcd_g4_hxs_mask[hw_port_id] &= ~BIT(cfg->hxs_slot);
	fman_pcd_g4_prs_free_locked(prs_off, nslots);
	mutex_unlock(&fman_pcd_punt_lock);
out_unlock:
	mutex_unlock(&pcd->fe_lock);
	return err;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_class_attach);

int fman_pcd_fe_class_detach(struct fman *fm, u8 hw_port_id, u8 class_idx)
{
	struct fman_pcd *pcd;
	struct fman_pcd_fe_port *fp;
	int err;

	if (!fm || class_idx == 0 || class_idx > FMAN_PCD_FE_MAX_CLASSES)
		return -EINVAL;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -ENXIO;
	mutex_lock(&pcd->fe_lock);
	fp = fman_pcd_fe_port_find(pcd, hw_port_id);
	if (!fp)
		err = 0;
	else
		err = fman_pcd_fe_class_detach_locked(pcd, fp, class_idx);
	mutex_unlock(&pcd->fe_lock);
	return err;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_class_detach);

/*
 * F-324 (G5b): atomically update the excluded router MAC(s) on an active
 * ETH HXS (slot 0) class without detaching the L2_DA table or disturbing
 * cls->prev_code (cold-boot zeros restored on detach).
 */
int fman_pcd_fe_class_update_macs(struct fman *fm, u8 hw_port_id,
				  u8 class_idx, const u8 macs[][6],
				  u8 mac_cnt)
{
	struct fman_pcd *pcd;
	struct fman_pcd_fe_port *fp;
	struct fman_pcd_fe_class *cls;
	u32 code[FMAN_PCD_FE_CLASS_MAC_WORDS];
	u32 old_code[FMAN_PCD_FE_CLASS_MAC_WORDS];
	int err;

	if (!fm || !fm->hwp_regs || class_idx == 0 ||
	    class_idx > FMAN_PCD_FE_MAX_CLASSES ||
	    !fman_pcd_g5b_valid_macs(macs, mac_cnt))
		return -EINVAL;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -ENXIO;

	mutex_lock(&pcd->fe_lock);
	if (test_bit(hw_port_id, pcd->fe_port_faulted)) {
		err = -ESHUTDOWN;
		goto out_unlock;
	}
	fp = fman_pcd_fe_port_find(pcd, hw_port_id);
	if (!fp || !fp->classes[class_idx - 1].active) {
		err = -ENOENT;
		goto out_unlock;
	}
	cls = &fp->classes[class_idx - 1];
	if (!cls->mac_filter || cls->hxs_slot != 0 ||
	    cls->code_words != FMAN_PCD_FE_CLASS_MAC_WORDS) {
		err = -EINVAL;
		goto out_unlock;
	}
	if (cls->mac_exclude_cnt == mac_cnt &&
	    !memcmp(cls->mac_exclude, macs,
		    sizeof(cls->mac_exclude[0]) * mac_cnt)) {
		err = 0;
		goto out_unlock;
	}
	err = fman_pcd_g5b_build_eth_mac_code(cls->prs_off, cls->scheme_id,
					      macs, mac_cnt, code);
	if (err)
		goto out_unlock;

	mutex_lock(&fman_pcd_punt_lock);
	/* F-324: pass local old_code so a readback mismatch rolls back live
	 * parser RAM inside the same PEN=0 window, while preserving
	 * cls->prev_code (cold-boot zeros) for S1->S0 detach. */
	err = fman_pcd_prs_write(fm, cls->prs_off, code, old_code,
				 cls->code_words);
	mutex_unlock(&fman_pcd_punt_lock);
	if (!err) {
		cls->mac_exclude_cnt = mac_cnt;
		memset(cls->mac_exclude, 0, sizeof(cls->mac_exclude));
		memcpy(cls->mac_exclude, macs,
		       sizeof(cls->mac_exclude[0]) * mac_cnt);
	} else if (err != -ETIMEDOUT) {
		set_bit(hw_port_id, pcd->fe_port_faulted);
		pr_err("fman_pcd: F-324 port 0x%02x class %u MAC update failed (%d); port faulted\n",
		       hw_port_id, class_idx, err);
	}
out_unlock:
	mutex_unlock(&pcd->fe_lock);
	return err;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_class_update_macs);

int fman_pcd_fe_class_stats(struct fman *fm, u8 hw_port_id, u8 class_idx,
			    u8 *scheme_id_out, u32 *spc_out)
{
	struct fman_pcd *pcd;
	struct fman_pcd_fe_port *fp;
	u32 spc = 0;
	u8 sid;
	int err;

	if (!fm || class_idx == 0 || class_idx > FMAN_PCD_FE_MAX_CLASSES)
		return -EINVAL;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -ENXIO;
	mutex_lock(&pcd->fe_lock);
	fp = fman_pcd_fe_port_find(pcd, hw_port_id);
	if (!fp || !fp->classes[class_idx - 1].active) {
		mutex_unlock(&pcd->fe_lock);
		return -ENOENT;
	}
	sid = fp->classes[class_idx - 1].scheme_id;
	err = fman_pcd_kg_scheme_get_spc(pcd, sid, &spc);
	mutex_unlock(&pcd->fe_lock);
	if (!err) {
		if (scheme_id_out)
			*scheme_id_out = sid;
		if (spc_out)
			*spc_out = spc;
	}
	return err;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_class_stats);
/* F-323-PCD-END */

/* F-339-PCD-BEGIN */
/*
 * Give an O/H port its own routed-key flow table. Frames that hit no flow go to
 * miss_fqid, or to Context B of the queue they came from if its Context A says
 * so. The port must be initialised and disabled. An Rx port must have been
 * engaged before: that builds the objects all tables share.
 */
int fman_pcd_fe_oh_attach(struct fman *fm, u8 hw_port_id, u32 miss_fqid)
{
	static const size_t size[3] = { 256, 64, 32 };
	unsigned long off[3] = { 0 };
	struct fman_pcd_ehash_table *t = NULL;
	struct muram_info *muram;
	struct fman_port *port;
	struct fman_pcd *pcd;
	bool kg = false;
	u8 sid = 0;
	int i, err;

	if (!fm || hw_port_id < 0x02 || hw_port_id > 0x07 || !miss_fqid)
		return -EINVAL;
	pcd = fman_get_pcd(fm);
	muram = fman_get_muram(fm);
	if (!pcd || !muram)
		return -ENXIO;
	port = fman_port_lookup_oh(fm, hw_port_id);
	if (!port)
		return -ENODEV;

	mutex_lock(&pcd->fe_lock);
	if (test_bit(hw_port_id, pcd->fe_port_armed)) {
		err = -EBUSY;
		goto out;
	}
	err = fman_pcd_fe_retained_check(pcd, hw_port_id);
	if (err)
		goto out;
	if (!pcd->fe_vm_chain_built || pcd->fe_vm_chain_faulted ||
	    pcd->fe_obs_armed) {
		err = -EAGAIN;
		goto out;
	}
	err = fman_pcd_port_ensure_params_page(pcd, port);
	if (err)
		goto out;

	for (i = 0; i < 3; i++) {
		unsigned long o = fman_pcd_muram_alloc(pcd, size[i]);

		if (IS_ERR_VALUE(o)) {
			err = (int)o;
			goto unwind;
		}
		off[i] = o;
		memset_io((void __iomem *)fman_muram_offset_to_vbase(muram, o),
			  0, size[i]);
	}
	err = fman_pcd_ehash_table_set(pcd, 0x7FFF,
				       fman_pcd_fe_profiles[FMAN_PCD_FE_PROFILE_ROUTED].key_size,
				       0);
	if (err)
		goto unwind;
	t = list_last_entry(&pcd->fe_ehash_tables, struct fman_pcd_ehash_table,
			    node);
	t->per_port = true;

	err = fman_pcd_kg_oh_arm(pcd, hw_port_id,
				 fman_pcd_fe_profiles[FMAN_PCD_FE_PROFILE_ROUTED].ekfc,
				 miss_fqid, &sid);
	if (err)
		goto unwind;
	kg = true;
	err = fman_pcd_fe_class_write_node(muram, off[0], 0, t,
					   pcd->fe_int_buf_off, true,
					   0x00480100U | sid);
	if (err)
		goto unwind;

	pcd->fe_scaffold_gro = off[0];
	pcd->fe_scaffold_mto = off[1];
	pcd->fe_scaffold_ato = off[2];
	pcd->fe_arming_v4_table = t;
	pcd->fe_arming_port_id = hw_port_id;
	err = fman_pcd_fe_port_set(pcd, hw_port_id);
	if (err) {
		if (fman_pcd_fe_port_find(pcd, hw_port_id))
			goto fault;
		/* Not handed over. A staged table would block every Rx port. */
		pcd->fe_scaffold_gro = 0;
		pcd->fe_scaffold_mto = 0;
		pcd->fe_scaffold_ato = 0;
		pcd->fe_arming_v4_table = NULL;
		pcd->fe_arming_port_id = 0;
		goto unwind;
	}
	err = fman_port_set_oh_cc_base(port, (u32)off[0]);
	if (err)
		goto fault;
	set_bit(hw_port_id, pcd->fe_port_armed);
	pr_info("fman_pcd: F-339 O/H port 0x%02x has a flow table, misses to scheme %u FQ 0x%x\n",
		hw_port_id, sid, miss_fqid);
	goto out;

unwind:
	/* The port is disabled and does not point here yet. */
	if (kg && fman_pcd_kg_oh_disarm(pcd, hw_port_id))
		goto fault;
	if (t && fman_pcd_ehash_table_free(pcd, t))
		goto fault;
	for (i = 0; i < 3; i++)
		if (off[i])
			fman_pcd_muram_free(pcd, off[i], size[i]);
	goto out;
fault:
	set_bit(hw_port_id, pcd->fe_port_faulted);
	pr_err("fman_pcd: F-339 O/H port 0x%02x attach failed (%d); state retained, do not enable the port\n",
	       hw_port_id, err);
out:
	mutex_unlock(&pcd->fe_lock);
	return err;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_oh_attach);

/* Inverse of attach. The port must be disabled and its table empty. */
int fman_pcd_fe_oh_detach(struct fman *fm, u8 hw_port_id)
{
	struct fman_port *port;
	struct fman_pcd *pcd;
	int err;

	if (!fm || hw_port_id < 0x02 || hw_port_id > 0x07)
		return -EINVAL;
	pcd = fman_get_pcd(fm);
	if (!pcd)
		return -ENXIO;
	port = fman_port_lookup_oh(fm, hw_port_id);
	if (!port)
		return -ENODEV;

	mutex_lock(&pcd->fe_lock);
	err = fman_pcd_fe_disarm_preflight_locked(pcd, hw_port_id);
	if (err || !test_bit(hw_port_id, pcd->fe_port_armed))
		goto out;
	clear_bit(hw_port_id, pcd->fe_port_armed);
	err = fman_pcd_fe_class_detach_port_locked(pcd, hw_port_id);	/* F-342 */
	if (!err)
		err = fman_port_set_oh_cc_base(port, 0);
	if (!err)
		err = fman_pcd_kg_oh_disarm(pcd, hw_port_id);
	if (!err)
		err = fman_pcd_fe_port_del(pcd, hw_port_id);
	if (err) {
		set_bit(hw_port_id, pcd->fe_port_faulted);
		pr_err("fman_pcd: F-339 O/H port 0x%02x detach uncertain (%d); state retained\n",
		       hw_port_id, err);
	}
out:
	mutex_unlock(&pcd->fe_lock);
	return err;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_oh_detach);
/* F-339-PCD-END */

/*
 * Set up an unused O/H port with a flow table and start it. miss_fqid also gets
 * the port's error frames. Frames for the port go to queues on *channel.
 */
/* F-339-START-BEGIN */
int fman_pcd_fe_oh_start_with_class(struct fman *fm, u8 hw_port_id, u32 miss_fqid,
				    const struct fman_pcd_fe_class_cfg *cls_cfg,
				    u8 *cls_idx_out, u32 *channel)
{
	struct fman_port *port;
	int err;

	if (cls_cfg && !cls_idx_out)
		return -EINVAL;
	if (cls_idx_out)
		*cls_idx_out = 0;

	port = fman_port_oh_prepare(fm, hw_port_id, miss_fqid);
	if (IS_ERR(port))
		return PTR_ERR(port);
	err = fman_pcd_fe_oh_attach(fm, hw_port_id, miss_fqid);
	if (err)
		return err;
	*channel = fman_port_get_qman_channel_id(port);
	err = fman_port_oh_adv_offload(port, (void __iomem *)
			fman_muram_offset_to_vbase(fman_get_muram(fm),
						   fman_port_get_params_page(port)));
	/* F-342: attach secondary class (e.g. G4 ESP HXS 12) while O/H is disabled. */
	if (!err && cls_cfg && cls_idx_out)
		err = fman_pcd_fe_class_attach(fm, hw_port_id, cls_cfg, cls_idx_out);
	if (!err)
		err = fman_port_oh_enable(port, true);
	if (err) {
		fman_port_oh_enable(port, false);
		fman_pcd_fe_oh_detach(fm, hw_port_id);
		if (cls_idx_out)
			*cls_idx_out = 0;
	}
	return err;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_oh_start_with_class);

int fman_pcd_fe_oh_start(struct fman *fm, u8 hw_port_id, u32 miss_fqid, u32 *channel)
{
	return fman_pcd_fe_oh_start_with_class(fm, hw_port_id, miss_fqid,
					       NULL, NULL, channel);
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_oh_start);

/* Frames a started O/H port has dropped for their status, modulo 2^32. */
u32 fman_pcd_fe_oh_discards(struct fman *fm, u8 hw_port_id)
{
	struct fman_port *port = fman_port_lookup_oh(fm, hw_port_id);

	return port ? fman_port_oh_discards(port) : 0;
}
EXPORT_SYMBOL_GPL(fman_pcd_fe_oh_discards);
/* F-339-START-END */

/* The ICID in the descriptors of frames that @hw_port_id enqueues (FMBM_SPICID). */
int fman_pcd_port_icid(struct fman *fm, u8 hw_port_id)
{
	if (!fm || !hw_port_id || hw_port_id >= ARRAY_SIZE(fm->liodn_offset))
		return -EINVAL;
	return fm->liodn_offset[hw_port_id] & 0x3ff;
}
EXPORT_SYMBOL_GPL(fman_pcd_port_icid);

/*
 * fman_pcd_engage_tx_release -- enable TX confirm bypass on all TX ports
 */

/*
 * Internal accessors for per-engine siblings.  Not exported - same module.
 */
struct fman *fman_pcd_get_fman(struct fman_pcd *pcd)
{
	return pcd ? pcd->fman : NULL;
}

struct mutex *fman_pcd_get_lock(struct fman_pcd *pcd)
{
	return pcd ? &pcd->lock : NULL;
}

struct list_head *fman_pcd_get_kg_list(struct fman_pcd *pcd)
{
	return pcd ? &pcd->kg_schemes : NULL;
}

struct list_head *fman_pcd_get_cc_list(struct fman_pcd *pcd)
{
	return pcd ? &pcd->cc_trees : NULL;
}

struct list_head *fman_pcd_get_manip_list(struct fman_pcd *pcd)
{
	return pcd ? &pcd->manip_profiles : NULL;
}

struct list_head *fman_pcd_get_plcr_list(struct fman_pcd *pcd)
{
	return pcd ? &pcd->plcr_profiles : NULL;
}

struct list_head *fman_pcd_get_replic_list(struct fman_pcd *pcd)
{
	return pcd ? &pcd->replic_groups : NULL;
}


#if IS_ENABLED(CONFIG_FSL_FMAN_PCD_KUNIT_TEST)
#include "tests/fman_pcd_fe_test.c"
#endif /* CONFIG_FSL_FMAN_PCD_KUNIT_TEST */
