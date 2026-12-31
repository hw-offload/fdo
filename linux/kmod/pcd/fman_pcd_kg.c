// SPDX-License-Identifier: GPL-2.0
/*
 * FMan PCD KeyGen (KG) - silicon-programming layer.
 *
 * Allocates a free KG scheme, populates keygen->schemes[scheme_id] from
 * the caller-supplied struct fman_pcd_kg_scheme_params, and delegates the
 * actual KGSE_* register programming to the existing in-tree helper
 * keygen_scheme_setup() (made EXPORT_SYMBOL_GPL by this same patch).
 *
 * Authoritative reference
 * -----------------------
 * - LS1046A Reference Manual sec 8.7.4 (KGSE_MV/MODE/EKDV/EKFC/CCBS/
 *   HC/FQB scheme registers).
 * - LS1046A Reference Manual sec 8.7.5 (KGSE extract record format,
 *   EKDV slot layout, hash configuration).
 * - LS1046A Reference Manual sec 8.4 (FMan port numbering: 1-8 1G,
 *   9-10 10G; port 0 is the offline-parsing port and is never a
 *   valid KG match-vector target).
 * - drivers/net/ethernet/freescale/fman/fman_keygen.c in this same
 *   build tree provides the silicon-fact register names + bit
 *   layouts (KG_SCH_*, KG_SCH_KN_*, KG_SCH_HASH_CONFIG_SHIFT_SHIFT)
 *   and the existing helpers we delegate to.
 *
 * Locking model
 * -------------
 * pcd->lock (acquired via fman_pcd_get_lock()) serialises scheme-id
 * allocation, list mutation, and the keygen_scheme_setup() write
 * path.  The fast path does NOT enter this layer per packet - the
 * hardware does the lookup directly against the MURAM-resident table
 * programmed by the slow-path callers.
 *
 * Coarse Classification chaining
 * ------------------------------
 * fman_pcd_kg_attach_cc() flips a scheme into CC next-engine mode by
 * rewriting KGSE_MODE (NIA_FM_CTL_AC_CC + CCOBASE) and KGSE_CCBS via
 * keygen_scheme_setup().  The CC tree-root MURAM base is programmed
 * separately at the BMI RX port (FMBM_RCCB) by fman_port_set_cc_base().
 */

#include <linux/err.h>
#include <linux/errno.h>
#include <linux/export.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/types.h>
#include <linux/delay.h>	/* F-332 */
#include <linux/log2.h>	/* F-332 */

#include <linux/fsl/fman_pcd.h>
#include "fdo_fman_compat.h"
/* via fdo_fman_compat.h */
#include "fman_keygen_internal.h"
#include "fman_pcd_internal.h"

/*
 * KeyGen scheme match-vector silicon bits (RM §8.7.4, KGSE_MV register).
 * These are private to fman_keygen.c upstream; replicated here as silicon
 * constants for the public PCD KG API. Do NOT change values — they are
 * hardware-fixed.
 */
#define KG_SCH_KN_PTYPE1	0x00040000
#define KG_SCH_KN_IPSRC1	0x00100000
#define KG_SCH_KN_IPDST1	0x00080000
#define KG_SCH_KN_L4PSRC	0x00000004
#define KG_SCH_KN_L4PDST	0x00000002
/*
 * T-M6-2 B2: hard-parser known-field bits for the bridge FDB L2 composite
 * (PORT_ID|DA|SA|ETYPE). Named here (unlike the existing inline
 * 0x80000000 literal for PORT_ID elsewhere in this file) because
 * fman_pcd_kg_port_attach_cc_l2() below composes all four together, where
 * a bare hex constant would be unreadable. Board-confirmed bit positions:
 * live .106 KeyGen scheme 11 EKFC 0xe4000000 = PORT_ID|MACDST|MACSRC|
 * ETYPE decomposes to exactly PORT_ID(bit31)|MACDST(bit30)|MACSRC(bit29)|
 * ETYPE(bit26), matching plans/ASK2-BRIDGE-OFFLOAD-PLAN.md §2 point 1's
 * documented hard-parser bit positions.
 */
#define KG_SCH_KN_PORT_ID	0x80000000
#define KG_SCH_KN_MACDST	0x40000000
#define KG_SCH_KN_MACSRC	0x20000000
#define KG_SCH_KN_ETYPE		0x04000000

/*
 * KG extract-source enumeration that mirrors the silicon-side
 * KGSE_EKDV slot encoding documented in RM sec 8.7.5 Table 8-105.
 * Our public enum is layered on top: consumers supply values from
 * enum fman_pcd_kg_extract_from in <linux/fsl/fman_pcd.h>; we
 * translate them here.
 */
static int kg_extract_src_valid(enum fman_pcd_kg_extract_from src)
{
	switch (src) {
	case FMAN_PCD_KG_EXTRACT_FROM_FRAME:
	case FMAN_PCD_KG_EXTRACT_FROM_PARSE_RESULT:
	case FMAN_PCD_KG_EXTRACT_FROM_DEFAULT:
		return 0;
	}
	return -EINVAL;
}

/*
 * Per-scheme bookkeeping kept on the pcd->kg_schemes list.  Adds the
 * parent pcd back-pointer (needed by scheme_destroy to splice ourselves
 * out), the silicon-allocated scheme id, and a small cache of the
 * extract spec the caller supplied.  The handle remains opaque to
 * consumers - <linux/fsl/fman_pcd.h> only forward-declares this struct.
 */
struct fman_pcd_kg_scheme {
	struct list_head node;
	struct fman_pcd *pcd;
	u8 id;
	u8 hw_port_id;		/* 0 = unbound; set by bind_port */
	bool bound;
	u8 num_extracts;
	struct fman_pcd_kg_extract_spec extracts[8];
	u32 default_fqid;
	bool use_hash;
	u32 ekfc;
	u8 next_engine;		/* 0 = BMI enqueue, 1 = policer, 2 = CC */
	u8 policer_profile_id;	/* valid when next_engine == 1 */
};

/*
 * Allocate the next free scheme id.  Caller must hold pcd->lock.
 *
 * Semantics:
 *   - @params->id >= 0: caller wants a specific slot; succeed only
 *     if it is currently free.
 *   - @params->id < 0:  first-fit allocation in [0, FM_KG_MAX_NUM_OF_SCHEMES).
 *
 * Returns the allocated id in [0, FM_KG_MAX_NUM_OF_SCHEMES) on
 * success or a negative errno on failure.  Does NOT mark the slot
 * used - keygen_scheme_setup() sets keygen->schemes[id].used itself.
 */
static int kg_alloc_scheme_id(struct fman_keygen *keygen,
			      const struct fman_pcd_kg_scheme_params *params)
{
	int i;

	if (params->id >= 0) {
		if (params->id >= FM_KG_MAX_NUM_OF_SCHEMES)
			return -EINVAL;
		if (keygen->schemes[params->id].used)
			return -EBUSY;
		return params->id;
	}

	for (i = 0; i < FM_KG_MAX_NUM_OF_SCHEMES; i++)
		if (!keygen->schemes[i].used)
			return i;

	return -ENOSPC;
}

/*
 * Translate the caller's extract spec to a silicon match-vector.
 * RM sec 8.7.5 documents the KGSE_KN (Key Number) bits; the
 * KG_SCH_KN_* constants above hold the silicon bit positions.  We
 * support the IPv4 5-tuple shape (SIP, DIP, proto, SPORT, DPORT).
 * Wider shapes (IPv6, MPLS, IPSEC) extend this function in follow-ups
 * - they all map to bits that already exist in fman_keygen.c.
 *
 * Returns 0 + writes to *out on success, or a negative errno.
 */
static int kg_build_match_vector(const struct fman_pcd_kg_scheme_params *p,
				 u32 *out)
{
	u32 mv = 0;
	u8 i;

	for (i = 0; i < p->num_extracts; i++) {
		const struct fman_pcd_kg_extract_spec *e = &p->extracts[i];

		if (kg_extract_src_valid(e->src))
			return -EINVAL;
		if (e->size == 0 || e->size > 16)
			return -EINVAL;
		if (e->src == FMAN_PCD_KG_EXTRACT_FROM_PARSE_RESULT &&
		    e->offset > 63)
			return -EINVAL;
		if (e->src == FMAN_PCD_KG_EXTRACT_FROM_FRAME &&
		    e->offset > 127)
			return -EINVAL;

		/*
		 * Synthetic mapping: we only honour the five canonical
		 * IPv4 5-tuple slots.  This is sufficient for an IPv4-only
		 * first cut; the full opcode table can be wired up in a
		 * follow-up once we have a real test harness.
		 */
		switch (e->offset) {
		case 12:  /* parse_result.IPv4 SIP */
			mv |= KG_SCH_KN_IPSRC1;
			break;
		case 16:  /* parse_result.IPv4 DIP */
			mv |= KG_SCH_KN_IPDST1;
			break;
		case 9:   /* parse_result.IPv4 protocol */
			mv |= KG_SCH_KN_PTYPE1;
			break;
		case 20:  /* parse_result.L4 SPORT */
			mv |= KG_SCH_KN_L4PSRC;
			break;
		case 22:  /* parse_result.L4 DPORT */
			mv |= KG_SCH_KN_L4PDST;
			break;
		default:
			/* Unrecognised offset is surfaced loudly rather
			 * than silently producing an unexpected lookup.
			 */
			return -EOPNOTSUPP;
		}
	}

	if (mv == 0)
		return -EINVAL;

	*out = mv;
	return 0;
}

struct fman_pcd_kg_scheme *
fman_pcd_kg_scheme_create(struct fman_pcd *pcd,
			  const struct fman_pcd_kg_scheme_params *params)
{
	struct fman_pcd_kg_scheme *scheme;
	struct fman_keygen *keygen;
	struct keygen_scheme *slot;
	struct fman *fman;
	struct mutex *lock;
	u32 match_vector;
	int id, err;

	if (!pcd || !params)
		return ERR_PTR(-EINVAL);
	if (params->num_extracts > 8)
		return ERR_PTR(-EINVAL);
	/*
	 * num_extracts == 0 is only valid for a policer-pass-through
	 * "catch-all" scheme: no key is extracted, match_vector is left 0 so
	 * every frame on the bound port selects this scheme, and the frame is
	 * handed straight to the policer (next_engine == PLCR). An ENQUEUE
	 * scheme with no extracts would have nothing to match on and is
	 * rejected.
	 */
	if (params->num_extracts == 0 &&
	    params->next_engine != FMAN_PCD_KG_NEXT_ENGINE_PLCR)
		return ERR_PTR(-EINVAL);
	/*
	 * default_fqid is dispatched-to only when use_hash == false.  When
	 * the scheme is in hash mode the silicon walks the hash-FQID base
	 * register and the per-bucket index, leaving slot->base_fqid as a
	 * write-but-never-read field.  Reject default_fqid == 0 only in the
	 * non-hash case so an IPv4 5-tuple scheme (use_hash = true,
	 * default_fqid = 0) is accepted.
	 */
	if (!params->use_hash && params->default_fqid == 0)
		return ERR_PTR(-EINVAL);
	if (params->default_fqid >= (1U << 24))
		return ERR_PTR(-EINVAL);

	fman = fman_pcd_get_fman(pcd);
	if (!fman || !fdo_substrate_get_keygen(fman))
		return ERR_PTR(-ENXIO);
	keygen = fdo_substrate_get_keygen(fman);
	lock = fman_pcd_get_lock(pcd);

	if (params->num_extracts == 0) {
		/*
		 * Catch-all policer-pass-through scheme: no key extraction.
		 * match_vector = 0 means the scheme imposes no parser-result
		 * match requirement, so every frame on the bound port selects
		 * it (same "match everything" semantics the RSS-hashing path
		 * relies on).
		 */
		match_vector = 0;
	} else {
		err = kg_build_match_vector(params, &match_vector);
		if (err)
			return ERR_PTR(err);
	}

	scheme = kzalloc(sizeof(*scheme), GFP_KERNEL);
	if (!scheme)
		return ERR_PTR(-ENOMEM);

	mutex_lock(lock);
	id = kg_alloc_scheme_id(keygen, params);
	if (id < 0) {
		err = id;
		goto err_unlock;
	}

	/*
	 * Populate the silicon-side scheme slot.  The existing
	 * keygen_scheme_setup() helper reads from here.  hw_port_id
	 * stays 0 until bind_port wires us up; setup() does not
	 * dispatch frames into a scheme until match_vector AND the
	 * port-binding ar register both reference it.
	 */
	slot = &keygen->schemes[id];
	memset(slot, 0, sizeof(*slot));
	slot->match_vector = match_vector;
	slot->base_fqid = params->default_fqid;
	slot->use_hashing = params->use_hash;
	slot->next_engine =
		(params->next_engine == FMAN_PCD_KG_NEXT_ENGINE_PLCR) ? 1 : 0;
	slot->policer_profile_id = params->policer_profile_id;
	if (params->use_hash) {
		/* Conservative defaults for the first cut.  Field-level
		 * tuning (hash_fqid_count, symmetric_hash, hashShift)
		 * becomes a public API parameter if/when a consumer needs
		 * more than one FQID per scheme.
		 */
		slot->hash_fqid_count = 1;
		slot->symmetric_hash = true;
		slot->hashShift = 0;
	}

	err = keygen_scheme_setup(keygen, (u8)id, true);
	if (err) {
		memset(slot, 0, sizeof(*slot));
		goto err_unlock;
	}

	scheme->pcd          = pcd;
	scheme->id           = (u8)id;
	scheme->hw_port_id   = 0;
	scheme->bound        = false;
	scheme->num_extracts = params->num_extracts;
	memcpy(scheme->extracts, params->extracts,
	       params->num_extracts * sizeof(scheme->extracts[0]));
	scheme->default_fqid = params->default_fqid;
	scheme->use_hash     = params->use_hash;
	scheme->next_engine  =
		(params->next_engine == FMAN_PCD_KG_NEXT_ENGINE_PLCR) ? 1 : 0;
	scheme->policer_profile_id = params->policer_profile_id;
	INIT_LIST_HEAD(&scheme->node);
	list_add_tail(&scheme->node, fman_pcd_get_kg_list(pcd));

	mutex_unlock(lock);
	return scheme;

err_unlock:
	mutex_unlock(lock);
	kfree(scheme);
	return ERR_PTR(err);
}
int fman_pcd_kg_bind_port(struct fman_pcd_kg_scheme *scheme, u8 port_id)
{
	struct fman_keygen *keygen;
	struct keygen_scheme *slot;
	struct fman *fman;
	struct mutex *lock;
	int err;

	if (!scheme)
		return -EINVAL;
	if (port_id < 0x08 || port_id >= 0x28)
		return -EINVAL;

	fman = fman_pcd_get_fman(scheme->pcd);
	if (!fman || !fdo_substrate_get_keygen(fman))
		return -ENXIO;
	keygen = fdo_substrate_get_keygen(fman);
	lock = fman_pcd_get_lock(scheme->pcd);

	mutex_lock(lock);
	if (scheme->bound) {
		mutex_unlock(lock);
		return -EBUSY;
	}

	slot = &keygen->schemes[scheme->id];
	slot->hw_port_id = port_id;

	err = keygen_bind_port_to_schemes(keygen, scheme->id, true);
	if (err) {
		slot->hw_port_id = 0;
		mutex_unlock(lock);
		return err;
	}

	scheme->hw_port_id = port_id;
	scheme->bound      = true;
	mutex_unlock(lock);
	return 0;
}
/**
 * fman_pcd_kg_unbind_port() - unbind a scheme from its hardware port.
 * @scheme: scheme handle from fman_pcd_kg_scheme_create()
 *
 * Exact inverse of fman_pcd_kg_bind_port().  Calls the mainline
 * keygen_bind_port_to_schemes() with bind=false to clear the
 * fmkg_pe_sp binding.  NULL-safe, idempotent — safe on an
 * already-unbound scheme.
 *
 * Return: 0 on success; negative errno.
 */
int fman_pcd_kg_unbind_port(struct fman_pcd_kg_scheme *scheme)
{
	struct fman_keygen *keygen;
	struct fman *fman;
	struct mutex *lock;
	int err;

	if (!scheme)
		return -EINVAL;

	fman = fman_pcd_get_fman(scheme->pcd);
	if (!fman || !fdo_substrate_get_keygen(fman))
		return -ENXIO;
	keygen = fdo_substrate_get_keygen(fman);
	lock = fman_pcd_get_lock(scheme->pcd);

	mutex_lock(lock);
	err = keygen_bind_port_to_schemes(keygen, scheme->id, false);
	mutex_unlock(lock);

	return err;
}
int fman_pcd_kg_attach_cc(struct fman_pcd_kg_scheme *scheme,
			  struct fman_pcd_cc_tree *cc)
{
	struct keygen_scheme *slot;
	struct fman *fman;
	struct fman_keygen *keygen;
	struct mutex *lock;
	u32 saved_ccbs;
	u8 saved_engine;
	int err;

	if (!scheme || !cc)
		return -EINVAL;

	fman = fman_pcd_get_fman(scheme->pcd);
	if (!fman || !fdo_substrate_get_keygen(fman))
		return -ENXIO;
	keygen = fdo_substrate_get_keygen(fman);
	lock = fman_pcd_get_lock(scheme->pcd);

	/*
	 * Graft this KeyGen scheme onto the installed Coarse Classification
	 * tree using the HW-proven recipe (see fman_keygen.c CC chaining
	 * comment): KGSE_CCBS <- MURAM offset of the tree's root group
	 * table; the NIA stays BMI direct-enqueue and the CC walk fires
	 * implicitly because CCBS is non-zero.  The matched AD result then
	 * carries the destination RX FQID; a miss falls through to the
	 * tree's miss action.
	 *
	 * Same pattern as the policer (next_engine == 1) path: mutate the
	 * internal slot then re-run keygen_scheme_setup(enable = true) under
	 * pcd->lock to rewrite KGSE_MODE/KGSE_CCBS.  Permissive: the scheme
	 * need not be port-bound first.
	 */
	mutex_lock(lock);
	slot = &keygen->schemes[scheme->id];
	saved_engine = slot->next_engine;
	saved_ccbs   = slot->cc_bits_sel;

	slot->next_engine    = 2;
	slot->cc_base_offset = 0;
	slot->cc_bits_sel    = fman_pcd_cc_tree_group_table_off(cc);

	/*
	 * keygen_scheme_setup() rejects enable on an already-used scheme
	 * (-EINVAL), so clear ->used for the in-place reprogram; setup()
	 * sets it back to true on success.
	 */
	slot->used = false;
	err = keygen_scheme_setup(keygen, (u8)scheme->id, true);
	if (err) {
		/* Roll back to the previous next-engine on failure. */
		slot->next_engine    = saved_engine;
		slot->cc_base_offset = 0;
		slot->cc_bits_sel    = saved_ccbs;
		slot->used = false;
		(void)keygen_scheme_setup(keygen, (u8)scheme->id, true);
		mutex_unlock(lock);
		return err;
	}

	scheme->next_engine = 2;
	mutex_unlock(lock);
	return 0;
}
/**
 * fman_pcd_kg_detach_cc() - clear a scheme's CC binding (object-level).
 * @scheme: scheme handle from fman_pcd_kg_scheme_create()
 *
 * Object-level inverse of fman_pcd_kg_attach_cc().  Clears KGSE_CCBS
 * and restores next_engine=0 (BMI direct-enqueue).  Idempotent —
 * safe on an already-detached scheme.  Does NOT touch the port's
 * FMBM_RCCB (use fman_pcd_kg_port_detach_cc() for that).
 *
 * Return: 0 on success; negative errno.
 */
int fman_pcd_kg_detach_cc(struct fman_pcd_kg_scheme *scheme)
{
	struct keygen_scheme *slot;
	struct fman_keygen *keygen;
	struct fman *fman;
	struct mutex *lock;
	int err;

	if (!scheme)
		return -EINVAL;

	fman = fman_pcd_get_fman(scheme->pcd);
	if (!fman || !fdo_substrate_get_keygen(fman))
		return -ENXIO;
	keygen = fdo_substrate_get_keygen(fman);
	lock = fman_pcd_get_lock(scheme->pcd);

	mutex_lock(lock);
	slot = &keygen->schemes[scheme->id];
	slot->next_engine    = 0;
	slot->cc_base_offset = 0;
	slot->cc_bits_sel    = 0;

	err = keygen_scheme_setup(keygen, (u8)scheme->id, true);
	mutex_unlock(lock);

	if (err)
		pr_warn("fman_pcd_kg: detach_cc scheme %u failed: %d\n",
			 scheme->id, err);
	return err;
}
void fman_pcd_kg_scheme_destroy(struct fman_pcd_kg_scheme *scheme)
{
	struct fman_keygen *keygen;
	struct fman *fman;
	struct mutex *lock;

	if (!scheme)
		return;

	fman = fman_pcd_get_fman(scheme->pcd);
	if (!fman || !fdo_substrate_get_keygen(fman)) {
		/*
		 * Probe-failure tear-down can land here if the FMan
		 * keygen has already been freed.  Drop the wrapper
		 * without touching silicon - the parent FMan unbind
		 * path will reset KGSE_* anyway.
		 */
		kfree(scheme);
		return;
	}
	keygen = fdo_substrate_get_keygen(fman);
	lock = fman_pcd_get_lock(scheme->pcd);

	mutex_lock(lock);
	if (scheme->bound)
		(void)keygen_bind_port_to_schemes(keygen, scheme->id, false);
	(void)keygen_scheme_setup(keygen, scheme->id, false);
	list_del(&scheme->node);
	mutex_unlock(lock);

	kfree(scheme);
}
/*
 * Locate the lowest-id KG scheme currently bound to @hw_port_id.  Caller
 * must hold pcd->lock.  Every RX port is initialised with exactly one
 * hard-coded RSS-hashing scheme (keygen_port_hashing_init()), and the
 * silicon's scheme-select dispatches each frame to the lowest-id scheme
 * whose port-binding matches - so this returns the slot the datapath
 * actually uses.  Returns NULL (and leaves *id_out untouched) if the port
 * has no bound scheme.
 */
static struct keygen_scheme *
kg_find_port_scheme(struct fman_keygen *keygen, u8 hw_port_id, u8 *id_out)
{
	int i;

	for (i = 0; i < FM_KG_MAX_NUM_OF_SCHEMES; i++) {
		if (keygen->schemes[i].used &&
		    !keygen->schemes[i].miss_rss &&
		    keygen->schemes[i].hw_port_id == hw_port_id) {
			*id_out = (u8)i;
			return &keygen->schemes[i];
		}
	}
	return NULL;
}

int fman_pcd_kg_port_attach_policer(struct fman_pcd *pcd, u8 hw_port_id,
				    u8 profile_id)
{
	struct fman_keygen *keygen;
	struct keygen_scheme *slot;
	struct fman *fman;
	struct mutex *lock;
	u8 saved_engine, saved_profile, id;
	int err;

	if (!pcd)
		return -EINVAL;
	if (hw_port_id < 0x08 || hw_port_id >= 0x28)
		return -EINVAL;

	fman = fman_pcd_get_fman(pcd);
	if (!fman || !fdo_substrate_get_keygen(fman))
		return -ENXIO;
	keygen = fdo_substrate_get_keygen(fman);
	lock = fman_pcd_get_lock(pcd);

	mutex_lock(lock);

	slot = kg_find_port_scheme(keygen, hw_port_id, &id);
	if (!slot) {
		mutex_unlock(lock);
		return -ENODEV;
	}

	saved_engine  = slot->next_engine;
	saved_profile = slot->policer_profile_id;

	slot->next_engine        = 1;
	slot->policer_profile_id = profile_id;

	/*
	 * keygen_scheme_setup() rejects enable on an already-used scheme
	 * (-EINVAL), so clear ->used for the in-place reprogram; setup() sets
	 * it back to true on success.  use_hashing / base_fqid / match_vector
	 * are untouched, so the scheme keeps spreading conforming frames over
	 * the same hashed RX FQs while the next-engine now points at the
	 * policer profile.
	 */
	slot->used = false;
	err = keygen_scheme_setup(keygen, id, true);
	if (err) {
		/* Restore the previous next-engine on failure. */
		slot->next_engine        = saved_engine;
		slot->policer_profile_id = saved_profile;
		slot->used = false;
		(void)keygen_scheme_setup(keygen, id, true);
		mutex_unlock(lock);
		return err;
	}

	mutex_unlock(lock);
	return 0;
}
int fman_pcd_kg_port_detach_policer(struct fman_pcd *pcd, u8 hw_port_id)
{
	struct fman_keygen *keygen;
	struct keygen_scheme *slot;
	struct fman *fman;
	struct mutex *lock;
	u8 id;
	int err;

	if (!pcd)
		return -EINVAL;
	if (hw_port_id < 0x08 || hw_port_id >= 0x28)
		return -EINVAL;

	fman = fman_pcd_get_fman(pcd);
	if (!fman || !fdo_substrate_get_keygen(fman))
		return -ENXIO;
	keygen = fdo_substrate_get_keygen(fman);
	lock = fman_pcd_get_lock(pcd);

	mutex_lock(lock);

	slot = kg_find_port_scheme(keygen, hw_port_id, &id);
	if (!slot) {
		/* Nothing bound: detach is a no-op (idempotent teardown). */
		mutex_unlock(lock);
		return 0;
	}

	slot->next_engine        = 0;
	slot->policer_profile_id = 0;

	slot->used = false;
	err = keygen_scheme_setup(keygen, id, true);
	mutex_unlock(lock);
	return err;
}
int fman_pcd_kg_port_attach_cc(struct fman_pcd *pcd, u8 hw_port_id,
			       u32 cc_group_off)
{
	struct fman_keygen *keygen;
	struct keygen_scheme *slot;
	struct fman *fman;
	struct mutex *lock;
	u32 saved_ccbs, saved_ekfc;
	u8 saved_engine, id;
	int err;

	if (!pcd || !cc_group_off)
		return -EINVAL;
	if (hw_port_id < 0x08 || hw_port_id >= 0x28)
		return -EINVAL;

	fman = fman_pcd_get_fman(pcd);
	if (!fman || !fdo_substrate_get_keygen(fman))
		return -ENXIO;
	keygen = fdo_substrate_get_keygen(fman);
	lock = fman_pcd_get_lock(pcd);

	mutex_lock(lock);

	slot = kg_find_port_scheme(keygen, hw_port_id, &id);
	if (!slot) {
		mutex_unlock(lock);
		return -ENODEV;
	}

	saved_engine = slot->next_engine;
	saved_ccbs   = slot->cc_bits_sel;
	saved_ekfc   = slot->ekfc;

	/*
	 * HW-proven CC graft (see fman_keygen.c CC chaining comment):
	 * KGSE_CCBS <- MURAM offset of the CC root group table; the NIA
	 * stays BMI direct-enqueue and the CC walk fires implicitly.
	 * use_hashing / base_fqid / match_vector are untouched, so on a
	 * CC miss the frame still spreads over the same hashed RX FQs.
	 *
	 * F-190 (2026-08-31): the CC walker compares the KeyGen-EXTRACTED
	 * composite (it never re-extracts), so this scheme's EKFC must
	 * deterministically match what cc_pack_key() (this file) packs, not
	 * whatever a scheme slot happened to inherit from a prior RSS or
	 * FE-VM/ehash engage on the same port. Without this the CC-tree
	 * installs cleanly (control plane) but every real packet
	 * permanently misses (data plane), because the extracted bytes
	 * never match the installed key. 0x801C0006 = KG_SCH_KN_PORT_ID |
	 * IPSRC1 | IPDST1 | PROTO | L4PSRC | L4PDST, the 14-byte
	 * PORT_ID(1)|SIP(4)|DIP(4)|PROTO(1)|SPORT(2)|DPORT(2) window
	 * cc_pack_key() now builds -- confirmed against the vendor's own
	 * unconditional `knownTmp |= KG_SCH_KN_PORT_ID` in BuildSchemeRegs()
	 * (ASK/patches/kernel/010-ask-fman-dpaa-ehash.patch) and this
	 * project's own F-183/board patch 0167 debug-harness proof.
	 */
	slot->next_engine    = 2;
	slot->cc_base_offset = 0;
	slot->cc_bits_sel    = cc_group_off;
	slot->ekfc           = 0x801C0006;

	slot->used = false;
	err = keygen_scheme_setup(keygen, id, true);
	if (err) {
		/* Restore the previous state on failure. */
		slot->next_engine = saved_engine;
		slot->cc_bits_sel = saved_ccbs;
		slot->ekfc        = saved_ekfc;
		slot->used = false;
		(void)keygen_scheme_setup(keygen, id, true);
		mutex_unlock(lock);
		return err;
	}

	mutex_unlock(lock);
	return 0;
}
/*
 * fman_pcd_kg_port_attach_cc_dual() - like fman_pcd_kg_port_attach_cc(),
 * but arms the port's scheme for F-224/F-236 dual-lane GEC extraction
 * (46-byte family-discriminated key, matches cc_pack_key_dual()) instead
 * of the plain 14-byte EKFC composite. T-M6-8 VLAN-v6 V6-2. See
 * fman_pcd_kg_port_attach_cc()'s own comment for the CC-graft recipe --
 * identical here except for the gec_dual_lane flag.
 */
int fman_pcd_kg_port_attach_cc_dual(struct fman_pcd *pcd, u8 hw_port_id,
				    u32 cc_group_off)
{
	struct fman_keygen *keygen;
	struct keygen_scheme *slot;
	struct fman *fman;
	struct mutex *lock;
	u32 saved_ccbs, saved_ekfc;
	u8 saved_engine, id;
	bool saved_dual;
	int err;

	if (!pcd || !cc_group_off)
		return -EINVAL;
	if (hw_port_id < 0x08 || hw_port_id >= 0x28)
		return -EINVAL;

	fman = fman_pcd_get_fman(pcd);
	if (!fman || !fdo_substrate_get_keygen(fman))
		return -ENXIO;
	keygen = fdo_substrate_get_keygen(fman);
	lock = fman_pcd_get_lock(pcd);

	mutex_lock(lock);

	slot = kg_find_port_scheme(keygen, hw_port_id, &id);
	if (!slot) {
		mutex_unlock(lock);
		return -ENODEV;
	}

	saved_engine = slot->next_engine;
	saved_ccbs   = slot->cc_bits_sel;
	saved_ekfc   = slot->ekfc;
	saved_dual   = slot->gec_dual_lane;

	slot->next_engine    = 2;
	slot->cc_base_offset = 0;
	slot->cc_bits_sel    = cc_group_off;
	slot->ekfc           = 0x801C0006;	/* non-zero EKFC gate trigger only;
						 * F-236's widened branch overrides
						 * kgse_ekfc to 0 and writes GEC
						 * instead, exactly like F-224's own
						 * next_engine==3 path. */
	slot->gec_dual_lane  = true;

	slot->used = false;
	err = keygen_scheme_setup(keygen, id, true);
	if (err) {
		slot->next_engine   = saved_engine;
		slot->cc_bits_sel   = saved_ccbs;
		slot->ekfc          = saved_ekfc;
		slot->gec_dual_lane = saved_dual;
		slot->used = false;
		(void)keygen_scheme_setup(keygen, id, true);
		mutex_unlock(lock);
		return err;
	}

	/* F-329: release pcd->lock before taking fman->cc_port_lock. */
	mutex_unlock(lock);
	{
		struct fman_port *rxport = fman_port_lookup_rx(fman, hw_port_id);

		if (rxport)
			(void)fman_port_set_kg_direct_scheme(rxport, id);
	}

	return 0;
}
/*
 * fman_pcd_kg_port_attach_cc_dual_ekfc() - like
 * fman_pcd_kg_port_attach_cc_dual(), but sets gec_keep_ekfc (F-238) so
 * keygen_scheme_setup() preserves a real nonzero EKFC (KG_SCH_KN_PORT_ID
 * alone, 0x80000000 -- a single known field that F-183/F-190 already
 * established extracts a deterministic 0x00 byte on this ucode, and
 * which F-179 already zeroes kgse_dv0/dv1 for whenever EKFC is nonzero)
 * instead of forcing kgse_ekfc to 0. T-M6-8 VLAN-v6 V6-2c isolating
 * experiment: install_v6/install_v4gec (board-tested 2026-09-02) proved
 * an all-GEC (EKFC=0) composite is invisible to the CC-tree comparator
 * for both families, even though the identical GEC words correctly feed
 * the EHASH hash engine and the register writes land exactly as
 * programmed -- this tests whether ANY nonzero known-field bit, not this
 * GEC content, is what makes a composite CC-visible at all.
 */
int fman_pcd_kg_port_attach_cc_dual_ekfc(struct fman_pcd *pcd, u8 hw_port_id,
					 u32 cc_group_off)
{
	struct fman_keygen *keygen;
	struct keygen_scheme *slot;
	struct fman *fman;
	struct mutex *lock;
	u32 saved_ccbs, saved_ekfc;
	u8 saved_engine, id;
	bool saved_dual, saved_keep;
	int err;

	if (!pcd || !cc_group_off)
		return -EINVAL;
	if (hw_port_id < 0x08 || hw_port_id >= 0x28)
		return -EINVAL;

	fman = fman_pcd_get_fman(pcd);
	if (!fman || !fdo_substrate_get_keygen(fman))
		return -ENXIO;
	keygen = fdo_substrate_get_keygen(fman);
	lock = fman_pcd_get_lock(pcd);

	mutex_lock(lock);

	slot = kg_find_port_scheme(keygen, hw_port_id, &id);
	if (!slot) {
		mutex_unlock(lock);
		return -ENODEV;
	}

	saved_engine = slot->next_engine;
	saved_ccbs   = slot->cc_bits_sel;
	saved_ekfc   = slot->ekfc;
	saved_dual   = slot->gec_dual_lane;
	saved_keep   = slot->gec_keep_ekfc;

	slot->next_engine    = 2;
	slot->cc_base_offset = 0;
	slot->cc_bits_sel    = cc_group_off;
	slot->ekfc           = 0x80000000;	/* KG_SCH_KN_PORT_ID only: the
						 * one known field guaranteed
						 * to extract a deterministic
						 * 0x00 byte on this ucode
						 * (F-183/F-190), preserved
						 * (not zeroed) because
						 * gec_keep_ekfc is set below. */
	slot->gec_dual_lane  = true;
	slot->gec_keep_ekfc  = true;

	slot->used = false;
	err = keygen_scheme_setup(keygen, id, true);
	if (err) {
		slot->next_engine   = saved_engine;
		slot->cc_bits_sel   = saved_ccbs;
		slot->ekfc          = saved_ekfc;
		slot->gec_dual_lane = saved_dual;
		slot->gec_keep_ekfc = saved_keep;
		slot->used = false;
		(void)keygen_scheme_setup(keygen, id, true);
		mutex_unlock(lock);
		return err;
	}

	/* F-329: release pcd->lock before taking fman->cc_port_lock. */
	mutex_unlock(lock);
	{
		struct fman_port *rxport = fman_port_lookup_rx(fman, hw_port_id);

		if (rxport)
			(void)fman_port_set_kg_direct_scheme(rxport, id);
	}

	return 0;
}
/*
 * fman_pcd_kg_port_attach_cc_l2() - like fman_pcd_kg_port_attach_cc(), but
 * arms the port's scheme for the T-M6-2 B2 bridge FDB L2 composite
 * (PORT_ID|DA|SA|ETYPE, matches cc_pack_key_l2()/CC_KEY_SIZE_L2=15)
 * instead of the plain 14-byte IP-tuple EKFC composite.
 *
 * Unlike the VLAN-v6 dual-lane family below, this needs no GEC: every
 * field in the L2 composite (PORT_ID, MACDST, MACSRC, ETHERTYPE) is a
 * hard-parser "known" field with its own KGSE_EKFC bit, so a plain
 * nonzero EKFC composite is sufficient, exactly like the base
 * fman_pcd_kg_port_attach_cc()'s IP-tuple case -- just a different bit
 * combination. gec_dual_lane/gec_keep_ekfc stay false/untouched.
 *
 * Board-confirmed EKFC value: 0xe4000000 = KG_SCH_KN_PORT_ID |
 * KG_SCH_KN_MACDST | KG_SCH_KN_MACSRC | KG_SCH_KN_ETYPE, identical to the
 * live vendor L2/bridge scheme observed on .106 (scheme 11). Composed
 * from the same F-190 rule fman_pcd_kg_port_attach_cc()'s own comment
 * states: the CC walker compares the KeyGen-EXTRACTED composite and
 * never re-extracts, so this scheme's EKFC must deterministically match
 * what cc_pack_key_l2() packs -- unverified beyond the aggregate EKFC
 * value matching the vendor's own working scheme; the actual CC
 * comparator byte-order/content for THIS specific composite has not
 * been directly observed on this board (plan §8.1's oracle check is the
 * next step, not this patch).
 *
 * Return: same as fman_pcd_kg_port_attach_cc().
 */
int fman_pcd_kg_port_attach_cc_l2(struct fman_pcd *pcd, u8 hw_port_id,
				  u32 cc_group_off)
{
	struct fman_keygen *keygen;
	struct keygen_scheme *slot;
	struct fman *fman;
	struct mutex *lock;
	u32 saved_ccbs, saved_ekfc;
	u8 saved_engine, id;
	int err;

	if (!pcd || !cc_group_off)
		return -EINVAL;
	if (hw_port_id < 0x08 || hw_port_id >= 0x28)
		return -EINVAL;

	fman = fman_pcd_get_fman(pcd);
	if (!fman || !fdo_substrate_get_keygen(fman))
		return -ENXIO;
	keygen = fdo_substrate_get_keygen(fman);
	lock = fman_pcd_get_lock(pcd);

	mutex_lock(lock);

	slot = kg_find_port_scheme(keygen, hw_port_id, &id);
	if (!slot) {
		mutex_unlock(lock);
		return -ENODEV;
	}

	saved_engine = slot->next_engine;
	saved_ccbs   = slot->cc_bits_sel;
	saved_ekfc   = slot->ekfc;

	slot->next_engine    = 2;
	slot->cc_base_offset = 0;
	slot->cc_bits_sel    = cc_group_off;
	slot->ekfc           = KG_SCH_KN_PORT_ID | KG_SCH_KN_MACDST |
				KG_SCH_KN_MACSRC | KG_SCH_KN_ETYPE;

	slot->used = false;
	err = keygen_scheme_setup(keygen, id, true);
	if (err) {
		slot->next_engine = saved_engine;
		slot->cc_bits_sel = saved_ccbs;
		slot->ekfc        = saved_ekfc;
		slot->used = false;
		(void)keygen_scheme_setup(keygen, id, true);
		mutex_unlock(lock);
		return err;
	}

	/* F-329: release pcd->lock before taking fman->cc_port_lock. */
	mutex_unlock(lock);
	{
		struct fman_port *rxport = fman_port_lookup_rx(fman, hw_port_id);

		if (rxport)
			(void)fman_port_set_kg_direct_scheme(rxport, id);
	}

	return 0;
}
/*
 * fman_pcd_kg_port_attach_oh_cc() - create and bind a catch-all KeyGen
 * scheme routing an O/H port's frames into a CC tree (T-M6-8 Option D
 * phase 1h).
 *
 * Unlike fman_pcd_kg_port_attach_cc()/_dual()/_dual_ekfc() above, which
 * all REPROGRAM an EXISTING scheme found via kg_find_port_scheme() --
 * valid for RX ports, which always get a default RSS scheme bound during
 * normal fman_port_init() (keygen_port_hashing_init(), gated on
 * cfg->pcd_fqs_count != 0) -- an O/H port brought up via
 * fman_port_oh_test_bringup() never goes through that path (O/H's cfg
 * never sets pcd_fqs_count), so it has NO bound scheme at all. Routing
 * fmbm_ofpne to NIA_ENG_HWK (fman_port_set_oh_cc_base()) with nothing
 * bound gives KeyGen nothing to select -- the likely explanation for
 * phase 1h's confirmed MISS despite the CC-tree AD target being
 * genuinely armed (register readback correct: OCCB/OFPNE both right,
 * input FQ genuinely dequeued -- but the capture sink still saw 0
 * frames).
 *
 * This allocates a FRESH scheme (kg_alloc_scheme_id(), not
 * kg_find_port_scheme()) with match_vector=0 -- the documented catch-all
 * convention already used elsewhere in this driver for a policer
 * pass-through scheme ("num_extracts==0 ... match_vector is left 0 so
 * every frame on the bound port selects this scheme") -- so no key
 * extraction is needed for this minimal de-risk step: the CC tree's own
 * miss slot (armed with a real hardware enqueue-AD, see cc_arm's
 * spec.miss_fqid) handles dispatch for every frame. next_engine=2 drives
 * the SAME hardware-proven KGSE_MODE recipe the RX attach_cc family
 * already uses (ENQUEUE_KG_DFLT_NIA kept, KGSE_CCBS/kgse_bmch set --
 * flipping the scheme's own NIA to FM_CTL|AC_CC is proven to stall
 * dispatch, per keygen_scheme_setup()'s next_engine==2 comment).
 *
 * @pcd:           PCD subsystem handle
 * @hw_port_id:    O/H hardware port id (0x02-0x07)
 * @cc_group_off:  MURAM byte offset of the CC tree root
 * @scheme_id_out: out param, the allocated scheme id -- the caller must
 *                 keep it to later call fman_pcd_kg_port_detach_oh_cc()
 *
 * Return: 0 on success, negative errno otherwise.
 */
int fman_pcd_kg_port_attach_oh_cc(struct fman_pcd *pcd, u8 hw_port_id,
				  u32 cc_group_off, u8 *scheme_id_out)
{
	struct fman_pcd_kg_scheme_params alloc_params = { .id = -1 };
	struct fman_keygen *keygen;
	struct keygen_scheme *slot;
	struct fman *fman;
	struct mutex *lock;
	int id, err;

	if (!pcd || !cc_group_off || !scheme_id_out)
		return -EINVAL;
	if (hw_port_id < 0x02 || hw_port_id > 0x07)
		return -EINVAL;

	fman = fman_pcd_get_fman(pcd);
	if (!fman || !fdo_substrate_get_keygen(fman))
		return -ENXIO;
	keygen = fdo_substrate_get_keygen(fman);
	lock = fman_pcd_get_lock(pcd);

	mutex_lock(lock);

	id = kg_alloc_scheme_id(keygen, &alloc_params);
	if (id < 0) {
		mutex_unlock(lock);
		return id;
	}
	slot = &keygen->schemes[id];

	memset(slot, 0, sizeof(*slot));
	slot->hw_port_id    = hw_port_id;
	slot->next_engine    = 2;
	slot->cc_base_offset = 0;
	slot->cc_bits_sel    = cc_group_off;

	err = keygen_scheme_setup(keygen, id, true);
	if (err) {
		mutex_unlock(lock);
		return err;
	}

	err = keygen_bind_port_to_schemes(keygen, id, true);
	if (err) {
		slot->used = false;
		(void)keygen_scheme_setup(keygen, id, true);
		mutex_unlock(lock);
		return err;
	}

	{
		struct fman_port *ohport = fman_port_lookup_oh(fman, hw_port_id);

		if (ohport)
			(void)fman_port_set_kg_direct_scheme(ohport, (u8)id);
	}

	mutex_unlock(lock);
	*scheme_id_out = (u8)id;
	return 0;
}
/*
 * fman_pcd_kg_port_detach_oh_cc() - reverse of
 * fman_pcd_kg_port_attach_oh_cc(): unbind and free the scheme it created.
 * Idempotent -- a scheme already gone (or an out-of-range id) is a no-op.
 */
void fman_pcd_kg_port_detach_oh_cc(struct fman_pcd *pcd, u8 scheme_id)
{
	struct fman_keygen *keygen;
	struct fman *fman;
	struct mutex *lock;

	if (!pcd || scheme_id >= FM_KG_MAX_NUM_OF_SCHEMES)
		return;

	fman = fman_pcd_get_fman(pcd);
	if (!fman || !fdo_substrate_get_keygen(fman))
		return;
	keygen = fdo_substrate_get_keygen(fman);
	lock = fman_pcd_get_lock(pcd);

	mutex_lock(lock);
	if (!keygen->schemes[scheme_id].used) {
		mutex_unlock(lock);
		return;
	}

	{
		struct fman_port *ohport = fman_port_lookup_oh(fman,
			keygen->schemes[scheme_id].hw_port_id);

		if (ohport)
			fman_port_clear_kg_direct_scheme(ohport);
	}

	(void)keygen_bind_port_to_schemes(keygen, scheme_id, false);
	keygen->schemes[scheme_id].used = false;
	(void)keygen_scheme_setup(keygen, scheme_id, false);
	mutex_unlock(lock);
}
/* F-332: look up a port's secondary 4-core RSS miss scheme id. */
int fman_pcd_kg_port_get_miss_rss_scheme(struct fman_pcd *pcd,
					 u8 hw_port_id, u8 *scheme_id_out)
{
	struct fman_keygen *keygen;
	struct fman *fman;
	struct mutex *lock;
	int i, err = -ENOENT;

	if (!pcd || !scheme_id_out)
		return -EINVAL;
	fman = fman_pcd_get_fman(pcd);
	if (!fman || !fdo_substrate_get_keygen(fman))
		return -ENXIO;
	keygen = fdo_substrate_get_keygen(fman);
	lock = fman_pcd_get_lock(pcd);
	mutex_lock(lock);
	for (i = FM_KG_MAX_NUM_OF_SCHEMES - 1; i >= 0; i--) {
		if (keygen->schemes[i].used &&
		    keygen->schemes[i].miss_rss &&
		    keygen->schemes[i].hw_port_id == hw_port_id) {
			*scheme_id_out = (u8)i;
			err = 0;
			break;
		}
	}
	mutex_unlock(lock);
	return err;
}

int fman_pcd_kg_port_detach_cc(struct fman_pcd *pcd, u8 hw_port_id)
{
	struct fman_keygen *keygen;
	struct keygen_scheme *slot, saved;
	struct fman *fman;
	struct mutex *lock;
	u8 id;
	int err;

	if (!pcd || hw_port_id < 0x08 || hw_port_id >= 0x28)
		return -EINVAL;
	fman = fman_pcd_get_fman(pcd);
	if (!fman || !fdo_substrate_get_keygen(fman))
		return -ENXIO;
	keygen = fdo_substrate_get_keygen(fman);
	lock = fman_pcd_get_lock(pcd);
	mutex_lock(lock);
	slot = kg_find_port_scheme(keygen, hw_port_id, &id);
	if (!slot) {
		mutex_unlock(lock);
		return 0;
	}
	saved = *slot;
	slot->next_engine = 0;
	slot->cc_base_offset = 0;
	slot->cc_bits_sel = 0;
	slot->used = false;
	err = keygen_scheme_setup(keygen, id, true);
	if (err)
		*slot = saved;
	mutex_unlock(lock);
	return err;
}
int fman_pcd_kg_port_arm_fe(struct fman_pcd *pcd, u8 hw_port_id,
			    u32 fe_enter_off, u8 *saved_engine,
			    u32 ekfc, bool *programming_started,
			    const struct fman_pcd_plcr_hw_profile *punt)
{
	struct fman_keygen *keygen;
	struct keygen_scheme *slot;
	struct fman_port *rxport;
	struct fman *fman;
	struct mutex *lock;
	struct keygen_scheme saved;	/* F-311 */
	struct keygen_scheme *rss_slot = NULL;
	u32 miss_fqid;
	bool want_rss = false;
	u8 id, rss_sid = 0;
	int i, err;

	if (!programming_started)
		return -EINVAL;
	*programming_started = false;
	if (!pcd || !fe_enter_off || !saved_engine)
		return -EINVAL;
	if (hw_port_id < 0x08 || hw_port_id >= 0x28)
		return -EINVAL;

	fman = fman_pcd_get_fman(pcd);
	if (!fman || !fdo_substrate_get_keygen(fman))
		return -ENXIO;
	keygen = fdo_substrate_get_keygen(fman);
	lock = fman_pcd_get_lock(pcd);

	/*
	 * F-311: configure before enable, the inverse of F-310's disarm and the
	 * SDK FM_PORT_SetPCD order (CC tree, FMBM_RCCB, then KeyGen schemes).
	 * The scheme goes AC_CC only after RCCB points at the node, the
	 * first-port SYNC has completed and CC_EN is set; before, frames on the
	 * port were dispatched through RCCB 0 into MURAM offset 0.
	 */
	rxport = fman_port_lookup_rx(fman, hw_port_id);
	if (!rxport)
		return -ENODEV;
	mutex_lock(lock);
	slot = kg_find_port_scheme(keygen, hw_port_id, &id);
	if (!slot) {
		mutex_unlock(lock);
		return -ENODEV;
	}
	for (i = 0; i < FM_KG_MAX_NUM_OF_SCHEMES; i++) {
		if (keygen->schemes[i].used && keygen->schemes[i].miss_rss &&
		    keygen->schemes[i].hw_port_id == hw_port_id) {
			mutex_unlock(lock);
			return -EBUSY;
		}
	}
	miss_fqid = slot->base_fqid;
	want_rss = slot->use_hashing && slot->hash_fqid_count > 1 &&
		   is_power_of_2(slot->hash_fqid_count);
	if (want_rss) {
		/* F-332: allocate secondary 4-core RSS miss scheme strictly
		 * top-down (> primary id) so ascending SI-walk always hits
		 * primary first, while binding in SPB permits NIA_KG_DIRECT.
		 */
		for (i = FM_KG_MAX_NUM_OF_SCHEMES - 1; i > (int)id; i--) {
			if (!keygen->schemes[i].used) {
				rss_sid = (u8)i;
				rss_slot = &keygen->schemes[i];
				break;
			}
		}
		if (!rss_slot && punt) {
			mutex_unlock(lock);
			return -ENOSPC;
		}
		if (!rss_slot) {
			/* No free scheme above the primary: keep the F-186
			 * single-FQ ENQUE miss rather than faulting the arm.
			 */
			pr_warn_ratelimited("fman_pcd: F-332 port 0x%02x no free KG scheme above %u; MISS stays single-FQ\n",
					    hw_port_id, id);
			want_rss = false;
		}
	}
	if (!want_rss && punt) {
		mutex_unlock(lock);
		return -EOPNOTSUPP;
	}
	if (want_rss) {
		memset(rss_slot, 0, sizeof(*rss_slot));
		rss_slot->hw_port_id = hw_port_id;
		rss_slot->base_fqid = slot->base_fqid;
		rss_slot->use_hashing = true;
		rss_slot->hash_fqid_count = slot->hash_fqid_count;
		rss_slot->hashShift = slot->hashShift;
		rss_slot->symmetric_hash = slot->symmetric_hash;
		rss_slot->next_engine = 0;	/* 0x80500002 BMI enqueue */
		rss_slot->miss_rss = true;
		*programming_started = true;
		err = keygen_scheme_setup_verified(keygen, rss_sid);
		if (err) {
			if (keygen_scheme_clear(keygen, rss_sid)) {
				rss_slot->used = true;
				rss_slot->miss_rss = true;
			}
			mutex_unlock(lock);
			return err;
		}
		err = keygen_bind_port_to_schemes(keygen, rss_sid, true);
		if (err) {
			if (punt) {
				mutex_unlock(lock);
				return err;
			}
			if (keygen_scheme_clear(keygen, rss_sid)) {
				rss_slot->used = true;
				rss_slot->miss_rss = true;
			}
			mutex_unlock(lock);
			return err;
		}
	}
	mutex_unlock(lock);

	if (want_rss) {
		if (punt) {
			bool unowned;

			err = fman_pcd_fe_prepare_punt(pcd, hw_port_id, fe_enter_off,
						       rss_sid, punt, &unowned);
			if (err) {
				unsigned int polls = 0;
				u32 extc = 0;
				int cleanup;

				/* Nothing references PLCR on an allocation failure with
				 * no slot. Only return a clean arm error if the newly
				 * bound RSS scheme can also be withdrawn and cleared.
				 */
				if (!unowned)
					return err;
				mutex_lock(lock);
				cleanup = keygen_bind_port_to_schemes(keygen, rss_sid, false);
				mutex_unlock(lock);
				/* fe_lock keeps the slot ours while the KG lock is
				 * dropped; SYNC must not run under it.
				 */
				if (!cleanup)
					cleanup = fman_fpm_extc_sync(fman, &extc, &polls);
				if (!cleanup) {
					mutex_lock(lock);
					cleanup = keygen_scheme_clear(keygen, rss_sid);
					mutex_unlock(lock);
				}
				if (cleanup) {
					pr_err("fman_pcd: F-352 port 0x%02x punt arm failed (%d), RSS rollback failed (%d)\n",
					       hw_port_id, err, cleanup);
					return cleanup;
				}
				*programming_started = false;
				return err;
			}
		} else {
			err = fman_pcd_fe_node_set_miss_kg(pcd, fe_enter_off, rss_sid);
		}
		if (err) {
			mutex_lock(lock);
			if (!keygen_bind_port_to_schemes(keygen, rss_sid, false))
				if (keygen_scheme_clear(keygen, rss_sid)) {
					keygen->schemes[rss_sid].used = true;
					keygen->schemes[rss_sid].miss_rss = true;
				}
			mutex_unlock(lock);
			return err;
		}
	} else {
		*programming_started = true;
		fman_pcd_fe_node_set_miss_nia(pcd, fe_enter_off, miss_fqid);
	}

	/* F-311 / F-329: pcd->lock MUST be unlocked before set_cc_base(). */
	err = fman_port_set_cc_base(rxport, fe_enter_off);
	if (err) {
		if (punt)
			return err;
		(void)fman_port_set_cc_base(rxport, 0);
		if (want_rss) {
			mutex_lock(lock);
			if (!keygen_bind_port_to_schemes(keygen, rss_sid, false))
				if (keygen_scheme_clear(keygen, rss_sid)) {
					keygen->schemes[rss_sid].used = true;
					keygen->schemes[rss_sid].miss_rss = true;
				}
			mutex_unlock(lock);
		}
		return err;
	}

	mutex_lock(lock);
	slot = kg_find_port_scheme(keygen, hw_port_id, &id);
	if (!slot || slot->base_fqid != miss_fqid) {
		err = slot ? -EBUSY : -ENODEV;
		mutex_unlock(lock);
		if (punt)
			return err;
		pr_err("fman_pcd: F-311 port 0x%02x scheme changed during arm (%d); RCCB cleared\n",
		       hw_port_id, err);
		(void)fman_port_set_cc_base(rxport, 0);
		if (want_rss) {
			mutex_lock(lock);
			if (!keygen_bind_port_to_schemes(keygen, rss_sid, false))
				if (keygen_scheme_clear(keygen, rss_sid)) {
					keygen->schemes[rss_sid].used = true;
					keygen->schemes[rss_sid].miss_rss = true;
				}
			mutex_unlock(lock);
		}
		return err;
	}
	saved = *slot;
	if (ekfc)
		slot->ekfc = ekfc;
	slot->ekfc_only = fman_pcd_fe_port_ekfc_only(pcd, hw_port_id); /* F-255 */
	*saved_engine = slot->next_engine;

	/*
	 * F-185(arm-fe-accc): vendor dispatch mode (NXP ASK SDK production
	 * path, .106: 12 schemes 0x8x000006, ccbs=0, 0% loss under load).
	 * E23 (2026-08-12) decoded the 210.10.1 CC dispatch: the
	 * CONT_LOOKUP path is the enhanced external-hash machine parsing
	 * the RCCB-target AD as an en_exthash_node VARIANT B -- F-185's
	 * engage scaffold writes it. F-183's CCBS-implicit + RM-group-AD
	 * form feeds the machine garbage (frames consumed, no
	 * disposition). The historical AC_CC stalls (0118 iter-48,
	 * Path A 08-10) were invalid-CONTENT stalls (bare FE_ENTER =
	 * node with table_base=0, pool=0 -> pool-0 wait), now fixed by
	 * the node. Vendor: EN|NIA_ENG_FM_CTL|AC_CC, CCOBASE=0, ccbs=0.
	 */
	slot->next_engine    = 3;
	slot->cc_base_offset = 0;
	slot->cc_bits_sel    = 0;
	slot->used = false;
	err = keygen_scheme_setup(keygen, id, true);
	if (err) {
		/*
		 * F-311: the AR commit may have reached the hardware, so the
		 * scheme may be live AC_CC. Keep RCCB at the valid node (fail
		 * closed, as F-310 keeps RCCB on a failed SYNC); the caller
		 * faults the port and stops RX.
		 */
		*slot = saved;
		mutex_unlock(lock);
		pr_err("fman_pcd: F-311 port 0x%02x AC_CC scheme write failed (%d); RCCB kept\n",
		       hw_port_id, err);
		return err;
	}
	mutex_unlock(lock);

	/* F-183(kg-direct-removed): F-178's NIA_KG_DIRECT OR is gone from
	 * this path. The vendor RFPNE for the ehash dispatch is
	 * 0x00480200 (KG|CC_EN, no DIRECT bit) per the .106 static
	 * oracle; E20 recorded the engage writing 0x00480304
	 * (DIRECT|sch4) as confound #2. The rfpne value
	 * fman_port_set_cc_base() wrote (0x00480200) stays unmodified.
	 */

	/* F-211(v6-scheme-arm): productize the 2026-08-19 exp-apply recipe.
	 * GATED PER PORT (F-219): fman_pcd_port_wants_v6() = the global master
	 * (fsl_dpaa_fman.v6_enable) AND this port's v6 intent bit that ask.ko
	 * set from the netdev's IPv6 addresses. So eth3 can arm v4+v6 while
	 * eth4 stays v4-only; ports engage independently, never a forced
	 * simultaneous dual re-arm. v4 byte-identical when OFF (v4 slot
	 * keeps match_vector=0, no second scheme). With v6 on: give v4 its own
	 * match-vector bit, clone it into a free slot as the v6 scheme with
	 * CCOBASE=1 + V6 match-vector + EKFC 0x801C0006, bind it into the
	 * port, and commit the v6 node's miss FQID. F-183 already removed
	 * KG-direct so the SI/match-vector walk is live; F-212 splits the
	 * parser LCV so QLCV carries V4BIT for v4 frames and V6BIT for v6.
	 */
	if (fman_pcd_port_wants_v6(pcd, hw_port_id)) {
		struct keygen_scheme *v4slot, *v6slot;
		u8 v4id = 0, v6id = 0;
		int i, verr;

		/* QUIESCE (vendor configure-before-enable): drain THIS port's BMI
		 * before narrowing its v4 scheme + arming v6/catch-all + the F-212
		 * parser LCV split, so no frame is mid-parse/mid-classify through a
		 * half-programmed scheme table or during the PMDA commit's parser
		 * stop. Root fix for the dual-port v6 wedge: the LCV split + scheme
		 * rewrite ran on a LIVE port (board 0353 wedged both ports). Per-port
		 * only (PCAC + BMI are per-port); the sibling stays up. Re-enabled
		 * on normal exit paths; errors abort without re-enabling it. */
		/* F-277: abort on a disable error before changing KG/parser state.
		 * F-274 forces the port down on -EBUSY; keep FE state allocated and
		 * do not re-enable it. A zero return is not proof that DDR ehash
		 * walkers have drained. */
		verr = fman_port_disable(rxport);
		if (verr) {
			pr_err("fman_pcd fe_arm: F-277 port 0x%02x disable failed (%d); v6 arm aborted\n",
			       hw_port_id, verr);
			return verr;
		}

		mutex_lock(lock);
		v4slot = kg_find_port_scheme(keygen, hw_port_id, &v4id);
		if (!v4slot) {
			mutex_unlock(lock);
			fman_port_enable(rxport);
			pr_warn("fman_pcd fe_arm: F-211 v4 slot vanished; v6 arm skipped\n");
			return 0;
		}

		/* find a free scheme slot for v6 (first-fit under the lock) */
		v6slot = NULL;
		for (i = 0; i < FM_KG_MAX_NUM_OF_SCHEMES; i++) {
			if (!keygen->schemes[i].used) {
				v6id = (u8)i;
				v6slot = &keygen->schemes[i];
				break;
			}
		}
		if (!v6slot) {
			mutex_unlock(lock);
			fman_port_enable(rxport);
			pr_warn("fman_pcd fe_arm: F-211 no free scheme slot for v6; v6 arm skipped\n");
			return 0;
		}

		/* 1) v4 scheme: match only IPv4 frames now (was mv=0 = match-all) */
		v4slot->match_vector = 0x40000000U;
		v4slot->used = false;
		(void)keygen_scheme_setup(keygen, v4id, true);

		/* 2) v6 scheme: clone the v4 slot, then override for IPv6 */
		*v6slot = *v4slot;
		v6slot->hw_port_id    = hw_port_id;
		v6slot->next_engine   = 3;		/* AC_CC */
		v6slot->cc_base_offset = 1;		/* CCOBASE=1 -> table1 node (F-210) */
		v6slot->cc_bits_sel   = 0;
		v6slot->match_vector  = 0x80000000U;
		v6slot->ekfc          = 0x801C0006U;	/* PORT_ID|SIP|DIP|PROTO|SPORT|DPORT */
		v6slot->used          = false;
		verr = keygen_scheme_setup(keygen, v6id, true);
		if (verr) {
			v6slot->used = false;
			mutex_unlock(lock);
			fman_port_enable(rxport);
			pr_warn("fman_pcd fe_arm: F-211 v6 scheme_setup failed (%d); v6 arm skipped\n", verr);
			return 0;
		}

		/* 3) bind the v6 scheme into this port's scheme partition */
		(void)keygen_bind_port_to_schemes(keygen, v6id, true);
		/* F-214(call): make QLCV = plan_mask & LCV pass the parser LCV
		 * (CP entry 0 pass-all); without this an uninitialized CP mask can
		 * zero QLCV and every kgse_mv!=0 scheme misses (NO_SCHEME). */
		(void)keygen_cls_plan0_passall(keygen, hw_port_id);

		/* 4) CATCH-ALL scheme: without it, frames that are neither IPv4 nor
		 * IPv6 (ARP, IPv6 ND, multicast, L2) match no scheme -> NO_SCHEME
		 * storm -> deaf port (2026-08-19 board result). Every frame confirms
		 * the ETH HXS (slot 0), so a scheme with mv=CATCHALLBIT (the slot-0
		 * bit set by F-212) matches ALL frames. It MUST have a higher scheme
		 * id than v4/v6 so the ascending SI-walk hits v4/v6 first for IP
		 * frames (which carry CATCHALLBIT too) and only falls through to the
		 * catch-all for non-IP frames. Clone the v4 slot (AC_CC, CCOBASE=0,
		 * table0, own-port miss FQID) so a non-IP frame does table0 ehash
		 * MISS -> own-port RX FQ -> kernel, exactly as today's mv=0 scheme.
		 */
		{
			struct keygen_scheme *caslot = NULL;
			u8 caid = 0;
			int cerr, j;

			for (j = 0; j < FM_KG_MAX_NUM_OF_SCHEMES; j++) {
				if (!keygen->schemes[j].used) {
					caid = (u8)j;
					caslot = &keygen->schemes[j];
					break;
				}
			}
			if (caslot) {
				*caslot = *v4slot;		/* AC_CC, CCOBASE=0, table0, own fqid */
				caslot->hw_port_id   = hw_port_id;
				caslot->match_vector = 0x20000000U;
				caslot->used         = false;
				cerr = keygen_scheme_setup(keygen, caid, true);
				if (cerr) {
					caslot->used = false;
					pr_warn("fman_pcd fe_arm: F-211 catch-all scheme_setup failed (%d)\n", cerr);
				} else {
					(void)keygen_bind_port_to_schemes(keygen, caid, true);
					pr_info("fman_pcd fe_arm: F-211 catch-all scheme %u armed on port 0x%02x (mv=%#x)\n",
						caid, hw_port_id, 0x20000000U);
				}
			} else {
				pr_warn("fman_pcd fe_arm: F-211 no free slot for catch-all; non-IP frames will NO_SCHEME\n");
			}
		}
		mutex_unlock(lock);

		/* F-212(arm-lcv-split): make QLCV carry CATCHALLBIT on every frame
		 * (ETH slot0 -> catch-all scheme), V4BIT for IPv4 (slot5) and V6BIT
		 * for IPv6 (slot6) so the (QLCV & kgse_mv)==kgse_mv walk routes each
		 * family to its own scheme and everything else to the catch-all
		 * (F-205 primitive; parser-stop bracketed). Non-fatal on error.
		 */
		{
			int lerr = fman_port_set_lcv_split(rxport, 0x20000000U, 0x40000000U, 0x80000000U);

			if (lerr)
				pr_warn("fman_pcd fe_arm: F-212 LCV split failed (%d) on port 0x%02x\n",
					lerr, hw_port_id);
		}

		/* 5) v6 node word3 = the v6 scheme's own base FQID (same port/pool
		 * as v4 per E25). The node lives at gro+16 (F-210).
		 */
		fman_pcd_fe_v6node_set_miss_nia(pcd, fe_enter_off, miss_fqid);
		/* Resume this port only after all scheme/LCV/node state is coherent. */
		fman_port_enable(rxport);
		pr_info("fman_pcd fe_arm: F-211 v6 scheme %u armed on port 0x%02x (v4 scheme %u mv=%#x, v6 mv=%#x, CCOBASE=1)\n",
			v6id, hw_port_id, v4id, 0x40000000U, 0x80000000U);
	}

	return 0;
}
int fman_pcd_kg_port_disarm_fe(struct fman_pcd *pcd, u8 hw_port_id,
			       u8 saved_engine)
{
	struct fman_keygen *keygen;
	struct fman_port *rxport;
	struct fman *fman;
	struct mutex *lock;
	bool v6_torn_down = false;
	int i, err = 0;
	u8 id;
	unsigned int polls = 0;	/* F-310 */
	u32 extc = 0;

	if (!pcd)
		return -EINVAL;
	fman = fman_pcd_get_fman(pcd);
	if (!fman || !fdo_substrate_get_keygen(fman))
		return -ENXIO;
	rxport = fman_port_lookup_rx(fman, hw_port_id);
	if (!rxport)
		return -ENODEV;
	keygen = fdo_substrate_get_keygen(fman);
	lock = fman_pcd_get_lock(pcd);
	mutex_lock(lock);
	for (i = 0; i < FM_KG_MAX_NUM_OF_SCHEMES; i++) {
		struct keygen_scheme *s = &keygen->schemes[i];
		struct keygen_scheme saved;
		bool clone;

		if (!s->used || s->hw_port_id != hw_port_id || s->miss_rss)
			continue;
		clone = (s->cc_base_offset == 1 && s->next_engine == 3) ||
			(s->match_vector == 0x20000000U);
		if (clone) {
			err = keygen_bind_port_to_schemes(keygen, (u8)i, false);
			if (err)
				break;
			saved = *s;
			s->match_vector = 0;
			s->cc_base_offset = 0;
			s->cc_bits_sel = 0;
			s->ekfc = 0;
			s->next_engine = 0;
			s->used = true;
			err = keygen_scheme_setup(keygen, (u8)i, false);
			if (err) {
				*s = saved;
				break;
			}
			s->hw_port_id = 0;
			s->used = false;
			v6_torn_down = true;
		} else if (s->match_vector) {
			saved = *s;
			s->match_vector = 0;
			s->used = false;
			err = keygen_scheme_setup(keygen, (u8)i, true);
			if (err) {
				*s = saved;
				break;
			}
			v6_torn_down = true;
		}
	}
	if (!err && !kg_find_port_scheme(keygen, hw_port_id, &id))
		err = -ENODEV;
	mutex_unlock(lock);
	if (err)
		return err;
	if (v6_torn_down) {
		err = fman_port_clear_lcv_split(rxport);
		if (err)
			return err;
	}
	/*
	 * F-310: inverse of arm. Put the scheme back to RSS first so no frame is
	 * dispatched to the CC engine any more, SYNC so FM_CTL tasks already
	 * dispatched through this port's RCCB row finish, and only then clear
	 * RCCB. RCCB 0 under a live AC_CC scheme dispatches into MURAM offset 0.
	 * A failed SYNC leaves RCCB and the scaffold in place for the caller to
	 * retain.
	 */
	err = fman_pcd_kg_port_detach_cc(pcd, hw_port_id);
	if (err)
		return err;
	err = fman_fpm_extc_sync(fman, &extc, &polls);
	if (err) {
		pr_err("fman_pcd: F-310 port 0x%02x disarm SYNC failed (%d, fmfp_extc=0x%08x); RCCB kept\n",
		       hw_port_id, err, extc);
		return err;
	}
	err = fman_port_set_cc_base(rxport, 0);
	if (err)
		return err;
	fman_port_clear_kg_direct_scheme(rxport);
	err = fman_port_verify_fe_detached(rxport);
	if (err)
		return err;
	err = fman_pcd_fe_retire_punt(pcd, hw_port_id);
	if (err)
		return err;
	/* F-332: allow any frame redispatched from FM_CTL -> KeyGen right
	 * before INV0 cleared to exit KeyGen, then unbind + clear miss_rss.
	 */
	udelay(50);
	mutex_lock(lock);
	for (i = FM_KG_MAX_NUM_OF_SCHEMES - 1; i >= 0; i--) {
		struct keygen_scheme *s = &keygen->schemes[i];

		if (!s->used || !s->miss_rss || s->hw_port_id != hw_port_id)
			continue;
		err = keygen_bind_port_to_schemes(keygen, (u8)i, false);
		if (err)
			break;
		err = keygen_scheme_clear(keygen, (u8)i);
		if (err) {
			s->used = true;
			s->miss_rss = true;
			break;
		}
	}
	mutex_unlock(lock);
	return err;
}
int fman_pcd_kg_scheme_set_ekfc(struct fman_pcd_kg_scheme *scheme, u32 ekfc)
{
	struct fman_keygen *keygen; struct fman *fman; struct mutex *lock; int err = 0;
	if (!scheme) return -EINVAL;
	fman = fman_pcd_get_fman(scheme->pcd);
	if (!fman || !fdo_substrate_get_keygen(fman)) return -ENXIO;
	keygen = fdo_substrate_get_keygen(fman); lock = fman_pcd_get_lock(scheme->pcd);
	mutex_lock(lock);
	scheme->ekfc = ekfc; keygen->schemes[scheme->id].ekfc = ekfc;
	if (scheme->bound) err = keygen_scheme_setup(keygen, scheme->id, true);
	mutex_unlock(lock); return err;
}
/* F-323-KG-BEGIN */
int fman_pcd_kg_port_add_class_scheme(struct fman_pcd *pcd, u8 hw_port_id,
				      u8 cc_row, u32 ekfc, const u32 gec[8],
				      bool custom_gec, u8 *scheme_id_out,
				      bool *retained_out)
{
	struct fman_keygen *keygen;
	struct keygen_scheme *prim, *slot;
	struct fman *fman;
	struct mutex *lock;
	u8 prim_id = 0, sid = 0;
	int i, err;

	if (retained_out)
		*retained_out = false;
	if (!pcd || !scheme_id_out || cc_row == 0 || cc_row > 15)
		return -EINVAL;
	if (hw_port_id < 0x02 || hw_port_id >= 0x28)	/* F-342: allow O/H ports */
		return -EINVAL;
	if (custom_gec) {
		u32 any = ekfc;

		if (!gec)
			return -EINVAL;
		for (i = 0; i < 8; i++)
			any |= gec[i];
		if (!any)
			return -EINVAL;
	} else if (!ekfc) {
		return -EINVAL;
	}
	fman = fman_pcd_get_fman(pcd);
	if (!fman || !fdo_substrate_get_keygen(fman))
		return -ENXIO;
	keygen = fdo_substrate_get_keygen(fman);
	lock = fman_pcd_get_lock(pcd);

	mutex_lock(lock);
	prim = kg_find_port_scheme(keygen, hw_port_id, &prim_id);
	if (!prim) {
		mutex_unlock(lock);
		return -ENODEV;
	}
	/* F-323: allocate strictly top-down (> prim_id) so the primary routed
	 * scheme always wins the match-vector walk for unclassified frames. */
	slot = NULL;
	for (i = FM_KG_MAX_NUM_OF_SCHEMES - 1; i > (int)prim_id; i--) {
		if (!keygen->schemes[i].used) {
			sid = (u8)i;
			slot = &keygen->schemes[i];
			break;
		}
	}
	if (!slot) {
		mutex_unlock(lock);
		return -ENOSPC;
	}

	memset(slot, 0, sizeof(*slot));
	slot->hw_port_id = hw_port_id;
	slot->base_fqid = prim->base_fqid;
	slot->use_hashing = false;
	slot->match_vector = 0;
	slot->next_engine = 3;		/* AC_CC -> FMBM_RCCB + cc_row * 16 */
	slot->cc_base_offset = cc_row;
	slot->cc_bits_sel = 0;
	slot->ekfc = ekfc;
	slot->ekfc_only = !custom_gec;
	slot->custom_gec = custom_gec;
	if (custom_gec)
		memcpy(slot->gec, gec, sizeof(slot->gec));

	err = keygen_scheme_setup_verified(keygen, sid);
	if (err) {
		if (keygen_scheme_clear(keygen, sid) && retained_out)
			*retained_out = true;
		mutex_unlock(lock);
		return err;
	}
	err = keygen_bind_port_to_schemes(keygen, sid, true);
	if (err) {
		if (keygen_scheme_clear(keygen, sid) && retained_out)
			*retained_out = true;
		mutex_unlock(lock);
		return err;
	}
	*scheme_id_out = sid;
	mutex_unlock(lock);
	return 0;
}

int fman_pcd_kg_port_del_class_scheme(struct fman_pcd *pcd, u8 hw_port_id,
				      u8 scheme_id)
{
	struct fman_keygen *keygen;
	struct keygen_scheme *slot;
	struct fman *fman;
	struct mutex *lock;
	int err;

	if (!pcd || scheme_id >= FM_KG_MAX_NUM_OF_SCHEMES)
		return -EINVAL;
	fman = fman_pcd_get_fman(pcd);
	if (!fman || !fdo_substrate_get_keygen(fman))
		return -ENXIO;
	keygen = fdo_substrate_get_keygen(fman);
	lock = fman_pcd_get_lock(pcd);

	mutex_lock(lock);
	slot = &keygen->schemes[scheme_id];
	if (!slot->used || slot->hw_port_id != hw_port_id) {
		mutex_unlock(lock);
		return -ENOENT;
	}
	if (slot->miss_rss) {
		mutex_unlock(lock);
		return -EINVAL;
	}
	err = keygen_bind_port_to_schemes(keygen, scheme_id, false);
	if (err) {
		mutex_unlock(lock);
		return err;
	}
	err = keygen_scheme_clear(keygen, scheme_id);
	mutex_unlock(lock);
	return err;
}

int fman_pcd_kg_scheme_get_spc(struct fman_pcd *pcd, u8 scheme_id, u32 *spc)
{
	struct fman_keygen *keygen;
	struct fman *fman;
	struct mutex *lock;
	int err;

	if (!pcd || !spc || scheme_id >= FM_KG_MAX_NUM_OF_SCHEMES)
		return -EINVAL;
	fman = fman_pcd_get_fman(pcd);
	if (!fman || !fdo_substrate_get_keygen(fman))
		return -ENXIO;
	keygen = fdo_substrate_get_keygen(fman);
	lock = fman_pcd_get_lock(pcd);

	mutex_lock(lock);
	if (!keygen->schemes[scheme_id].used) {
		mutex_unlock(lock);
		return -ENOENT;
	}
	err = keygen_scheme_read_spc(keygen, scheme_id, spc);
	mutex_unlock(lock);
	return err;
}
/* F-323-KG-END */

/* F-339-KG-BEGIN */
static int kg_oh_disarm_locked(struct fman_keygen *keygen, u8 hw_port_id)
{
	int i, err, ret = 0;

	for (i = 0; i < FM_KG_MAX_NUM_OF_SCHEMES; i++) {
		struct keygen_scheme *s = &keygen->schemes[i];

		if (!s->used || s->hw_port_id != hw_port_id)
			continue;
		err = keygen_bind_port_to_schemes(keygen, (u8)i, false);
		if (!err)
			err = keygen_scheme_clear(keygen, (u8)i);
		if (err)
			ret = err;
	}
	return ret;
}

int fman_pcd_kg_oh_disarm(struct fman_pcd *pcd, u8 hw_port_id)
{
	struct fman *fman = fman_pcd_get_fman(pcd);
	struct mutex *lock = fman_pcd_get_lock(pcd);
	int err;

	if (hw_port_id < 0x02 || hw_port_id > 0x07)
		return -EINVAL;
	if (!fman || !fdo_substrate_get_keygen(fman))
		return -ENXIO;
	mutex_lock(lock);
	err = kg_oh_disarm_locked(fdo_substrate_get_keygen(fman), hw_port_id);
	mutex_unlock(lock);
	return err;
}

int fman_pcd_kg_oh_arm(struct fman_pcd *pcd, u8 hw_port_id, u32 ekfc,
		       u32 miss_fqid, u8 *miss_sid)
{
	struct fman *fman = fman_pcd_get_fman(pcd);
	struct mutex *lock = fman_pcd_get_lock(pcd);
	struct fman_keygen *keygen;
	struct keygen_scheme *slot;
	int i, n = 0, err = 0;
	u8 id[2];

	if (hw_port_id < 0x02 || hw_port_id > 0x07 || !ekfc)
		return -EINVAL;
	if (!fman || !fdo_substrate_get_keygen(fman))
		return -ENXIO;
	keygen = fdo_substrate_get_keygen(fman);

	mutex_lock(lock);
	for (i = 0; i < FM_KG_MAX_NUM_OF_SCHEMES; i++) {
		if (!keygen->schemes[i].used) {
			if (n < 2)
				id[n++] = (u8)i;
		} else if (keygen->schemes[i].hw_port_id == hw_port_id) {
			err = -EBUSY;
			goto out;
		}
	}
	if (n < 2) {
		err = -ENOSPC;
		goto out;
	}
	/* Both match every frame and the lowest one wins: table first, the
	 * miss scheme is entered only through the node's direct NIA.
	 */
	for (n = 0; n < 2 && !err; n++) {
		slot = &keygen->schemes[id[n]];
		memset(slot, 0, sizeof(*slot));
		slot->hw_port_id = hw_port_id;
		slot->base_fqid = miss_fqid;
		if (n) {
			slot->miss_rss = true;
		} else {
			slot->next_engine = 3;
			slot->ekfc = ekfc;
		}
		err = keygen_scheme_setup_verified(keygen, id[n]);
		if (err) {
			if (keygen_scheme_clear(keygen, id[n]))
				slot->used = true;	/* keep it out of reuse */
			break;
		}
		err = keygen_bind_port_to_schemes(keygen, id[n], true);
	}
	if (err)
		(void)kg_oh_disarm_locked(keygen, hw_port_id);
	else
		*miss_sid = id[1];
out:
	mutex_unlock(lock);
	return err;
}
/* F-339-KG-END */
