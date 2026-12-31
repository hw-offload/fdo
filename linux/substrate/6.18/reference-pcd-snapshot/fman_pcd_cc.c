// SPDX-License-Identifier: GPL-2.0
/*
 * FMan PCD Coarse Classifier (CC) - static-tree silicon programming layer.
 *
 * dpaa1 forward-port (PR3 of the PCD series closing M3-3b).  Re-anchors the
 * ask20 CC-tree STATIC MURAM programming path onto the 0092 PCD subsystem +
 * 0097 KeyGen base, adapted to the dpaa1 flat-C steering API
 * (dpaa_fman_caps.c) instead of the ask20 dynamic handle model.
 *
 * What this file delivers
 * -----------------------
 * - struct fman_pcd_cc_tree (private; the handle 0097's
 *   fman_pcd_kg_attach_cc() forward-references through <linux/fsl/fman_pcd.h>).
 * - A per-port static tree registry on pcd->cc_trees.
 * - fman_pcd_cc_static_install(): encodes a normalised struct
 *   fman_pcd_cc_hw_spec into a MURAM match-key table + AD table + the tree
 *   group-table[0] CONT_LOOKUP entry per LS1046A RM 8.7.4.1, then registers
 *   the tree on pcd->cc_trees so fman_pcd_release() tears it down on unbind.
 * - fman_pcd_cc_static_destroy(): reverse teardown, frees MURAM.
 *
 * What this file does NOT deliver
 * -------------------------------
 * The dynamic add_key/remove_key lifecycle is intentionally absent here.  On
 * the LS1046A board the loaded 210.10.1 QEF blob does NOT implement the
 * Host Command doorbell (FMAN_CAP_HC_DISPATCH stays clear; board reports
 * caps = 0x17), so the dpaa-side fman_cc_tree_add_key()/remove_key() remain
 * -ENOTSUPP.  Only the static install path is productive.  See spec sec 3.5
 * (HC-off hardware fact, PR13 2026-05-13).
 *
 * Authoritative reference
 * -----------------------
 * - LS1046A Reference Manual sec 8.7.4   (Coarse Classifier registers).
 * - LS1046A Reference Manual sec 8.7.4.1 (CC tree group table; CONT_LOOKUP
 *   action-descriptor word layout).
 * - LS1046A Reference Manual sec 8.7.4.2 (CC node match-key record format).
 * - LS1046A Reference Manual sec 8.7.4.3 (action template encoding).
 *
 * Provenance: mainline drivers/net/ethernet/freescale/fman/ has zero
 * classifier code; authored from the RM + the existing in-tree
 * fman_muram.c / fman_pcd.c register and allocator layouts only.  The ask20
 * fman_pcd_cc.c (PR14c series) is a structural cross-reference for the
 * MURAM dual-API pattern; no SDK code is copied.
 *
 * Locking: pcd->lock (via fman_pcd_get_lock()) serialises the per-port
 * registry mutation + MURAM budget accounting.  The fast path never enters
 * this layer — the CC walker reads the MURAM-resident tables directly.
 */

#include <linux/err.h>
#include <linux/errno.h>
#include <linux/etherdevice.h>     /* ether_addr_equal/_copy, T-M6-2 B1 */
#include <linux/export.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/seq_file.h>
#include <linux/types.h>

#include <linux/fsl/fman_pcd.h>
#include "fman.h"
#include "fman_muram.h"
#include "fman_port.h"
#include "fman_pcd_internal.h"

/*
 * Silicon constants (LS1046A RM 8.7.4.1 / 8.7.4.2 / 8.7.4.3).
 *
 * CC_GROUP_TABLE_SZ : the tree group table is a fixed 16-entry x 16-byte
 *                     record (256 B) regardless of populated fanout; unused
 *                     entries are zero = no-match.  gen_pool min_alloc_order
 *                     = 8 satisfies the 256-byte alignment naturally.
 * CC_AD_ENTRY_SIZE  : bytes per action descriptor.
 * CC_KEY_SIZE       : the fixed compared-key width.  Under the KGSE_CCBS
 *                     graft model the silicon compares the KeyGen-EXTRACTED
 *                     composite (the port scheme's EKFC bytes:
 *                     [SIP|DIP|SPI|SPORT|DPORT] = 16 bytes, see
 *                     cc_pack_key()); the per-key match record is key+mask =
 *                     2 * CC_KEY_SIZE bytes.  RM 8.7.4.2 caps extract.size at
 *                     1..56; 16 is comfortably within range.
 */
#define CC_GROUP_TABLE_SZ	256
#define CC_AD_ENTRY_SIZE	16
#define CC_KEY_SIZE		16
/* F-245 (0195): plain (non-dual-lane) IPv6 CC key width - the
 * 40-byte RM 5.12-valid row (PORT_ID|SRC6|DST6|NEXTHDR|ports|pad),
 * matched against the plain-EKFC 38-byte v6 composite (the pad 2
 * bytes are never compared). */
#define CC_KEY_SIZE_V6		40

/*
 * CONT_LOOKUP action descriptor (RM 8.7.4.1; SDK FillAdOfTypeContLookup,
 * sdk_fm_cc.c:348-373).  SDK-convergent layout (0115):
 *   word0 = CONT_LOOKUP | (sizeOfExtraction - 1) << 24 | AD-table offset
 *   word1 = numKeys << 24 | LCL_MASK | keys-match-table offset
 *   word2 = prsArrayOffset << 24 | offset << 16 | parseCode
 *   word3 = 4-byte global mask (0 = none; per-key local masks apply)
 *
 * For "compare the KeyGen-extracted composite" the SDK parse code is
 * CC_PC_GENERIC_IC_GMASK (0x2B) with the extraction offset folded to
 * Internal-Context byte 0x50 (sdk_fm_cc.c GetGenParseCode(): IC offset
 * 0x50 for CC_PRIVATE_INFO_IC_KEY_EXACT_MATCH, then "offset +=
 * prsArrayOffset; prsArrayOffset = 0" for GENERIC_IC codes, :4554-4560).
 */
#define CC_AD_CONT_LOOKUP	0x40000000u
#define CC_AD_W1_LCL_MASK	0x00800000u
#define CC_PC_GENERIC_IC_GMASK	0x2Bu
#define CC_IC_KG_KEY_OFFSET	0x50u

/*
 * Leaf (result) action-descriptor field layout - RM 8.7.4.3 Table 8-119.
 * Four big-endian 32-bit words; see cc_write_leaf_ad() for the
 * SDK-convergent encodings (0115).
 */
#define CC_AD_OFF_FQID		0x0
#define CC_AD_OFF_PLCR		0x4
#define CC_AD_OFF_NIA		0x8
#define CC_AD_OFF_RES		0xc

#define CC_AD_FQID_MASK			0x00ffffffu	/* FQIDs are 24-bit */

/*
 * RESULT AD constants (SDK FillAdOfTypeResult, sdk_fm_cc.c:2227-2343).
 * Every terminating AD must carry a real NIA.  0116: on LS1046A (FMANV3H,
 * errata A006675 + SW006 - SDK dpaa_integration_ext.h:264/271) the SDK
 * NEVER exits CC straight to BMI: GET_NIA_BMI_AC_ENQ_FRAME() resolves to
 * NIA_ENG_FM_CTL | NIA_FM_CTL_AC_NO_IPACC_PRE_BMI_ENQ_FRAME (0x00000028,
 * sdk fm_common.h:441/471-474), a controller ucode fixup that releases
 * per-frame task state before the BMI enqueue.  The pre-0116 direct
 * NIA_ENG_BMI|AC_ENQ_FRAME (0x00500002) leaked one FMan task per
 * CC-dispatched frame: task pool exhausted within ~10 frames, MAC RDRP
 * then ate every arriving frame (no FPM stall flag), port dead until
 * reboot - the M3-3b second-iteration wedge.  The 0x28 ucode requires
 * the FM_CTL ctrl-params page (FMBM_RGPR) - see
 * fman_pcd_port_ensure_params_page().  NO_OM_VSPE stays mandatory on
 * DPAA v1.1+.  DATA_FLOW in word0 means
 * "enqueue to the FQID the KeyGen scheme already computed" (the RSS
 * fall-through); CONTRL_FLOW (0) means "enqueue to the FQID in word0".
 */
#define CC_AD_RES_DATA_FLOW		0x80000000u	/* word0: KG-FQID fall-through */
#define CC_AD_RES_PLCR_DIS		0x20000000u	/* word0: no policer override  */
#define CC_AD_RES_NO_OM_VSPE		0x02000000u	/* nia: DPAA v1.1+ mandatory   */
#define CC_AD_RES_NADEN			0x20000000u	/* nia: walk HMTD first        */
#define CC_AD_RES_EXTENDED		0x80000000u	/* nia: extended (manip) mode  */
#define CC_NIA_FMCTL_PRE_BMI_ENQ 0x00000028u /* FM_CTL | AC 0x28 (see below) */

/**
 * struct fman_pcd_cc_tree - one port's static CC tree handle (private).
 * @node:          anchor on pcd->cc_trees (protected by pcd->lock)
 * @pcd:           owning PCD subsystem (MURAM-free back-pointer)
 * @port_id:       FMan port this tree serves (registry key)
 * @num_keys:      populated key count
 * @group_off:     MURAM offset of the 256-byte group table
 * @match_off:     MURAM offset of the (num_keys+1) * 2 * CC_KEY_SIZE
 *                 match+mask record table
 * @ad_off:        MURAM offset of the (num_keys+1) * CC_AD_ENTRY_SIZE AD table
 * @match_sz:      byte size of the match table (for free)
 * @ad_sz:         byte size of the AD table (for free)
 * @group:         CPU iomem pointer for the group table
 * @match:         CPU iomem pointer for the match table
 * @ad:            CPU iomem pointer for the AD table
 *
 * Public ABI forward-declares this in <linux/fsl/fman_pcd.h>.
 */
struct fman_pcd_cc_tree {
	struct list_head node;
	struct fman_pcd *pcd;
	u8 port_id;
	u16 num_keys;
	unsigned long group_off;
	unsigned long match_off;
	unsigned long ad_off;
	size_t match_sz;
	size_t ad_sz;
	void __iomem *group;
	void __iomem *match;
	void __iomem *ad;
	u8 key_size;	/* T-M6-8 VLAN-v6 V6-2: CC_KEY_SIZE (16) for a plain v4
			 * tree, CC_KEY_SIZE_DUAL (46) for a dual_lane tree --
			 * cc_write_group0() needs the REAL per-row width for
			 * the CONT_LOOKUP AD's KeyLength field, not just the
			 * global v4 constant.
			 */
};

/* Find an installed tree for @port_id.  Caller holds pcd->lock. */
static struct fman_pcd_cc_tree *cc_find_locked(struct fman_pcd *pcd, u8 port_id)
{
	struct list_head *head = fman_pcd_get_cc_list(pcd);
	struct fman_pcd_cc_tree *t;

	if (!head)
		return NULL;
	list_for_each_entry(t, head, node)
		if (t->port_id == port_id)
			return t;
	return NULL;
}

/*
 * Pack one normalised key into the CC_KEY_SIZE-byte composite the silicon
 * compares, plus its mask, written into the match record at row @idx.
 *
 * SILICON-TRUTH LAYOUT (F-190, 2026-08-31, supersedes F-161): under the
 * KGSE_CCBS graft model (board patch 0106) the CC walker compares the
 * KeyGen-EXTRACTED composite, i.e. the bytes the port's scheme emits per
 * its KGSE_EKFC — it does not re-extract from the frame itself.
 *
 * F-161's "board-confirmed EKFC=0x00180006" (SIP|DIP|SPORT|DPORT, no
 * PORT_ID, 12 bytes) was a single dmesg observation of scheme4 mid-cycle,
 * not the steady-state value. Three independent, later sources agree the
 * real composite is 14 bytes, PORT_ID-prefixed:
 *   1. The vendor's own kernel patch (ASK/patches/kernel/
 *      010-ask-fman-dpaa-ehash.patch), BuildSchemeRegs() in fm_kg.c:
 *      `knownTmp |= KG_SCH_KN_PORT_ID; p_SchemeRegs->kgse_ekfc = knownTmp;`
 *      — unconditional, for every scheme, not just the FE-VM/ehash one.
 *   2. F-183 (board patch 0167, fman_pcd_cc_test.c): the *cc_test* debug
 *      harness independently derived and silicon-verified the same 14-byte
 *      PORT_ID(1)|SIP(4)|DIP(4)|PROTO(1)|SPORT(2)|DPORT(2) window
 *      (EKFC 0x801C0006) — but the fix was applied only to the debug
 *      harness's own key builder, never ported to this production one.
 *   3. Live board captures (T-M6-8 VLAN throughput investigation,
 *      2026-08-31): scheme3/scheme4 repeatedly converged on
 *      ekfc=0x801c0006 after normal production engage cycles, matching
 *      (1)/(2), not F-161's 0x00180006.
 *
 * PORT_ID extracts as a constant 0x00 on this ucode/scheme setup (F-183's
 * "E25/E26-verified... PORT_ID=0x00 from the zeroed dv default"), so it is
 * an exact-match wildcard-free byte, not a per-port value to compute.
 *
 *   byte  0      PORT_ID (always 0x00 on this ucode)
 *   bytes 1..4   IPv4 src (network order)
 *   bytes 5..8   IPv4 dst (network order)
 *   byte  9      L4 protocol
 *   bytes 10..11 L4 src port (network order)
 *   bytes 12..13 L4 dst port (network order)
 *   bytes 14..15 unused, wildcard
 *
 * Consequences (documented limitations, not silent):
 *  - IPv6 keys cannot match a v4-shaped 16-byte composite;
 *    fman_pcd_cc_static_install() rejects them with -ENOTSUPP.
 *
 * The mask row mirrors the layout: 0xff for participating bytes, 0x00
 * for wildcard non-participating fields. Within a participating SRC_IP/
 * DST_IP field, msk[] is now copied verbatim from the caller's
 * src_ip_mask_be/dst_ip_mask_be (previously hardcoded to 0xff for all 4
 * bytes, silently discarding any prefix mask the public struct fman_cc_key
 * API already documented). The CC comparator ANDs both the extracted
 * composite and the stored key with this mask before comparing (RM
 * 8.7.4.2), so any per-byte pattern is valid - a real CIDR prefix like
 * 255.255.255.0 works, not just all-ones or all-zero.
 */
static void cc_pack_key(void __iomem *match, u16 idx,
			const struct fman_pcd_cc_hw_key *k)
{
	u8 key[CC_KEY_SIZE];
	u8 msk[CC_KEY_SIZE];
	u8 *row;

	memset(key, 0, sizeof(key));
	memset(msk, 0, sizeof(msk));

	/* byte 0: PORT_ID, always extracted as 0x00 on this ucode (F-183). */
	key[0] = 0x00;
	msk[0] = 0xff;

	if (k->present & FMAN_PCD_CC_HW_F_SRC_IP) {
		memcpy(&key[1], &k->src_ip_be, 4);
		memcpy(&msk[1], &k->src_ip_mask_be, 4);
	}
	if (k->present & FMAN_PCD_CC_HW_F_DST_IP) {
		memcpy(&key[5], &k->dst_ip_be, 4);
		memcpy(&msk[5], &k->dst_ip_mask_be, 4);
	}
	if (k->present & FMAN_PCD_CC_HW_F_PROTO) {
		key[9] = k->proto;
		msk[9] = 0xff;
	}
	if (k->present & FMAN_PCD_CC_HW_F_SRC_PORT) {
		key[10] = (u8)(k->src_port_be & 0xff);
		key[11] = (u8)(k->src_port_be >> 8);
		msk[10] = msk[11] = 0xff;
	}
	if (k->present & FMAN_PCD_CC_HW_F_DST_PORT) {
		key[12] = (u8)(k->dst_port_be & 0xff);
		key[13] = (u8)(k->dst_port_be >> 8);
		msk[12] = msk[13] = 0xff;
	}
	/* bytes 14..15: unused by this EKFC -- stay wildcard (mask 0). */

	/* Each match row is key followed by mask, 2 * CC_KEY_SIZE bytes. */
	row = (u8 __force *)match + (size_t)idx * 2 * CC_KEY_SIZE;
	memcpy_toio((void __iomem *)row, key, CC_KEY_SIZE);
	memcpy_toio((void __iomem *)(row + CC_KEY_SIZE), msk, CC_KEY_SIZE);
}

/*
 * F-245 (0195): plain IPv6 CC match-row packer - the 40-byte row
 * (PORT_ID|SRC6[16]|DST6[16]|NEXTHDR|SPORT|DPORT|pad[2]), mirroring
 * cc_pack_key()'s conventions. The port's KG scheme must remain the
 * plain EKFC (0x801c0006): for IPv6 frames the RM auto-extracts the
 * full 16-byte IPSRC1/IPDST1, producing the 38-byte composite that
 * compares against this row's first 38 bytes.
 */
static void cc_pack_key_v6(void __iomem *match, u16 idx,
			   const struct fman_pcd_cc_hw_key *k)
{
	u8 key[CC_KEY_SIZE_V6];
	u8 msk[CC_KEY_SIZE_V6];
	u8 *row;

	memset(key, 0, sizeof(key));
	memset(msk, 0, sizeof(msk));

	/* byte 0: PORT_ID, always extracted as 0x00 on this ucode (F-183). */
	key[0] = 0x00;
	msk[0] = 0xff;

	if (k->present & FMAN_PCD_CC_HW_F_SRC_IP) {
		memcpy(&key[1], k->src_ip6, 16);
		memset(&msk[1], 0xff, 16);
	}
	if (k->present & FMAN_PCD_CC_HW_F_DST_IP) {
		memcpy(&key[17], k->dst_ip6, 16);
		memset(&msk[17], 0xff, 16);
	}
	if (k->present & FMAN_PCD_CC_HW_F_PROTO) {
		key[33] = k->proto;
		msk[33] = 0xff;
	}
	if (k->present & FMAN_PCD_CC_HW_F_SRC_PORT) {
		key[34] = (u8)(k->src_port_be >> 8);
		key[35] = (u8)(k->src_port_be & 0xff);
		msk[34] = msk[35] = 0xff;
	}
	if (k->present & FMAN_PCD_CC_HW_F_DST_PORT) {
		key[36] = (u8)(k->dst_port_be >> 8);
		key[37] = (u8)(k->dst_port_be & 0xff);
		msk[36] = msk[37] = 0xff;
	}
	/* bytes 38..39: pad - never compared, stay wildcard (mask 0). */

	row = (u8 __force *)match + (size_t)idx * 2 * CC_KEY_SIZE_V6;
	memcpy_toio((void __iomem *)row, key, CC_KEY_SIZE_V6);
	memcpy_toio((void __iomem *)(row + CC_KEY_SIZE_V6), msk, CC_KEY_SIZE_V6);
}

/*
 * T-M6-8 VLAN-v6: dual-lane 46-byte CC key packer. Used by
 * fman_pcd_cc_static_install() when struct fman_pcd_cc_hw_spec.dual_lane is
 * set (V6-2); the port's KeyGen scheme must separately be armed via
 * fman_pcd_kg_port_attach_cc_dual() (fman_pcd_kg.c) or the extracted bytes
 * won't match what this packs.
 *
 * cc_pack_key() above is IPv4-only and CC_KEY_SIZE=16 has no room for a
 * 16-byte v6 address, let alone a src/dst pair. Rather than invent a new
 * layout, this mirrors ask.ko's ask_fe_build_key_dual() (ask_flow_offload.c)
 * byte-for-byte -- the SAME family-discriminated dual-lane key already
 * silicon-proven for the routed ehash path (F-224/F-225/F-226, zero
 * throughput regression at 46 bytes):
 *
 *   byte  0      FAMILY: 0x80 (v4) / 0x40 (v6) -- see ASK_FE_FAMILY_V4/_V6.
 *                Replaces cc_pack_key()'s byte-0 PORT_ID: port identity is
 *                already implicit in which per-port CC tree got installed
 *                (fman_cc_tree_install(fm, port_id, ...)), so PORT_ID was
 *                redundant key content to begin with -- safe to repurpose.
 *   bytes 1..4   IPv4 src (network order), v4 keys only; zero for v6.
 *   bytes 5..8   IPv4 dst (network order), v4 keys only; zero for v6.
 *   bytes 9..24  IPv6 src (16B), v6 keys only; zero for v4.
 *   bytes 25..40 IPv6 dst (16B), v6 keys only; zero for v4.
 *   byte  41     L4 proto.
 *   bytes 42..43 L4 src port (network order).
 *   bytes 44..45 L4 dst port (network order).
 *
 * Per-key family comes from dpaa_cc_key_to_hw()'s existing
 * FMAN_PCD_CC_HW_F_IPV6 present bit (already correctly set from
 * struct fman_cc_key.is_ipv6 -- that translation was already complete;
 * only this packer and its EKFC/GEC producer were missing).
 *
 * Only reached when the caller explicitly sets dual_lane; cc_pack_key()/
 * CC_KEY_SIZE above stay untouched and are what every existing (v4-only,
 * shipped) CC-tree consumer still uses, so that path remains byte-identical.
 */
#define CC_KEY_SIZE_DUAL	48U
#define CC_KEY_DUAL_FAMILY_V4	0x40U
#define CC_KEY_DUAL_FAMILY_V6	0x60U

static void cc_pack_key_dual(void __iomem *match, u16 idx,
			     const struct fman_pcd_cc_hw_key *k)
{
	u8 key[CC_KEY_SIZE_DUAL];
	u8 msk[CC_KEY_SIZE_DUAL];
	u8 *row;
	bool is_v6 = !!(k->present & FMAN_PCD_CC_HW_F_IPV6);

	memset(key, 0, sizeof(key));
	memset(msk, 0, sizeof(msk));

	key[0] = is_v6 ? CC_KEY_DUAL_FAMILY_V6 : CC_KEY_DUAL_FAMILY_V4;
	msk[0] = 0xff;

	if (is_v6) {
		/* Enforce zero in IPv4 lane [1..8] */
		memset(&msk[1], 0xff, 8);

		if (k->present & FMAN_PCD_CC_HW_F_SRC_IP) {
			memcpy(&key[9], k->src_ip6, 16);
			memset(&msk[9], 0xff, 16);
		}
		if (k->present & FMAN_PCD_CC_HW_F_DST_IP) {
			memcpy(&key[25], k->dst_ip6, 16);
			memset(&msk[25], 0xff, 16);
		}
	} else {
		if (k->present & FMAN_PCD_CC_HW_F_SRC_IP) {
			memcpy(&key[1], &k->src_ip_be, 4);
			msk[1] = msk[2] = msk[3] = msk[4] = 0xff;
		}
		if (k->present & FMAN_PCD_CC_HW_F_DST_IP) {
			memcpy(&key[5], &k->dst_ip_be, 4);
			msk[5] = msk[6] = msk[7] = msk[8] = 0xff;
		}
		/* Enforce zero in IPv6 lane [9..40] */
		memset(&msk[9], 0xff, 32);
	}

	if (k->present & FMAN_PCD_CC_HW_F_PROTO) {
		key[41] = k->proto;
		msk[41] = 0xff;
	}
	if (k->present & FMAN_PCD_CC_HW_F_SRC_PORT) {
		key[42] = (u8)(k->src_port_be & 0xff);
		key[43] = (u8)(k->src_port_be >> 8);
		msk[42] = msk[43] = 0xff;
	}
	if (k->present & FMAN_PCD_CC_HW_F_DST_PORT) {
		key[44] = (u8)(k->dst_port_be & 0xff);
		key[45] = (u8)(k->dst_port_be >> 8);
		msk[44] = msk[45] = 0xff;
	}

	row = (u8 __force *)match + (size_t)idx * 2 * CC_KEY_SIZE_DUAL;
	memcpy_toio((void __iomem *)row, key, CC_KEY_SIZE_DUAL);
	memcpy_toio((void __iomem *)(row + CC_KEY_SIZE_DUAL), msk, CC_KEY_SIZE_DUAL);
}

/*
 * T-M6-8 VLAN-v6 V6-2c: dual-lane key with a leading PORT_ID byte, for use
 * with fman_pcd_kg_port_attach_cc_dual_ekfc() (F-238) -- the isolating
 * experiment testing whether the CC-tree comparator needs a real nonzero
 * EKFC known field to see a GEC-sourced composite. With EKFC=0x80000000
 * (KG_SCH_KN_PORT_ID alone), "generic extracts APPEND after known EKFC
 * fields" (vendor source) means the silicon composite is the SAME
 * cc_pack_key_dual() content, just ONE BYTE WIDER: PORT_ID first (0x00,
 * deterministic on this ucode -- F-183/F-190, F-179 zeroes kgse_dv0/dv1),
 * then the identical 46-byte dual-lane layout shifted by +1.
 *
 * cc_pack_key_dual() itself is untouched by this -- this is a separate,
 * additive function so the already board-proven (register-writes-correct)
 * all-GEC path keeps working exactly as before regardless of this
 * experiment's outcome.
 */
#define CC_KEY_SIZE_DUAL_PID	(CC_KEY_SIZE_DUAL + 1)

static void cc_pack_key_dual_pid(void __iomem *match, u16 idx,
				 const struct fman_pcd_cc_hw_key *k)
{
	u8 key[CC_KEY_SIZE_DUAL_PID];
	u8 msk[CC_KEY_SIZE_DUAL_PID];
	u8 *row;
	bool is_v6 = !!(k->present & FMAN_PCD_CC_HW_F_IPV6);

	memset(key, 0, sizeof(key));
	memset(msk, 0, sizeof(msk));

	/* byte 0: PORT_ID, deterministically 0x00 on this ucode. */
	msk[0] = 0xff;

	key[1] = is_v6 ? CC_KEY_DUAL_FAMILY_V6 : CC_KEY_DUAL_FAMILY_V4;
	msk[1] = 0xff;

	if (is_v6) {
		if (k->present & FMAN_PCD_CC_HW_F_SRC_IP) {
			memcpy(&key[10], k->src_ip6, 16);
			memset(&msk[10], 0xff, 16);
		}
		if (k->present & FMAN_PCD_CC_HW_F_DST_IP) {
			memcpy(&key[26], k->dst_ip6, 16);
			memset(&msk[26], 0xff, 16);
		}
	} else {
		if (k->present & FMAN_PCD_CC_HW_F_SRC_IP) {
			memcpy(&key[2], &k->src_ip_be, 4);
			msk[2] = msk[3] = msk[4] = msk[5] = 0xff;
		}
		if (k->present & FMAN_PCD_CC_HW_F_DST_IP) {
			memcpy(&key[6], &k->dst_ip_be, 4);
			msk[6] = msk[7] = msk[8] = msk[9] = 0xff;
		}
	}

	if (k->present & FMAN_PCD_CC_HW_F_PROTO) {
		key[42] = k->proto;
		msk[42] = 0xff;
	}
	if (k->present & FMAN_PCD_CC_HW_F_SRC_PORT) {
		key[43] = (u8)(k->src_port_be & 0xff);
		key[44] = (u8)(k->src_port_be >> 8);
		msk[43] = msk[44] = 0xff;
	}
	if (k->present & FMAN_PCD_CC_HW_F_DST_PORT) {
		key[45] = (u8)(k->dst_port_be & 0xff);
		key[46] = (u8)(k->dst_port_be >> 8);
		msk[45] = msk[46] = 0xff;
	}

	row = (u8 __force *)match + (size_t)idx * 2 * CC_KEY_SIZE_DUAL_PID;
	memcpy_toio((void __iomem *)row, key, CC_KEY_SIZE_DUAL_PID);
	memcpy_toio((void __iomem *)(row + CC_KEY_SIZE_DUAL_PID), msk, CC_KEY_SIZE_DUAL_PID);
}

#define CC_KEY_SIZE_3TUPLE	10U

/*
 * T-M6-T3 3-tuple coarse-flow key: PORT_ID + SIP + DIP + PROTO, no ports.
 * Board-confirmed byte-exact against the vendor's own tuple3 KeyGen scheme
 * on .106 (EKFC 0x801c0000 = PORT_ID|IPSRC1|IPDST1|PTYPE1; live scheme 6
 * group-table row keysize field = 10, matching this layout with no
 * truncation or padding gap -- see the changelog entry for the exact
 * register readback). PORT_ID is byte 0, deterministically 0x00 on this
 * ucode (same finding as cc_pack_key_dual_pid() above). IPv4 only -- the
 * vendor scheme this mirrors has no IPv6 lane.
 *
 * MUST NOT be reached by any full 5-tuple flow: this key type exists only
 * for explicit kernel wildcard/coarse-flow semantics (no L4 ports
 * present), per plans/ASK2-MASTER-PLAN.md T-M6-T3. Truncating a real
 * 5-tuple key down to this width would silently merge distinct flows --
 * whatever caller eventually wires this in MUST gate on the kernel's own
 * wildcard intent, not on this function's field-presence checks (which
 * only decide which of the present fields get written, not whether coarse
 * matching was actually requested).
 *
 * __maybe_unused: not yet wired into fman_pcd_cc_static_install()'s
 * spec/hw dispatch or any KeyGen scheme-attach path -- this is the
 * packer primitive only (mirrors how cc_pack_key_dual() itself started
 * before 0185's dual_lane/dual_lane_pid dispatch wiring). Pinned by
 * tests/fman_pcd_cc_3tuple_key_test.c.
 */
static void __maybe_unused cc_pack_key_3tuple(void __iomem *match, u16 idx,
					      const struct fman_pcd_cc_hw_key *k)
{
	u8 key[CC_KEY_SIZE_3TUPLE];
	u8 msk[CC_KEY_SIZE_3TUPLE];
	u8 *row;

	memset(key, 0, sizeof(key));
	memset(msk, 0, sizeof(msk));

	/* byte 0: PORT_ID, deterministically 0x00 on this ucode. */
	msk[0] = 0xff;

	if (k->present & FMAN_PCD_CC_HW_F_SRC_IP) {
		memcpy(&key[1], &k->src_ip_be, 4);
		msk[1] = msk[2] = msk[3] = msk[4] = 0xff;
	}
	if (k->present & FMAN_PCD_CC_HW_F_DST_IP) {
		memcpy(&key[5], &k->dst_ip_be, 4);
		msk[5] = msk[6] = msk[7] = msk[8] = 0xff;
	}
	if (k->present & FMAN_PCD_CC_HW_F_PROTO) {
		key[9] = k->proto;
		msk[9] = 0xff;
	}

	row = (u8 __force *)match + (size_t)idx * 2 * CC_KEY_SIZE_3TUPLE;
	memcpy_toio((void __iomem *)row, key, CC_KEY_SIZE_3TUPLE);
	memcpy_toio((void __iomem *)(row + CC_KEY_SIZE_3TUPLE), msk, CC_KEY_SIZE_3TUPLE);
}

#define CC_KEY_SIZE_L2	15U

/*
 * T-M6-2 B1 bridge FDB match key: PORT_ID + DST_MAC + SRC_MAC + ETHERTYPE.
 * Board-confirmed byte-exact against the vendor's own L2/bridge KeyGen
 * scheme on .106 (scheme 11, EKFC 0xe4000000 = PORT_ID|MACDST|MACSRC|
 * ETYPE, by far the highest live-traffic scheme observed -- 1,225,734
 * packets): live group-table row (CCOBASE=0) keysize field = 15, matching
 * this layout exactly. PORT_ID is byte 0, deterministically 0x00 on this
 * ucode (same finding as cc_pack_key_dual_pid()/cc_pack_key_3tuple()
 * above). Field order (DA before SA before ETYPE) follows this project's
 * consistent "PORT_ID|DA|SA|ETYPE" documentation convention -- not
 * independently byte-order-verified beyond the aggregate keysize match,
 * since B1 is dormant (readback-only, no live install); re-derive before
 * B2 arms this on silicon if the order turns out to matter differently.
 *
 * Any DA/SA/ETYPE field left absent in @k->present leaves its key/mask
 * bytes zero (wildcard), per B1's stated gate: "KUnit vectors for
 * DA-only and PORT_ID|DA|SA|ETYPE keys."
 *
 * T-M6-2 B2: reachable from fman_pcd_cc_static_install() when the caller
 * sets struct fman_pcd_cc_hw_spec.bridge_l2 -- but nothing in-tree does
 * that yet outside the cc_test debugfs harness (fman_pcd_cc_test.c's
 * install_l2 command) and the KUnit tests below, so this is still not on
 * any live traffic path (no KeyGen scheme-attach caller exists). Pinned
 * by tests/fman_pcd_cc_l2_key_test.c.
 */
static void cc_pack_key_l2(u8 hw_port_id, void __iomem *match, u16 idx,
			  const struct fman_pcd_cc_hw_key *k)
{
	u8 key[CC_KEY_SIZE_L2];
	u8 msk[CC_KEY_SIZE_L2];
	u8 *row;

	memset(key, 0, sizeof(key));
	memset(msk, 0, sizeof(msk));

	/* byte 0: PORT_ID. Unlike every other CC key type in this file
	 * (cc_pack_key()/_v6()/_dual()/_3tuple(), all deterministically
	 * 0x00 on this ucode), the L2/bridge scheme extracts the REAL
	 * hardware port id here -- board-confirmed 2026-09-15 via the B2
	 * read-only oracle capture (probe3 mode 2, plan §8.1): a live
	 * frame's KeyGen-extracted composite showed byte 0 = 0x0d, eth1's
	 * real hw_port_id, not zero. DST_MAC/ETHERTYPE landed at their
	 * exact expected positions in the same capture (33:33:00:00:00:fb
	 * = the real ff02::fb multicast DST_MAC; 0x86dd = the real IPv6
	 * ethertype, byte order matching this packer's own convention),
	 * confirming the capture's byte alignment and, by construction,
	 * this finding. Writing a hardcoded 0x00 here (the original,
	 * untested B1 guess) would have produced a key that could never
	 * match live traffic on any port other than a hypothetical
	 * port-0 -- exactly the "byte-perfect against the wrong model"
	 * trap specs/cc-comparator-compare-window-hypothesis.md warns
	 * about.
	 */
	key[0] = hw_port_id;
	msk[0] = 0xff;

	if (k->present & FMAN_PCD_CC_HW_F_MAC_DST) {
		memcpy(&key[1], k->dst_mac, 6);
		memset(&msk[1], 0xff, 6);
	}
	if (k->present & FMAN_PCD_CC_HW_F_MAC_SRC) {
		memcpy(&key[7], k->src_mac, 6);
		memset(&msk[7], 0xff, 6);
	}
	if (k->present & FMAN_PCD_CC_HW_F_ETHERTYPE) {
		key[13] = (u8)(k->ethertype_be & 0xff);
		key[14] = (u8)(k->ethertype_be >> 8);
		msk[13] = msk[14] = 0xff;
	}

	row = (u8 __force *)match + (size_t)idx * 2 * CC_KEY_SIZE_L2;
	memcpy_toio((void __iomem *)row, key, CC_KEY_SIZE_L2);
	memcpy_toio((void __iomem *)(row + CC_KEY_SIZE_L2), msk, CC_KEY_SIZE_L2);
}

/*
 * T-M6-2 B1: host-side bridge FDB shadow builder. Adds/removes DA-match
 * leaves in a per-port `struct fman_pcd_cc_hw_spec` held entirely in host
 * memory -- no MURAM or hardware I/O, no scheme/tree install. Dormant
 * readback only, per B1's own gate ("host shadow -> fman_pcd_cc_hw_spec
 * with DA leaves + miss_fe_off ... no live install"); B3 is what actually
 * calls fman_pcd_cc_static_install() with a spec these functions built.
 *
 * @spec is the caller-owned per-port shadow (one per bridge-member port);
 * callers are responsible for its lifetime and for serialising concurrent
 * add/remove on the same spec (matches every other CC builder in this
 * file -- none of the packers or spec helpers take their own lock).
 *
 * A DA-only key (the common case: this project has not yet decided SA/
 * ETYPE filtering matters for bridge FDB matching -- see cc_pack_key_l2()
 * above and plan §8.1) sets only FMAN_PCD_CC_HW_F_MAC_DST. Callers that
 * additionally want SA/ETYPE discrimination pass them too; either shape
 * round-trips byte-exact through cc_pack_key_l2() once B2/B3 wire this in.
 */
int fman_pcd_cc_bridge_key_add(struct fman_pcd_cc_hw_spec *spec,
			       const u8 dst_mac[6], u32 target_fqid,
			       u32 miss_fe_off)
{
	struct fman_pcd_cc_hw_key *k;
	u16 i;

	if (!spec || !dst_mac)
		return -EINVAL;

	/* Idempotent update: a MAC already present just gets its target
	 * refreshed (FDB entry moved to a different egress port), matching
	 * this project's established idempotent-key convention elsewhere
	 * (e.g. ask_hw_offload_engage()'s per-port "already engaged" no-op). */
	for (i = 0; i < spec->num_keys; i++) {
		k = &spec->keys[i];
		if ((k->present & FMAN_PCD_CC_HW_F_MAC_DST) &&
		    ether_addr_equal(k->dst_mac, dst_mac)) {
			k->target_fqid = target_fqid;
			spec->miss_fe_off = miss_fe_off;
			return 0;
		}
	}

	if (spec->num_keys >= FMAN_PCD_CC_HW_MAX_KEYS)
		return -ENOSPC;

	k = &spec->keys[spec->num_keys];
	memset(k, 0, sizeof(*k));
	k->present = FMAN_PCD_CC_HW_F_MAC_DST;
	ether_addr_copy(k->dst_mac, dst_mac);
	k->target_fqid = target_fqid;
	spec->num_keys++;
	spec->miss_fe_off = miss_fe_off;
	return 0;
}
EXPORT_SYMBOL_GPL(fman_pcd_cc_bridge_key_add);

/*
 * Removes the DA-match leaf for @dst_mac from @spec, compacting the array
 * so @spec->keys[0 .. num_keys) stays contiguous (fman_pcd_cc_static_install()
 * and every other consumer of this spec iterate exactly that range). Leaves
 * @spec->miss_fe_off untouched -- it is a per-port property of the tree, not
 * of any one key, and stays valid as long as any key (bridge or otherwise)
 * remains.
 *
 * Returns 0 on removal, -ENOENT if @dst_mac was not present.
 */
int fman_pcd_cc_bridge_key_remove(struct fman_pcd_cc_hw_spec *spec,
				  const u8 dst_mac[6])
{
	u16 i;

	if (!spec || !dst_mac)
		return -EINVAL;

	for (i = 0; i < spec->num_keys; i++) {
		struct fman_pcd_cc_hw_key *k = &spec->keys[i];

		if (!(k->present & FMAN_PCD_CC_HW_F_MAC_DST) ||
		    !ether_addr_equal(k->dst_mac, dst_mac))
			continue;

		memmove(k, k + 1,
			(spec->num_keys - i - 1) * sizeof(*k));
		spec->num_keys--;
		memset(&spec->keys[spec->num_keys], 0, sizeof(*k));
		return 0;
	}

	return -ENOENT;
}
EXPORT_SYMBOL_GPL(fman_pcd_cc_bridge_key_remove);

/*
 * Encode one leaf (result) action descriptor at AD row @idx - SDK-convergent
 * RESULT AD (0115; SDK FillAdOfTypeResult, sdk_fm_cc.c:2227-2343).
 *
 * @fqid != 0 - hardware per-key FQ steering (SDK "DONE/ENQ_FRAME with
 * overrideFqid"):
 *   word0 = CONTRL_FLOW (0) | fqid     (enqueue to this exact FQ)
 *   word1 = hm ? hm >> 4 : 0           (HMTD MURAM offset, 16-byte units)
 *   word2 = NIA: FM_CTL|PRE_BMI_ENQ(0x28) | NO_OM_VSPE [| NADEN|EXTENDED
 *           when @hm]
 *   word3 = 0
 *
 * @fqid == 0 - RSS fall-through (SDK "DONE/ENQ_FRAME without override"):
 *   word0 = DATA_FLOW | PLCR_DIS       (use the KG-computed hash FQID)
 *   word1 = 0
 *   word2 = NIA: FM_CTL|PRE_BMI_ENQ(0x28) | NO_OM_VSPE
 *   word3 = 0
 * Used for both the miss row and "match but do not steer" keys; the frame
 * lands on the same hashed RX FQ the scheme would have picked anyway.
 * Replaces the pre-0115 soft-token w0 encoding, which silicon never walked
 * (the pre-0115 dispatch model never actually reached CC).  @qband is
 * retained for API stability but unused.
 *
 * An HM chain with @fqid == 0 cannot be honoured (the post-manip enqueue
 * needs an explicit target FQ); callers reject that combination upstream.
 */
static void cc_write_leaf_ad(void __iomem *ad, u16 idx, u32 fqid,
			     u16 qband, u32 hm)
{
	u32 __iomem *w = (u32 __iomem *)((u8 __force *)ad +
					 (size_t)idx * CC_AD_ENTRY_SIZE);
	u32 nia = CC_NIA_FMCTL_PRE_BMI_ENQ | CC_AD_RES_NO_OM_VSPE;

	if (fqid) {
		if (hm)
			nia |= CC_AD_RES_NADEN | CC_AD_RES_EXTENDED;
		iowrite32be(fqid & CC_AD_FQID_MASK, &w[0]);
		iowrite32be(hm ? (hm >> 4) : 0, &w[1]);
		iowrite32be(nia, &w[2]);
		iowrite32be(0, &w[3]);
	} else {
		iowrite32be(CC_AD_RES_DATA_FLOW | CC_AD_RES_PLCR_DIS, &w[0]);
		iowrite32be(0, &w[1]);
		iowrite32be(nia, &w[2]);
		iowrite32be(0, &w[3]);
	}
}

/*
 * Write the tree group-table[0] entry as a standard SDK CONT_LOOKUP AD
 * (0115; SDK NextStepAd() -> FillAdOfTypeContLookup(), sdk_fm_cc.c:348-373).
 * This is the first AD the CC walker fetches after the KeyGen dispatch
 * (root base = the port's FMBM_RCCB, entry index = KGSE_MODE CCOBASE = 0);
 * it names the node's AD table and keys-match table and tells the walker
 * WHAT to compare: the KeyGen-extracted composite deposited in the frame's
 * Internal Context at byte 0x50 (parse code GENERIC_IC_GMASK), with
 * per-key local masks (LCL_MASK).
 *
 * The pre-0115 bespoke layout (w0 = num_keys<<24|match_off, w1 = ad_off,
 * w2 = CONT_LOOKUP|keylen) was a root cause of the M3-3b FPM port-stall:
 * the walker dereferenced w0's type bits as garbage.
 */
static void cc_write_group0(struct fman_pcd_cc_tree *t)
{
	u32 __iomem *w = (u32 __iomem *)t->group;

	iowrite32be(CC_AD_CONT_LOOKUP | (((u32)t->key_size - 1) << 24) |
		    (t->ad_off & 0xFFFFFF), &w[0]);
	iowrite32be(((u32)t->num_keys << 24) | CC_AD_W1_LCL_MASK |
		    (t->match_off & 0xFFFFFF), &w[1]);
	iowrite32be((CC_IC_KG_KEY_OFFSET << 16) | CC_PC_GENERIC_IC_GMASK, &w[2]);
	iowrite32be(0, &w[3]);
}

/*
 * FM_CTL control-parameters page, SDK t_FmPcdCtrlParamsPage
 * (sdk fm_common.h:182-197; port-open programming fm_port.c:2813-2846).
 *
 * 0116: the FM_CTL PRE_BMI_ENQ_FRAME ucode (result-AD NIA AC 0x28, the
 * mandatory CC exit path on A006675/SW006 silicon) consumes a per-port
 * 256-byte MURAM page named by FMBM_RGPR: misc (+0x40) must carry
 * ALWAYS_ON, errorsDiscardMask (+0x44) must mirror FMBM_RFSDM|RFSEM so
 * the SW006 error-VSP fixup can discard errored frames.  Mainline never
 * allocates this page (FMBM_RGPR stays 0 = ucode would read MURAM offset
 * 0 garbage), so every CC attach must ensure it first.  Allocated once
 * per port and kept for the port's lifetime (SDK never frees it either);
 * idempotent via the port-side cached offset.
 */
#define CC_CTRL_PARAMS_PAGE_SZ	256

int fman_pcd_port_ensure_params_page(struct fman_pcd *pcd,
				     struct fman_port *port)
{
	struct muram_info *muram;
	void __iomem *page;
	unsigned long off;
	int err;

	if (!pcd || !port)
		return -EINVAL;

	if (fman_port_get_params_page(port))
		return 0;

	muram = fman_get_muram(fman_pcd_get_fman(pcd));
	if (!muram)
		return -ENXIO;

	off = fman_pcd_muram_alloc(pcd, CC_CTRL_PARAMS_PAGE_SZ);
	if (IS_ERR_VALUE(off))
		return (int)off;

	page = (void __iomem *)fman_muram_offset_to_vbase(muram, off);
	memset_io(page, 0, CC_CTRL_PARAMS_PAGE_SZ);

	err = fman_port_set_params_page(port, (u32)off, page);
	if (err)
		fman_pcd_muram_free(pcd, off, CC_CTRL_PARAMS_PAGE_SZ);
	return err;
}
EXPORT_SYMBOL_GPL(fman_pcd_port_ensure_params_page);

static void cc_tree_free(struct fman_pcd_cc_tree *t)
{
	struct fman_pcd *pcd = t->pcd;

	if (t->ad_off)
		fman_pcd_muram_free(pcd, t->ad_off, t->ad_sz);
	if (t->match_off)
		fman_pcd_muram_free(pcd, t->match_off, t->match_sz);
	if (t->group_off)
		fman_pcd_muram_free(pcd, t->group_off, CC_GROUP_TABLE_SZ);
	kfree(t);
}

int fman_pcd_cc_static_install(struct fman_pcd *pcd, u8 port_id,
			       const struct fman_pcd_cc_hw_spec *hw)
{
	struct fman_pcd_cc_tree *t, *old;
	struct muram_info *muram;
	struct mutex *lock;
	size_t match_sz, ad_sz;
	unsigned long off;
	u16 i, nrows;
	int err;

	if (!pcd || !hw)
		return -EINVAL;
	if (hw->num_keys > FMAN_PCD_CC_HW_MAX_KEYS)
		return -EINVAL;
	/*
	 * F-245 (0195): a plain (non-dual_lane) tree may now carry IPv6 keys
	 * via cc_pack_key_v6()'s 40-byte row (the RM auto-16B v6 extraction);
	 * the earlier -ENOTSUPP rejection is gone. A dual_lane tree still
	 * uses the 46-byte family-discriminated layout (V6-2).
	 */

	muram = fman_get_muram(fman_pcd_get_fman(pcd));
	if (!muram)
		return -ENXIO;
	lock = fman_pcd_get_lock(pcd);

	t = kzalloc(sizeof(*t), GFP_KERNEL);
	if (!t)
		return -ENOMEM;
	t->pcd = pcd;
	t->port_id = port_id;
	t->num_keys = hw->num_keys;
	{
		bool v6 = false;

		for (i = 0; i < hw->num_keys; i++)
			if (hw->keys[i].present & FMAN_PCD_CC_HW_F_IPV6)
				v6 = true;
		t->key_size = hw->bridge_l2 ? CC_KEY_SIZE_L2 :
			hw->dual_lane ?
			(hw->dual_lane_pid ? CC_KEY_SIZE_DUAL_PID : CC_KEY_SIZE_DUAL) :
			(v6 ? CC_KEY_SIZE_V6 : CC_KEY_SIZE);
	}
	INIT_LIST_HEAD(&t->node);

	/* (num_keys + 1) rows: trailing row is the miss slot (RM 8.7.4.2/3). */
	nrows = hw->num_keys + 1;
	match_sz = (size_t)nrows * 2 * t->key_size;
	ad_sz = (size_t)nrows * CC_AD_ENTRY_SIZE;
	t->match_sz = match_sz;
	t->ad_sz = ad_sz;

	off = fman_pcd_muram_alloc(pcd, CC_GROUP_TABLE_SZ);
	if (IS_ERR_VALUE(off)) {
		err = (int)off;
		goto err_free;
	}
	t->group_off = off;
	t->group = (void __iomem *)fman_muram_offset_to_vbase(muram, off);

	off = fman_pcd_muram_alloc(pcd, match_sz);
	if (IS_ERR_VALUE(off)) {
		err = (int)off;
		goto err_free;
	}
	t->match_off = off;
	t->match = (void __iomem *)fman_muram_offset_to_vbase(muram, off);

	off = fman_pcd_muram_alloc(pcd, ad_sz);
	if (IS_ERR_VALUE(off)) {
		err = (int)off;
		goto err_free;
	}
	t->ad_off = off;
	t->ad = (void __iomem *)fman_muram_offset_to_vbase(muram, off);

	/* Zero everything: unprogrammed rows are no-match / miss. */
	memset_io(t->group, 0, CC_GROUP_TABLE_SZ);
	memset_io(t->match, 0, match_sz);
	memset_io(t->ad, 0, ad_sz);

	/* Encode each key's match record + leaf result AD. */
	for (i = 0; i < hw->num_keys; i++) {
		if (hw->bridge_l2)
			cc_pack_key_l2(port_id, t->match, i, &hw->keys[i]);
		else if (hw->dual_lane && hw->dual_lane_pid)
			cc_pack_key_dual_pid(t->match, i, &hw->keys[i]);
		else if (hw->dual_lane)
			cc_pack_key_dual(t->match, i, &hw->keys[i]);
		else if (hw->keys[i].present & FMAN_PCD_CC_HW_F_IPV6)
			cc_pack_key_v6(t->match, i, &hw->keys[i]);
		else
			cc_pack_key(t->match, i, &hw->keys[i]);
		cc_write_leaf_ad(t->ad, i, hw->keys[i].target_fqid,
				 hw->keys[i].target_qband,
				 hw->keys[i].hm_handle);
	}
	/*
	 * Miss slot (last row): a non-zero miss_fqid steers all non-matching
	 * frames to that FQ; 0 leaves miss traffic on the existing RSS path.
	 */
	cc_write_leaf_ad(t->ad, hw->num_keys, hw->miss_fqid, hw->miss_qband, 0);

	/*
	 * T-M6-8 R4c unified dispatch: a non-zero miss_fe_off makes the CC
	 * tree a front-end for the production enhanced-external-hash path.
	 * Copy the four-word FE_ENTER AD into the trailing miss row BEFORE the
	 * tree is published/live. Post-attach AD writes require FMFP_EXTC sync
	 * and have watchdog-reset the board (F-182 / RM 5.12.14.1).
	 */
	if (hw->miss_fe_off) {
		void __iomem *fe;
		void __iomem *miss_ad;
		u16 w;

		fe = (void __iomem *)fman_muram_offset_to_vbase(muram,
							      hw->miss_fe_off);
		miss_ad = (void __iomem *)((u8 __iomem *)t->ad +
						 (size_t)hw->num_keys * CC_AD_ENTRY_SIZE);
		for (w = 0; w < 4; w++)
			iowrite32be(ioread32be((u32 __iomem *)
					 ((u8 __iomem *)fe + 4 * w)),
				    (u32 __iomem *)((u8 __iomem *)miss_ad + 4 * w));
	}

	/* Point the walker at the tables via the group-table[0] CONT_LOOKUP. */
	cc_write_group0(t);

	/* Publish: replace any existing tree for this port (commit rebuild).
	 * The old tree's MURAM free (cc_tree_free -> fman_pcd_muram_free) takes
	 * pcd->lock internally, so freeing under the held lock self-deadlocks
	 * every rebuild that replaces a tree (observed 2026-08-28: the
	 * nf_ft_offload_add worker hung in fman_pcd_muram_free; only the first
	 * tree was ever published, so VLAN CC keys never matched).  Mirror
	 * fman_pcd_cc_static_destroy(): detach under the lock, free after
	 * releasing it.
	 */
	mutex_lock(lock);
	old = cc_find_locked(pcd, port_id);
	if (old)
		list_del(&old->node);
	list_add_tail(&t->node, fman_pcd_get_cc_list(pcd));
	mutex_unlock(lock);

	if (old)
		cc_tree_free(old);

	return 0;

err_free:
	cc_tree_free(t);
	return err;
}
EXPORT_SYMBOL_GPL(fman_pcd_cc_static_install);

void fman_pcd_cc_static_destroy(struct fman_pcd *pcd, u8 port_id)
{
	struct fman_pcd_cc_tree *t;
	struct mutex *lock;

	if (!pcd)
		return;
	lock = fman_pcd_get_lock(pcd);

	mutex_lock(lock);
	t = cc_find_locked(pcd, port_id);
	if (t)
		list_del(&t->node);
	mutex_unlock(lock);

	if (t)
		cc_tree_free(t);
}
EXPORT_SYMBOL_GPL(fman_pcd_cc_static_destroy);

/*
 * fman_pcd_cc_tree_group_table_off() - MURAM byte offset of a tree's root
 * group table.  KeyGen grafting writes this offset into KGSE_CCBS; a
 * non-zero CCBS is what dispatches frames through the CC engine on FMan v3
 * (HW-proven).  Intra-module helper for fman_pcd_kg.c - not exported.
 */
u32 fman_pcd_cc_tree_group_table_off(const struct fman_pcd_cc_tree *t)
{
	return t ? (u32)t->group_off : 0;
}

/*
 * fman_pcd_cc_seq_dump() - one summary line per installed CC tree.
 * Debug helper for the cc_test debugfs node (fman_pcd_cc_test.c); keeps
 * struct fman_pcd_cc_tree private to this TU.  Intra-module, not exported.
 */
void fman_pcd_cc_seq_dump(struct fman_pcd *pcd, struct seq_file *m)
{
	struct fman_pcd_cc_tree *t;
	struct list_head *head;

	head = fman_pcd_get_cc_list(pcd);
	if (!head)
		return;

	mutex_lock(fman_pcd_get_lock(pcd));
	if (list_empty(head)) {
		seq_puts(m, "(no CC trees installed)\n");
	} else {
		struct muram_info *muram = fman_get_muram(fman_pcd_get_fman(pcd));

		list_for_each_entry(t, head, node) {
			seq_printf(m,
				   "port 0x%02x: %u keys, group=0x%lx match=0x%lx ad=0x%lx\n",
				   t->port_id, t->num_keys, t->group_off,
				   t->match_off, t->ad_off);
			/* F-159: raw match-table ground truth -- (num_keys) rows of
			 * key(16B)+mask(16B)=32B, so the actual written bytes can be
			 * checked against the cc_pack_key() composite directly,
			 * instead of trusting the packer blindly (same philosophy as
			 * F-158's fe_scaffold dump for the FE-VM/ehash path). */
			if (muram && t->match_off) {
				void __iomem *mt = (void __iomem *)
					fman_muram_offset_to_vbase(muram, t->match_off);
				/* F-251(cc-seq-dump-ad-table): was hardcoded * 32 (assumes the default 16B
				 * key+mask pair); a bridge_l2 tree's real row is 2*15=30B,
				 * dual_lane's is 2*46=92B, etc. -- use the tree's own
				 * key_size, same fix class as cc_write_group0()'s own
				 * comment already flags. */
				unsigned int i, len = (unsigned int)t->num_keys * 2 * t->key_size;

				seq_puts(m, "  match table (row = 16B key + 16B mask):");
				for (i = 0; i < len; i++) {
					if (i % 16 == 0)
						seq_printf(m, "\n    %04x:", i);
					seq_printf(m, " %02x",
						   ioread8((u8 __iomem *)mt + i));
				}
				seq_puts(m, "\n");
			}
			/* F-251(cc-seq-dump-ad-table): AD table -- the missing oracle for §8.2b.
			 * (num_keys+1) rows (the trailing row is the miss AD),
			 * CC_AD_ENTRY_SIZE=16B each: word0|word1|word2|word3 in
			 * that byte order, matching cc_write_leaf_ad()'s own
			 * iowrite32be() layout -- fqid (or RES_DATA_FLOW for a
			 * soft fall-through), hm>>4 (0 if no HMTD), the NIA word
			 * (CC_NIA_FMCTL_PRE_BMI_ENQ, optionally |NADEN|EXTENDED),
			 * 0. Lets a live install be checked against what the
			 * software believes it wrote, not just trusted. */
			if (muram && t->ad_off) {
				void __iomem *adt = (void __iomem *)
					fman_muram_offset_to_vbase(muram, t->ad_off);
				unsigned int j, ad_len = ((unsigned int)t->num_keys + 1) *
					CC_AD_ENTRY_SIZE;

				seq_puts(m, "  AD table (row = 16B: w0 w1 w2 w3):");
				for (j = 0; j < ad_len; j++) {
					if (j % 16 == 0)
						seq_printf(m, "\n    %04x:", j);
					seq_printf(m, " %02x",
						   ioread8((u8 __iomem *)adt + j));
				}
				seq_puts(m, "\n");
			}
		}
	}
	mutex_unlock(fman_pcd_get_lock(pcd));
}

/*
 * fman_pcd_cc_static_get_base() - fetch the MURAM byte offset of a port's
 * installed static CC tree root (its group table).
 *
 * The returned value is the RAW MURAM byte offset (NO >>4 shift) suitable
 * for writing straight into the BMI RX port FMBM_RCCB register via
 * fman_port_set_cc_base() (board patch 0105). That port-bind is the
 * productive consumer that points the silicon datapath at the tree this
 * module installed in MURAM.
 *
 * Returns 0 and stores the offset in *cc_muram_off on success, -EINVAL on
 * bad arguments, or -ENODEV if no CC tree is installed for @port_id.
 */
int fman_pcd_cc_static_get_base(struct fman_pcd *pcd, u8 port_id,
				u32 *cc_muram_off)
{
	struct fman_pcd_cc_tree *t;
	struct mutex *lock;
	int err = 0;

	if (!pcd || !cc_muram_off)
		return -EINVAL;
	lock = fman_pcd_get_lock(pcd);

	mutex_lock(lock);
	t = cc_find_locked(pcd, port_id);
	if (t)
		*cc_muram_off = (u32)t->group_off;
	else
		err = -ENODEV;
	mutex_unlock(lock);

	return err;
}
EXPORT_SYMBOL_GPL(fman_pcd_cc_static_get_base);

#if IS_ENABLED(CONFIG_FSL_FMAN_PCD_KUNIT_TEST)
#include "tests/fman_pcd_cc_dual_key_test.c"
#include "tests/fman_pcd_cc_3tuple_key_test.c"
#include "tests/fman_pcd_cc_l2_key_test.c"
#include "tests/fman_pcd_cc_bridge_shadow_test.c"
#endif /* CONFIG_FSL_FMAN_PCD_KUNIT_TEST */
