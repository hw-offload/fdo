// SPDX-License-Identifier: GPL-2.0
/*
 * FMan PCD Header Manipulation (HM) - ordered-op-list silicon programming.
 *
 * dpaa1 forward-port (PR4 of the PCD series closing M3-3c).  Re-anchors the
 * tested ask20 HMCT/HMTD MURAM-encoding path (ask20 branch patches 0014
 * body-1 + 0015 body-2) onto the 0092 PCD subsystem base, adapted to the
 * dpaa1 HM op set declared by board patch 0090a:
 *
 *   enum fman_hm_op_type { VLAN_STRIP, VLAN_INSERT, MPLS_PUSH, MPLS_POP }
 *
 * The dpaa-side entry points (fman_hm_node_install / fman_hm_node_destroy in
 * dpaa_fman_caps.c, fsl_dpa.ko) gate on FMAN_CAP_HM_NODES, translate their
 * module-private host-endian struct fman_hm_spec into the neutral,
 * already-big-endian-ready struct fman_pcd_hm_hw_spec declared in
 * <linux/fsl/fman_pcd.h>, and delegate to the two EXPORT_SYMBOL_GPL entry
 * points below (which live here in fsl_dpaa_fman.ko alongside the MURAM
 * allocator, so the silicon internals never cross the module boundary -
 * identical bridge idiom to fman_pcd_cc.c / fman_pcd_kg.c).
 *
 * Authoritative reference
 * -----------------------
 * - LS1046A Reference Manual sec 8.7.5    (Header modification table).
 * - LS1046A Reference Manual sec 8.7.5.4  (Auto checksum recompute).
 * - LS1046A Reference Manual sec 8.7.4.3  (AD opcode-extension layout, used
 *   by the CC MANIPULATE arm that carries the HMTD MURAM offset returned
 *   from here as the CC action's hm_handle).
 *
 * Provenance
 * ----------
 * Mainline drivers/net/ethernet/freescale/fman/ has zero manip code; the
 * HMTD/HMCT layouts and command-word encodings below are authored from the
 * RM, cross-referenced against the legacy NXP SDK fm_manip.{h,c} (read-only
 * silicon-fact reference, no code copied).  The generic-insert/remove
 * opcode path is the durable in-tree primitive chosen per operator decision
 * 2026-05-29 (spec sec 6 item 6): the L2/VLAN/MPLS rewrites use a real FMan
 * HMCT GENERIC_INSRT / GENERIC_RMV command, NOT the ask20 0058/0065 HMD
 * graft shortcut.
 */

#include <linux/err.h>
#include <linux/errno.h>
#include <linux/export.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/types.h>

#include <linux/fsl/fman_pcd.h>
#include "fman.h"
#include "fman_muram.h"
#include "fman_pcd_internal.h"

/* ------------------------------------------------------------------ */
/* HMTD (Header Manipulation Table Descriptor) layout - RM 8.7.5 p.2  */
/* ------------------------------------------------------------------ */

/*
 * The HMTD is a 16-byte MURAM-resident record consumed by the FMan
 * header-manip engine.  Field offsets within the descriptor (all
 * big-endian relative to the host):
 *
 *   0x0  u16 cfg          - HMTD configuration flags
 *   0x4  u32 hmcdBasePtr  - HMCT base pointer (MURAM byte offset)
 *   0xb  u8  opCode       - HMAN_OC family selector
 *
 * Cross-ref SDK fm_manip.h::t_Hmtd (packed struct).
 */
#define FMAN_PCD_HMTD_SIZE	16
#define FMAN_PCD_HMTD_OFF_CFG	0x0
#define FMAN_PCD_HMTD_OFF_HMCD_BASE	0x4
#define FMAN_PCD_HMTD_OFF_OPCODE	0xb

/*
 * HMTD cfg-word bits (RM 8.7.5 + cross-ref SDK fm_manip.h::HMTD_CFG_*):
 *   TYPE     - 0x4000, marks this descriptor as a header-manip
 *   EXT_HMCT - 0x0080, HMCT lives outside the descriptor (always true
 *              for our layout)
 */
#define FMAN_PCD_HMTD_CFG_TYPE	0x4000
#define FMAN_PCD_HMTD_CFG_EXT_HMCT	0x0080

/*
 * HMAN_OC opcode family selectors (RM 8.7.5 + cross-ref SDK fm_manip.h
 * HMAN_OC_IP_MANIP=0x34 / HMAN_OC=0x35).  The dpaa1 HM op set
 * (VLAN/MPLS push/pop) is L2/L3-shim-only and never touches IP header
 * fields, so every node uses the generic HMAN_OC family.
 */
#define FMAN_PCD_HMAN_OC	0x35

/* ------------------------------------------------------------------ */
/* HMCT (Header Manipulation Command Table) layout - RM 8.7.5 p.4     */
/* ------------------------------------------------------------------ */

/*
 * HMCT is a sequence of 4-byte big-endian command words optionally
 * followed by inline payload (also 4-byte aligned).  Each command word
 * is encoded as:
 *
 *   bits[31:24]  opcode (HMCD_OP_*; cross-ref SDK fm_manip.h)
 *   bits[23:0]   per-opcode operand bits
 *
 * The last command word OR's in HMCD_LAST=0x00800000 to terminate the
 * list (silicon stops walking at the first word with that bit set).
 *
 * Sizing: worst case is FMAN_HM_MAX_OPS (8) ops, each a GENERIC_INSRT
 * command word + 4-byte inline payload = 8 bytes per op = 64 bytes.
 * Rounded up to 128 for slack.  gen_pool min_alloc_order=8 inside
 * fman_muram_alloc() guarantees natural 256-byte alignment, stricter
 * than every RM requirement.
 */
#define FMAN_PCD_HMCT_SIZE	128

#define FMAN_PCD_HMCD_LAST	0x00800000u
#define FMAN_PCD_HMCD_OC_SHIFT	24

/* Generic insert/remove opcodes (RM 8.7.5 generic op encoding +
 * cross-ref SDK fm_manip.h HMCD_OPCODE_GENERIC_INSRT=0x02 /
 * _GENERIC_RMV=0x01).  These are the durable in-tree primitives used by
 * the VLAN and MPLS push/pop encoders.
 */
#define FMAN_PCD_HMCD_OP_GENERIC_INSRT	0x02u
#define FMAN_PCD_HMCD_OP_GENERIC_RMV	0x01u

/* Generic INSRT/RMV operand layout: bits[7:0]=offset, bits[15:8]=size.
 * Cross-ref SDK fm_manip.h HMCD_{INSRT,RMV}_{OFFSET,SIZE}_SHIFT.
 */
#define FMAN_PCD_HMCD_INSRT_OFFSET_SHIFT	0
#define FMAN_PCD_HMCD_INSRT_SIZE_SHIFT	8
#define FMAN_PCD_HMCD_RMV_OFFSET_SHIFT	0
#define FMAN_PCD_HMCD_RMV_SIZE_SHIFT	8

#define FMAN_PCD_HMCD_IPV4_UPDATE_DSCP	0x00000004u
#define FMAN_PCD_HMCD_IPV4_DSCP_SHIFT	26
#define FMAN_PCD_IPV4_DSCP_MAX		63u
#define FMAN_PCD_MANIP_CHAIN_MAX_MANIPS	4
#define FMAN_PCD_HMCT_CHAIN_SIZE		256u
#define FMAN_PCD_HMAN_OC_IP_MANIP		0x34
/*
 * Frame-relative byte offsets where the VLAN / MPLS shim is
 * inserted/removed.  A VLAN tag sits right after the 12-byte Ethernet
 * dst+src MAC pair, before the EtherType.  An MPLS label sits after the
 * EtherType (the MANIP node is used on MPLS-over-Ethernet frames whose
 * EtherType is 0x8847/0x8848, so the label stack begins at offset 14).
 * RM 8.7.5 + cross-ref SDK fm_manip.c BuildHmct e_FM_PCD_MANIP_*_GENERIC.
 */
#define FMAN_PCD_VLAN_TAG_OFFSET	12u
#define FMAN_PCD_VLAN_TAG_SIZE	4u
#define FMAN_PCD_MPLS_LABEL_OFFSET	14u
#define FMAN_PCD_MPLS_LABEL_SIZE	4u

/* VLAN TCI field packing (host-side helpers; the assembled 32-bit
 * command payload is written big-endian by iowrite32be).
 */
#define FMAN_PCD_VLAN_PCP_SHIFT	13
#define FMAN_PCD_VLAN_VID_MASK	0x0fffu

/* MPLS label-entry field packing per RFC 3032 (label[31:12], tc[11:9],
 * s[8], ttl[7:0]).
 */
#define FMAN_PCD_MPLS_LABEL_SHIFT	12
#define FMAN_PCD_MPLS_TC_SHIFT	9
#define FMAN_PCD_MPLS_S_SHIFT	8
#define FMAN_PCD_MPLS_LABEL_MASK	0x000fffffu

/* L3-forward op encodings.  Cross-ref NXP SDK fm_manip.h:
 * HMCD_OPCODE_IPV4_UPDATE = 0x0c, HMCD_IP_L4_CS_CALC = 0x00040000,
 * HMCD_IPV4_UPDATE_TTL = 0x01.  The IPv4 field-update is one more command
 * word in the generic HMAN_OC (0x35) chain (SDK BuildHmct IPv4
 * field-update), NOT a separate IP-manip HMTD opcode.
 */
#define FMAN_PCD_HMCD_OP_IPV4_UPDATE	0x0cu
#define FMAN_PCD_HMCD_IP_L4_CS_CALC	0x00040000u
#define FMAN_PCD_HMCD_IPV4_UPDATE_TTL	0x00000001u

/* IPv6 counterpart: HMCD_OPCODE_IPV6_UPDATE = 0x10, HMCD_IPV6_UPDATE_HL =
 * 0x01.  IPv6 has no header checksum and Hop Limit is not part of the L4
 * pseudo-header, so there is no checksum-recompute flag to set.
 */
#define FMAN_PCD_HMCD_OP_IPV6_UPDATE	0x10u
#define FMAN_PCD_HMCD_IPV6_UPDATE_HL	0x00000001u

/* A whole-frame egress L2 (Ethernet) header is inserted at / removed from
 * frame offset 0; ETH_HLEN (14) bytes for the remove.
 */
#define FMAN_PCD_L2_HDR_OFFSET	0u
#define FMAN_PCD_ETH_HDR_SIZE	14u

/**
 * struct fman_pcd_hm_node - one MURAM-resident header-manip template.
 * @node:     anchor on pcd->manip_list (protected by pcd->lock)
 * @pcd:      owning PCD subsystem; back-pointer for MURAM free
 * @port_id:  the FMan port this node was installed for (bookkeeping)
 * @hmtd_off: MURAM byte offset of the 16-byte HMTD record (the value
 *            returned to the caller as the opaque handle, and carried
 *            by a CC action's hm_handle per spec sec 5.4)
 * @hmtd:     CPU-visible iomem pointer to the HMTD
 * @hmct_off: MURAM byte offset of the HMCT command-table region
 * @hmct:     CPU-visible iomem pointer to the HMCT
 * @hmct_sz:  bytes allocated for @hmct
 * @lock:     per-node spinlock guarding the encoder writes
 *
 * Definition is private to this translation unit.
 */
struct fman_pcd_hm_node {
	struct list_head	node;
	struct fman_pcd	*pcd;
	u8			port_id;
	char			label[32];
	unsigned long		hmtd_off;
	void __iomem		*hmtd;
	unsigned long		hmct_off;
	void __iomem		*hmct;
	size_t			hmct_sz;
	size_t			hmct_used;
	spinlock_t		lock;
};

/* ------------------------------------------------------------------ */
/* Per-op HMCT encoders - RM 8.7.5                                     */
/* ------------------------------------------------------------------ */

/*
 * Each encoder writes its command word(s) and optional inline payload
 * starting at @cur, and returns the iomem address just past the bytes
 * it wrote (so the dispatch loop can chain ops), writing the iomem
 * address of the FIRST 32-bit word of the LAST command it emitted into
 * *last_cmd (so the caller can OR HMCD_LAST into it once after all ops
 * are emitted - matches SDK fm_manip.c BuildHmct() lines 1074-1076).
 */

static void __iomem *
hm_encode_vlan_insert(const struct fman_pcd_hm_hw_op *op,
		      void __iomem *cur, void __iomem **last_cmd)
{
	u32 cmd;
	u32 payload;

	/* Generic insert at L2 offset 12 (after the 12-byte src+dst MAC
	 * pair, before the EtherType), size 4 bytes carrying inline
	 * TPID(2)+TCI(2).  RM 8.7.5 generic INSRT + cross-ref SDK
	 * fm_manip.c BuildHmct e_FM_PCD_MANIP_INSRT_GENERIC (line 532).
	 */
	cmd  = (u32)FMAN_PCD_HMCD_OP_GENERIC_INSRT << FMAN_PCD_HMCD_OC_SHIFT;
	cmd |= (u32)FMAN_PCD_VLAN_TAG_OFFSET << FMAN_PCD_HMCD_INSRT_OFFSET_SHIFT;
	cmd |= (u32)FMAN_PCD_VLAN_TAG_SIZE << FMAN_PCD_HMCD_INSRT_SIZE_SHIFT;

	iowrite32be(cmd, cur);
	*last_cmd = cur;
	cur += 4;

	/* Inline payload: TPID in high 16 bits, then the TCI (PCP[15:13]
	 * | VID[11:0]) in the low 16 bits.  The neutral hw-op fields are
	 * already FMan big-endian-ready host values; iowrite32be does the
	 * host->BE swap on the assembled word.
	 */
	payload  = (u32)op->vlan_insert.tpid_be << 16;
	payload |= ((u32)(op->vlan_insert.pcp & 0x7) << FMAN_PCD_VLAN_PCP_SHIFT);
	payload |= (u32)(op->vlan_insert.vid & FMAN_PCD_VLAN_VID_MASK);
	iowrite32be(payload, cur);
	cur += 4;

	return cur;
}

static void __iomem *
hm_encode_vlan_strip(void __iomem *cur, void __iomem **last_cmd)
{
	u32 cmd;

	/* Generic remove at L2 offset 12, size 4 bytes (drop one VLAN
	 * tag).  Cross-ref SDK fm_manip.c BuildHmct
	 * e_FM_PCD_MANIP_RMV_GENERIC (line 442).
	 */
	cmd  = (u32)FMAN_PCD_HMCD_OP_GENERIC_RMV << FMAN_PCD_HMCD_OC_SHIFT;
	cmd |= (u32)FMAN_PCD_VLAN_TAG_OFFSET << FMAN_PCD_HMCD_RMV_OFFSET_SHIFT;
	cmd |= (u32)FMAN_PCD_VLAN_TAG_SIZE << FMAN_PCD_HMCD_RMV_SIZE_SHIFT;

	iowrite32be(cmd, cur);
	*last_cmd = cur;
	cur += 4;

	return cur;
}

static void __iomem *
hm_encode_mpls_push(const struct fman_pcd_hm_hw_op *op,
		    void __iomem *cur, void __iomem **last_cmd)
{
	u32 cmd;
	u32 label_entry;

	/* Generic insert at offset 14 (after the EtherType), size 4 bytes
	 * carrying the inline 32-bit MPLS label entry.  RM 8.7.5 generic
	 * INSRT + RFC 3032 label-entry layout.
	 */
	cmd  = (u32)FMAN_PCD_HMCD_OP_GENERIC_INSRT << FMAN_PCD_HMCD_OC_SHIFT;
	cmd |= (u32)FMAN_PCD_MPLS_LABEL_OFFSET << FMAN_PCD_HMCD_INSRT_OFFSET_SHIFT;
	cmd |= (u32)FMAN_PCD_MPLS_LABEL_SIZE << FMAN_PCD_HMCD_INSRT_SIZE_SHIFT;

	iowrite32be(cmd, cur);
	*last_cmd = cur;
	cur += 4;

	/* MPLS label entry (RFC 3032): label[31:12] | tc[11:9] | s[8] |
	 * ttl[7:0].  Assembled in host order, written big-endian.
	 */
	label_entry  = (op->mpls_push.label & FMAN_PCD_MPLS_LABEL_MASK)
		<< FMAN_PCD_MPLS_LABEL_SHIFT;
	label_entry |= ((u32)(op->mpls_push.tc & 0x7) << FMAN_PCD_MPLS_TC_SHIFT);
	label_entry |= ((u32)(op->mpls_push.s & 0x1) << FMAN_PCD_MPLS_S_SHIFT);
	label_entry |= (u32)op->mpls_push.ttl;
	iowrite32be(label_entry, cur);
	cur += 4;

	return cur;
}

static void __iomem *
hm_encode_mpls_pop(void __iomem *cur, void __iomem **last_cmd)
{
	u32 cmd;

	/* Generic remove at offset 14, size 4 bytes (pop one label). */
	cmd  = (u32)FMAN_PCD_HMCD_OP_GENERIC_RMV << FMAN_PCD_HMCD_OC_SHIFT;
	cmd |= (u32)FMAN_PCD_MPLS_LABEL_OFFSET << FMAN_PCD_HMCD_RMV_OFFSET_SHIFT;
	cmd |= (u32)FMAN_PCD_MPLS_LABEL_SIZE << FMAN_PCD_HMCD_RMV_SIZE_SHIFT;

	iowrite32be(cmd, cur);
	*last_cmd = cur;
	cur += 4;

	return cur;
}

static void __iomem *
hm_encode_rmv_ethernet(void __iomem *cur, void __iomem **last_cmd)
{
	u32 cmd;

	/* Generic remove at frame offset 0, ETH_HLEN (14) bytes: strip the
	 * inbound L2 header before the egress L2 is inserted.  SDK fm_manip.c
	 * BuildHmct e_FM_PCD_MANIP_RMV_GENERIC.
	 */
	cmd  = (u32)FMAN_PCD_HMCD_OP_GENERIC_RMV << FMAN_PCD_HMCD_OC_SHIFT;
	cmd |= (u32)FMAN_PCD_L2_HDR_OFFSET << FMAN_PCD_HMCD_RMV_OFFSET_SHIFT;
	cmd |= (u32)FMAN_PCD_ETH_HDR_SIZE << FMAN_PCD_HMCD_RMV_SIZE_SHIFT;

	iowrite32be(cmd, cur);
	*last_cmd = cur;
	cur += 4;

	return cur;
}

static void __iomem *
hm_encode_insrt_generic(const struct fman_pcd_hm_hw_op *op,
			void __iomem *cur, void __iomem **last_cmd)
{
	u32 cmd;
	u32 word;
	u8  size = op->insrt_generic.size;
	u8  i;

	/* Generic insert at frame offset 0 of @size bytes (the new egress L2
	 * header) carried as inline payload.  SDK fm_manip.c BuildHmct
	 * e_FM_PCD_MANIP_INSRT_GENERIC + inline-payload copy.
	 */
	cmd  = (u32)FMAN_PCD_HMCD_OP_GENERIC_INSRT << FMAN_PCD_HMCD_OC_SHIFT;
	cmd |= (u32)FMAN_PCD_L2_HDR_OFFSET << FMAN_PCD_HMCD_INSRT_OFFSET_SHIFT;
	cmd |= (u32)size << FMAN_PCD_HMCD_INSRT_SIZE_SHIFT;

	iowrite32be(cmd, cur);
	*last_cmd = cur;
	cur += 4;

	/* Inline payload: @size header bytes rounded up to a 4-byte boundary,
	 * assembled big-endian (byte 0 in bits[31:24]).
	 */
	for (i = 0; i < size; i += 4) {
		word = (u32)op->insrt_generic.hdr[i] << 24;
		if (i + 1 < size)
			word |= (u32)op->insrt_generic.hdr[i + 1] << 16;
		if (i + 2 < size)
			word |= (u32)op->insrt_generic.hdr[i + 2] << 8;
		if (i + 3 < size)
			word |= (u32)op->insrt_generic.hdr[i + 3];
		iowrite32be(word, cur);
		cur += 4;
	}

	return cur;
}

static void __iomem *
hm_encode_ipv4_forward(const struct fman_pcd_hm_hw_op *op,
			void __iomem *cur, void __iomem **last_cmd)
{
	u32 cmd;

	/* IPv4 field-update command word inside the generic HMAN_OC chain (NOT
	 * a separate IP-manip HMTD opcode): optional TTL-decrement + optional
	 * L3/L4 checksum recompute.  SDK fm_manip.c BuildHmct IPv4
	 * field-update; 0x0c040001 when both TTL and checksum are requested.
	 */
	cmd = (u32)FMAN_PCD_HMCD_OP_IPV4_UPDATE << FMAN_PCD_HMCD_OC_SHIFT;
	if (op->ipv4_forward.l4_csum)
		cmd |= FMAN_PCD_HMCD_IP_L4_CS_CALC;
	if (op->ipv4_forward.dec_ttl)
		cmd |= FMAN_PCD_HMCD_IPV4_UPDATE_TTL;

	iowrite32be(cmd, cur);
	*last_cmd = cur;
	cur += 4;

	return cur;
}

static void __iomem *
hm_encode_ipv6_forward(const struct fman_pcd_hm_hw_op *op,
			void __iomem *cur, void __iomem **last_cmd)
{
	u32 cmd;

	cmd = (u32)FMAN_PCD_HMCD_OP_IPV6_UPDATE << FMAN_PCD_HMCD_OC_SHIFT;
	if (op->ipv6_forward.dec_hl)
		cmd |= FMAN_PCD_HMCD_IPV6_UPDATE_HL;

	iowrite32be(cmd, cur);
	*last_cmd = cur;
	cur += 4;

	return cur;
}

/**
 * fman_pcd_hm_install() - program one ordered-op-list HM node.
 * @pcd:     the PCD subsystem (from fman_get_pcd())
 * @port_id: the FMan port the node is installed for
 * @spec:    neutral, big-endian-ready op list (host->BE done by caller)
 * @handle:  on success, receives the HMTD MURAM byte offset (the opaque
 *           handle the caller passes to fman_pcd_hm_destroy() and that a
 *           CC action carries as hm_handle)
 *
 * Return: 0 on success (writes @handle); negative errno on failure.
 *
 * RM 8.7.5 (HMTD/HMCT layout) + RM 8.7.5.4 + cross-ref SDK fm_manip.c
 * FmPcdManipCreate() / BuildHmct().
 */
int fman_pcd_hm_install(struct fman_pcd *pcd, u8 port_id,
			const struct fman_pcd_hm_hw_spec *spec, u32 *handle)
{
	struct fman_pcd_hm_node *hm;
	struct muram_info *muram;
	struct mutex *pcd_lock;
	void __iomem *last_cmd = NULL;
	void __iomem *cur;
	void __iomem *end;
	unsigned long off;
	unsigned long flags;
	void __iomem *vb;
	u32 last_word;
	u16 cfg;
	long err;
	u8 i;

	if (!pcd || !spec || !handle)
		return -EINVAL;
	if (spec->num_ops == 0 || spec->num_ops > FMAN_PCD_HM_HW_MAX_OPS)
		return -EINVAL;

	muram = fman_get_muram(fman_pcd_get_fman(pcd));
	if (!muram)
		return -ENXIO;

	hm = kzalloc(sizeof(*hm), GFP_KERNEL);
	if (!hm)
		return -ENOMEM;

	INIT_LIST_HEAD(&hm->node);
	spin_lock_init(&hm->lock);
	hm->pcd = pcd;
	hm->port_id = port_id;

	/* HMTD: 16-byte MURAM-resident descriptor, zero-initialised so
	 * opCode=0 (no manip) until we finalise below.
	 */
	off = fman_pcd_muram_alloc(pcd, FMAN_PCD_HMTD_SIZE);
	if (IS_ERR_VALUE(off)) {
		err = (long)off;
		kfree(hm);
		return (int)err;
	}
	vb = (void __iomem *)fman_muram_offset_to_vbase(muram, off);
	if (!vb) {
		fman_pcd_muram_free(pcd, off, FMAN_PCD_HMTD_SIZE);
		kfree(hm);
		return -ENXIO;
	}
	hm->hmtd_off = off;
	hm->hmtd = vb;
	memset_io(vb, 0, FMAN_PCD_HMTD_SIZE);

	/* HMCT: command-table scratch, zeroed so any unused slack stays
	 * inactive (silicon never walks past the HMCD_LAST-marked word).
	 */
	off = fman_pcd_muram_alloc(pcd, FMAN_PCD_HMCT_SIZE);
	if (IS_ERR_VALUE(off)) {
		err = (long)off;
		fman_pcd_muram_free(pcd, hm->hmtd_off, FMAN_PCD_HMTD_SIZE);
		kfree(hm);
		return (int)err;
	}
	vb = (void __iomem *)fman_muram_offset_to_vbase(muram, off);
	if (!vb) {
		fman_pcd_muram_free(pcd, off, FMAN_PCD_HMCT_SIZE);
		fman_pcd_muram_free(pcd, hm->hmtd_off, FMAN_PCD_HMTD_SIZE);
		kfree(hm);
		return -ENXIO;
	}
	hm->hmct_off = off;
	hm->hmct = vb;
	hm->hmct_sz = FMAN_PCD_HMCT_SIZE;
	memset_io(vb, 0, FMAN_PCD_HMCT_SIZE);

	/* Encoder dispatch under node->lock.  spin_lock_irqsave matches
	 * the public-ABI softirq-safe promise for future runtime updates.
	 */
	spin_lock_irqsave(&hm->lock, flags);

	cur = hm->hmct;
	end = hm->hmct + hm->hmct_sz;

	for (i = 0; i < spec->num_ops; i++) {
		const struct fman_pcd_hm_hw_op *op = &spec->ops[i];
		size_t need;

		/* Worst-case bytes this op writes: one 4-byte command word plus,
		 * for a generic insert, its 4-byte-aligned inline payload (up to
		 * FMAN_PCD_HM_INSRT_GENERIC_MAX bytes).
		 */
		if (op->type == FMAN_PCD_HM_HW_OP_INSRT_GENERIC)
			need = 4 + ALIGN(op->insrt_generic.size, 4);
		else
			need = 8;

		if (cur + need > end) {
			spin_unlock_irqrestore(&hm->lock, flags);
			goto err_free_hmct;
		}

		switch (op->type) {
		case FMAN_PCD_HM_HW_OP_VLAN_STRIP:
			cur = hm_encode_vlan_strip(cur, &last_cmd);
			break;
		case FMAN_PCD_HM_HW_OP_VLAN_INSERT:
			cur = hm_encode_vlan_insert(op, cur, &last_cmd);
			break;
		case FMAN_PCD_HM_HW_OP_MPLS_PUSH:
			cur = hm_encode_mpls_push(op, cur, &last_cmd);
			break;
		case FMAN_PCD_HM_HW_OP_MPLS_POP:
			cur = hm_encode_mpls_pop(cur, &last_cmd);
			break;
		case FMAN_PCD_HM_HW_OP_RMV_ETHERNET:
			cur = hm_encode_rmv_ethernet(cur, &last_cmd);
			break;
		case FMAN_PCD_HM_HW_OP_INSRT_GENERIC:
			cur = hm_encode_insrt_generic(op, cur, &last_cmd);
			break;
		case FMAN_PCD_HM_HW_OP_IPV4_FORWARD:
			cur = hm_encode_ipv4_forward(op, cur, &last_cmd);
			break;
		case FMAN_PCD_HM_HW_OP_IPV6_FORWARD:
			cur = hm_encode_ipv6_forward(op, cur, &last_cmd);
			break;
		default:
			spin_unlock_irqrestore(&hm->lock, flags);
			goto err_free_hmct;
		}
	}

	if (!last_cmd) {
		spin_unlock_irqrestore(&hm->lock, flags);
		goto err_free_hmct;
	}

	/* Stamp HMCD_LAST onto the last command word so the silicon walker
	 * terminates (SDK fm_manip.c lines 1074-1076).
	 */
	last_word = ioread32be(last_cmd);
	iowrite32be(last_word | FMAN_PCD_HMCD_LAST, last_cmd);

	/* Finalise the HMTD: cfg(TYPE|EXT_HMCT) then hmcdBasePtr then
	 * opCode (SDK fm_manip.c lines 1223-1230 order).
	 */
	cfg = FMAN_PCD_HMTD_CFG_TYPE | FMAN_PCD_HMTD_CFG_EXT_HMCT;
	iowrite16be(cfg, hm->hmtd + FMAN_PCD_HMTD_OFF_CFG);
	iowrite32be((u32)hm->hmct_off, hm->hmtd + FMAN_PCD_HMTD_OFF_HMCD_BASE);
	iowrite8(FMAN_PCD_HMAN_OC, hm->hmtd + FMAN_PCD_HMTD_OFF_OPCODE);

	spin_unlock_irqrestore(&hm->lock, flags);

	/* Publish on the PCD manip list for unbind-time teardown. */
	pcd_lock = fman_pcd_get_lock(pcd);
	mutex_lock(pcd_lock);
	list_add_tail(&hm->node, fman_pcd_get_manip_list(pcd));
	mutex_unlock(pcd_lock);

	*handle = (u32)hm->hmtd_off;
	return 0;

err_free_hmct:
	fman_pcd_muram_free(pcd, hm->hmct_off, hm->hmct_sz);
	fman_pcd_muram_free(pcd, hm->hmtd_off, FMAN_PCD_HMTD_SIZE);
	kfree(hm);
	return -EINVAL;
}
EXPORT_SYMBOL_GPL(fman_pcd_hm_install);

/**
 * fman_pcd_hm_destroy() - tear down one HM node by handle.
 * @pcd:     the PCD subsystem
 * @port_id: the FMan port (matched against the node for safety)
 * @handle:  the HMTD MURAM offset returned by fman_pcd_hm_install()
 *
 * Idempotent: a handle that matches no live node (already destroyed, or
 * never installed) is a no-op returning 0.  Frees the HMCT then the HMTD
 * MURAM regions and the node.
 *
 * RM 8.7.5 + cross-ref SDK fm_manip.c FmPcdManipDelete.
 */
int fman_pcd_hm_destroy(struct fman_pcd *pcd, u8 port_id, u32 handle)
{
	struct fman_pcd_hm_node *hm, *tmp;
	struct fman_pcd_hm_node *found = NULL;
	struct list_head *head;
	struct mutex *pcd_lock;

	if (!pcd || handle == 0)
		return 0;

	pcd_lock = fman_pcd_get_lock(pcd);
	head = fman_pcd_get_manip_list(pcd);

	mutex_lock(pcd_lock);
	list_for_each_entry_safe(hm, tmp, head, node) {
		if (hm->hmtd_off == (unsigned long)handle &&
		    hm->port_id == port_id) {
			list_del(&hm->node);
			found = hm;
			break;
		}
	}
	mutex_unlock(pcd_lock);

	if (!found)
		return 0;

	/* Zero the HMTD opCode first so silicon stops referencing the
	 * HMCT before we free it (defensive; the CC action that pointed
	 * here must already have been rewritten by the caller).
	 */
	iowrite8(0, found->hmtd + FMAN_PCD_HMTD_OFF_OPCODE);

	fman_pcd_muram_free(pcd, found->hmct_off, found->hmct_sz);
	fman_pcd_muram_free(pcd, found->hmtd_off, FMAN_PCD_HMTD_SIZE);
	kfree(found);
	return 0;
}
/*
 * -----------------------------------------------------------------
 * Standalone MANIP template API.
 * -----------------------------------------------------------------
 */
static void __iomem *
manip_encode_rmv_ether(struct fman_pcd_hm_node *manip, u8 *out_op)
{
	void __iomem *hmct = manip->hmct;
	u32 cmd;

	cmd  = (u32)FMAN_PCD_HMCD_OP_GENERIC_RMV << FMAN_PCD_HMCD_OC_SHIFT;
	cmd |= (u32)0u << FMAN_PCD_HMCD_RMV_OFFSET_SHIFT;
	cmd |= 14u << FMAN_PCD_HMCD_RMV_SIZE_SHIFT;
	iowrite32be(cmd, hmct);
	manip->hmct_used = 4;
	*out_op = FMAN_PCD_HMAN_OC;
	return hmct;
}

static void __iomem *
manip_encode_insrt_generic(struct fman_pcd_hm_node *manip,
	const struct fman_pcd_manip_params *p, u8 *out_op)
{
	void __iomem *hmct = manip->hmct, *cur;
	u32 cmd; unsigned int n_words, i; u8 size = p->insrt_generic.size;

	if (size == 0 || size > FMAN_PCD_HM_INSRT_GENERIC_MAX) return NULL;
	cmd  = (u32)FMAN_PCD_HMCD_OP_GENERIC_INSRT << FMAN_PCD_HMCD_OC_SHIFT;
	cmd |= (u32)0u << FMAN_PCD_HMCD_INSRT_OFFSET_SHIFT;
	cmd |= (u32)size << FMAN_PCD_HMCD_INSRT_SIZE_SHIFT;
	iowrite32be(cmd, hmct);
	n_words = (size + 3) / 4; cur = hmct + 4;
	for (i = 0; i < n_words; i++) {
		unsigned int base = i * 4; u32 word = 0;
		word |= ((u32)p->insrt_generic.hdr[base + 0]) << 24;
		if (base + 1 < size) word |= ((u32)p->insrt_generic.hdr[base + 1]) << 16;
		if (base + 2 < size) word |= ((u32)p->insrt_generic.hdr[base + 2]) << 8;
		if (base + 3 < size) word |= ((u32)p->insrt_generic.hdr[base + 3]);
		iowrite32be(word, cur); cur += 4;
	}
	manip->hmct_used = 4 + n_words * 4;
	*out_op = FMAN_PCD_HMAN_OC;
	return hmct;
}

static void __iomem *
manip_encode_ipv4_forward(struct fman_pcd_hm_node *manip,
	const struct fman_pcd_manip_params *p, u8 *out_op)
{
	void __iomem *hmct = manip->hmct; u32 cmd;
	cmd  = (u32)FMAN_PCD_HMCD_OP_IPV4_UPDATE << FMAN_PCD_HMCD_OC_SHIFT;
	cmd |= FMAN_PCD_HMCD_IPV4_UPDATE_TTL;
	cmd |= FMAN_PCD_HMCD_IP_L4_CS_CALC;
	if (p->ipv4_forward.rewrite_dscp) {
		if (p->ipv4_forward.new_dscp > FMAN_PCD_IPV4_DSCP_MAX) return NULL;
		cmd |= FMAN_PCD_HMCD_IPV4_UPDATE_DSCP;
		iowrite32be(((u32)p->ipv4_forward.new_dscp) << FMAN_PCD_HMCD_IPV4_DSCP_SHIFT, hmct + 4);
		manip->hmct_used = 8;
	} else { manip->hmct_used = 4; }
	iowrite32be(cmd, hmct);
	*out_op = FMAN_PCD_HMAN_OC_IP_MANIP;
	return hmct;
}

struct fman_pcd_manip *
fman_pcd_manip_create(struct fman_pcd *pcd, enum fman_pcd_manip_type type,
	const struct fman_pcd_manip_params *params, const char *label)
{
	struct fman_pcd_hm_node *manip; struct muram_info *muram; struct mutex *pcd_lock;
	unsigned long off, flags; void __iomem *vb, *last_cmd = NULL; u32 last_word;
	u8 op = FMAN_PCD_HMAN_OC; u16 cfg; long err;
	if (!pcd || !label) return ERR_PTR(-EINVAL);
	muram = fman_get_muram(fman_pcd_get_fman(pcd));
	if (!muram) return ERR_PTR(-ENXIO);
	manip = kzalloc(sizeof(*manip), GFP_KERNEL);
	if (!manip) return ERR_PTR(-ENOMEM);
	INIT_LIST_HEAD(&manip->node); spin_lock_init(&manip->lock); manip->pcd = pcd;
	snprintf(manip->label, sizeof(manip->label), "%s", label);
	off = fman_pcd_muram_alloc(pcd, FMAN_PCD_HMTD_SIZE);
	if (IS_ERR_VALUE(off)) { err = (long)off; goto fail_free_manip; }
	vb = (void __iomem *)fman_muram_offset_to_vbase(muram, off);
	if (!vb) { fman_pcd_muram_free(pcd, off, FMAN_PCD_HMTD_SIZE); err = -ENXIO; goto fail_free_manip; }
	manip->hmtd_off = off; manip->hmtd = vb; memset_io(vb, 0, FMAN_PCD_HMTD_SIZE);
	off = fman_pcd_muram_alloc(pcd, FMAN_PCD_HMCT_SIZE);
	if (IS_ERR_VALUE(off)) { err = (long)off; goto fail_free_hmtd; }
	vb = (void __iomem *)fman_muram_offset_to_vbase(muram, off);
	if (!vb) { fman_pcd_muram_free(pcd, off, FMAN_PCD_HMCT_SIZE); err = -ENXIO; goto fail_free_hmtd; }
	manip->hmct_off = off; manip->hmct = vb; manip->hmct_sz = FMAN_PCD_HMCT_SIZE; memset_io(vb, 0, FMAN_PCD_HMCT_SIZE);
	spin_lock_irqsave(&manip->lock, flags);
	switch (type) {
	case FMAN_PCD_MANIP_RMV_ETHERNET: last_cmd = manip_encode_rmv_ether(manip, &op); break;
	case FMAN_PCD_MANIP_INSRT_GENERIC: last_cmd = manip_encode_insrt_generic(manip, params, &op); break;
	case FMAN_PCD_MANIP_FIELD_UPDATE_IPV4_FORWARD: last_cmd = manip_encode_ipv4_forward(manip, params, &op); break;
	default: spin_unlock_irqrestore(&manip->lock, flags); err = -EINVAL; goto fail_free_both;
	}
	if (!last_cmd) { spin_unlock_irqrestore(&manip->lock, flags); err = -EINVAL; goto fail_free_both; }
	last_word = ioread32be(vb);
	if (last_word == 0xffffffffu) { spin_unlock_irqrestore(&manip->lock, flags); err = -ENXIO; goto fail_free_both; }
	cfg = FMAN_PCD_HMTD_CFG_TYPE | FMAN_PCD_HMTD_CFG_EXT_HMCT;
	iowrite16be(cfg, manip->hmtd + FMAN_PCD_HMTD_OFF_CFG);
	iowrite32be((u32)manip->hmct_off, manip->hmtd + FMAN_PCD_HMTD_OFF_HMCD_BASE);
	iowrite8(op, manip->hmtd + FMAN_PCD_HMTD_OFF_OPCODE);
	spin_unlock_irqrestore(&manip->lock, flags);
	pcd_lock = fman_pcd_get_lock(pcd); mutex_lock(pcd_lock);
	list_add_tail(&manip->node, fman_pcd_get_manip_list(pcd)); mutex_unlock(pcd_lock);
	return (struct fman_pcd_manip *)manip;
fail_free_both: fman_pcd_muram_free(pcd, manip->hmct_off, FMAN_PCD_HMCT_SIZE);
fail_free_hmtd: fman_pcd_muram_free(pcd, manip->hmtd_off, FMAN_PCD_HMTD_SIZE);
fail_free_manip: kfree(manip); return ERR_PTR(err);
}
EXPORT_SYMBOL_GPL(fman_pcd_manip_create);

void fman_pcd_manip_destroy(struct fman_pcd_manip *manip)
{
	struct fman_pcd_hm_node *hm = (struct fman_pcd_hm_node *)manip;
	struct fman_pcd *pcd; struct mutex *pcd_lock;
	if (!hm) return;
	pcd = hm->pcd; pcd_lock = fman_pcd_get_lock(pcd);
	mutex_lock(pcd_lock); list_del(&hm->node);
	fman_pcd_muram_free(pcd, hm->hmct_off, hm->hmct_sz);
	fman_pcd_muram_free(pcd, hm->hmtd_off, FMAN_PCD_HMTD_SIZE);
	mutex_unlock(pcd_lock); kfree(hm);
}
EXPORT_SYMBOL_GPL(fman_pcd_manip_destroy);

unsigned long fman_pcd_manip_hmtd_off(const struct fman_pcd_manip *manip)
{
	const struct fman_pcd_hm_node *hm = (const struct fman_pcd_hm_node *)manip;
	return hm ? hm->hmtd_off : 0;
}
EXPORT_SYMBOL_GPL(fman_pcd_manip_hmtd_off);

struct fman_pcd_manip *
fman_pcd_manip_chain_create(struct fman_pcd *pcd,
	struct fman_pcd_manip * const *manips, u8 n_manips)
{
	struct fman_pcd_hm_node *chain; struct muram_info *muram; struct mutex *pcd_lock;
	unsigned long off; void __iomem *vb, *cur; size_t total = 0; int i;

	if (!pcd || !manips || n_manips == 0 || n_manips > 4) return ERR_PTR(-EINVAL);
	for (i = 0; i < n_manips; i++) {
		struct fman_pcd_hm_node *src = (struct fman_pcd_hm_node *)manips[i];
		if (!src || src->hmct_used == 0 || src->hmct_used > src->hmct_sz) return ERR_PTR(-EINVAL);
		total += src->hmct_used;
	}
	if (total > FMAN_PCD_HMCT_CHAIN_SIZE) return ERR_PTR(-E2BIG);
	muram = fman_get_muram(fman_pcd_get_fman(pcd));
	if (!muram) return ERR_PTR(-ENXIO);
	chain = kzalloc(sizeof(*chain), GFP_KERNEL);
	if (!chain) return ERR_PTR(-ENOMEM);
	INIT_LIST_HEAD(&chain->node); spin_lock_init(&chain->lock); chain->pcd = pcd;
	off = fman_pcd_muram_alloc(pcd, FMAN_PCD_HMTD_SIZE);
	if (IS_ERR_VALUE(off)) { kfree(chain); return ERR_PTR((long)off); }
	vb = (void __iomem *)fman_muram_offset_to_vbase(muram, off);
	if (!vb) { fman_pcd_muram_free(pcd, off, FMAN_PCD_HMTD_SIZE); kfree(chain); return ERR_PTR(-ENXIO); }
	chain->hmtd_off = off; chain->hmtd = vb; memset_io(vb, 0, FMAN_PCD_HMTD_SIZE);
	off = fman_pcd_muram_alloc(pcd, FMAN_PCD_HMCT_CHAIN_SIZE);
	if (IS_ERR_VALUE(off)) { fman_pcd_muram_free(pcd, chain->hmtd_off, FMAN_PCD_HMTD_SIZE); kfree(chain); return ERR_PTR((long)off); }
	vb = (void __iomem *)fman_muram_offset_to_vbase(muram, off);
	if (!vb) { fman_pcd_muram_free(pcd, off, FMAN_PCD_HMCT_CHAIN_SIZE); fman_pcd_muram_free(pcd, chain->hmtd_off, FMAN_PCD_HMTD_SIZE); kfree(chain); return ERR_PTR(-ENXIO); }
	chain->hmct_off = off; chain->hmct = vb; chain->hmct_sz = FMAN_PCD_HMCT_CHAIN_SIZE; memset_io(vb, 0, FMAN_PCD_HMCT_CHAIN_SIZE);

	cur = vb;
	for (i = 0; i < n_manips; i++) {
		struct fman_pcd_hm_node *src = (struct fman_pcd_hm_node *)manips[i];
		size_t used = src->hmct_used; unsigned int nw = used / 4, j; u32 buf[64];
		memcpy_fromio(buf, src->hmct, used);
		for (j = 0; j < nw; j++) iowrite32be(buf[j], cur + j * 4);
		/* Clear HMCD_LAST on intermediate segments (SDK FmPcdManipChain pattern) */
		if (i < n_manips - 1) {
			unsigned int wi;
			for (wi = 0; wi < nw; wi++) {
				u32 v = ioread32be(cur + wi * 4);
				if (v & FMAN_PCD_HMCD_LAST) {
					iowrite32be(v & ~FMAN_PCD_HMCD_LAST, cur + wi * 4);
					break;
				}
			}
		}
		cur += used;
	}

	{ u16 cfg = FMAN_PCD_HMTD_CFG_TYPE | FMAN_PCD_HMTD_CFG_EXT_HMCT;
	  iowrite16be(cfg, chain->hmtd + FMAN_PCD_HMTD_OFF_CFG);
	  iowrite32be((u32)chain->hmct_off, chain->hmtd + FMAN_PCD_HMTD_OFF_HMCD_BASE);
	  iowrite8(FMAN_PCD_HMAN_OC_IP_MANIP, chain->hmtd + FMAN_PCD_HMTD_OFF_OPCODE); }
	chain->hmct_used = total;
	pcd_lock = fman_pcd_get_lock(pcd); mutex_lock(pcd_lock);
	list_add_tail(&chain->node, fman_pcd_get_manip_list(pcd)); mutex_unlock(pcd_lock);
	return (struct fman_pcd_manip *)chain;
}
EXPORT_SYMBOL_GPL(fman_pcd_manip_chain_create);

void fman_pcd_manip_chain_destroy(struct fman_pcd_manip *chain)
{ fman_pcd_manip_destroy(chain); }
EXPORT_SYMBOL_GPL(fman_pcd_manip_chain_destroy);
EXPORT_SYMBOL_GPL(fman_pcd_hm_destroy);
