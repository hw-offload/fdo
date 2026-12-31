// SPDX-License-Identifier: GPL-2.0
/*
 * fman_pcd_cc_test.c - debugfs CC steering test harness (M3-3b).
 *
 * The fman_cc_tree_install() consumer API (board patches 0098 + 0106) has
 * no in-tree caller yet, so the M3-3b acceptance gate (spec sec 5.4: tree
 * installs, KGSE_CCBS grafts, exact-match key steers, miss falls through,
 * detach restores) cannot be exercised on hardware.  This TU adds a
 * debugfs node per FMan instance:
 *
 *   /sys/kernel/debug/fman_pcd/<N>/cc_test
 *
 * Write commands (drives the EXACT 0106 productive sequence):
 *   install <hwport> <qband> <proto> <src_ip> <dst_ip> <dport> [fqid-hex]
 *       -> fman_pcd_cc_static_install() (one IPv4 exact-match key)
 *       -> fman_pcd_cc_static_get_base()
 *       -> fman_pcd_kg_port_attach_cc()   (the KGSE_CCBS graft)
 *       The optional trailing fqid (hex, e.g. 0x6e) arms the REAL
 *       per-key hardware enqueue-AD: a silicon HIT enqueues matching
 *       frames directly to that FQ.  Omitted or 0 = the soft
 *       fall-through leaf (lifecycle validation only).
 *   clear <hwport>
 *       -> fman_pcd_kg_port_detach_cc()
 *       -> fman_pcd_cc_static_destroy()
 *
 * Read: one line per installed tree -
 *   port 0x10: 1 keys, group=0x4ac40 match=0x4ac50 ad=0x4ad60
 * (group == the MURAM offset grafted into KGSE_CCBS; cross-check with
 *  ask-pcd-regdump.py scheme dump on the DUT.)
 *
 * Debug/bring-up only: gated by CONFIG_FSL_FMAN_PCD; the node only exists
 * when debugfs is mounted.  Zero datapath cost when unused.
 */

#include <linux/debugfs.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/etherdevice.h>
#include <linux/hex.h>
#include <linux/inet.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/seq_file.h>
#include <linux/delay.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>

#include <linux/fsl/fman_pcd.h>
#include "fman.h"
#include "fman_muram.h"
#include "fman_pcd_internal.h"
#include "fman_port.h"

static int cc_test_show(struct seq_file *m, void *v)
{
	struct fman_pcd *pcd = m->private;

	if (!pcd)
		return 0;
	fman_pcd_cc_seq_dump(pcd, m);
	return 0;
}

/* T-M6-8 R3 de-risk: one hand-armed VLAN HMTD handle per test port. */
static u32 cc_test_vlan_hm[32];
/* F-240(ricp-widen): saved FMBM_RICP value across ricp_widen/ricp_restore,
 * indexed by port_id, same pattern as cc_test_vlan_hm[] above. */
static u32 cc_test_saved_ricp[32];
static bool cc_test_ricp_widened[32];
/* F-243(sp-lcv-poc): saved pmda[6].ssa across sp_arm/sp_disarm, indexed by
 * port_id, same pattern as cc_test_saved_ricp[] above. */
static u32 cc_test_saved_ssa[32];
static bool cc_test_sp_armed[32];
/* F-245(sp-arm-any-slot): which HXS slot sp_arm used, so sp_disarm doesn't need it
 * repeated. */
static u32 cc_test_saved_slot[32];

/* F-241(probe3-atomic): the F-239 live capture buffer this atomic verb
 * snapshots from -- same module (fsl_dpaa_fman), plain extern. */
#define CC_TEST_PROBE3_LEN 176
extern u8 fman_pcd_probe2_buf[CC_TEST_PROBE3_LEN];
extern bool fman_pcd_probe2_valid;
static u8 cc_test_probe3_buf[CC_TEST_PROBE3_LEN];
static bool cc_test_probe3_valid;

static int cc_test_open(struct inode *inode, struct file *file)
{
	return single_open(file, cc_test_show, inode->i_private);
}

static int cc_test_install(struct fman_pcd *pcd, const char *args)
{
	struct fman_pcd_cc_hw_spec *spec;
	struct muram_info *muram;
	void __iomem *group, *ad, *fe;
	char src_str[40], dst_str[40];
	u32 src_ip, dst_ip, cc_base, ad_off;
	struct fman_port *rxport;
	u32 fqid = 0, fe_off = 0;
	u8 port_id, proto;
	u16 qband, dport;
	int n, err, i;

	n = sscanf(args, "install %hhi %hu %hhu %39s %39s %hu %x %x",
		   &port_id, &qband, &proto, src_str, dst_str, &dport, &fqid,
		   &fe_off);
	if (n != 6 && n != 7 && n != 8)
		return -EINVAL;

	if (qband > 3 || !(proto == 6 || proto == 17))
		return -EINVAL;

	if (!in4_pton(src_str, -1, (u8 *)&src_ip, -1, NULL) ||
	    !in4_pton(dst_str, -1, (u8 *)&dst_ip, -1, NULL))
		return -EINVAL;

	spec = kzalloc(sizeof(*spec), GFP_KERNEL);
	if (!spec)
		return -ENOMEM;

	spec->num_keys = 1;
	spec->miss_qband = 0;
	spec->keys[0].present = FMAN_PCD_CC_HW_F_ETHERTYPE |
				FMAN_PCD_CC_HW_F_PROTO |
				FMAN_PCD_CC_HW_F_SRC_IP |
				FMAN_PCD_CC_HW_F_DST_IP |
				FMAN_PCD_CC_HW_F_DST_PORT;
	spec->keys[0].ethertype_be = cpu_to_be16(ETH_P_IP);
	spec->keys[0].proto = proto;
	/* in4_pton() already stored network byte order into the u32 */
	spec->keys[0].src_ip_be = src_ip;
	spec->keys[0].dst_ip_be = dst_ip;
	spec->keys[0].dst_port_be = cpu_to_be16(dport);
	spec->keys[0].target_qband = qband;
	/* Non-zero = REAL per-key enqueue-AD (HIT steers to this FQ). */
	spec->keys[0].target_fqid = fqid;

	/* The exact 0115 productive sequence (fman_cc_tree_install()). */
	err = fman_pcd_cc_static_install(pcd, port_id, spec);
	kfree(spec);
	if (err)
		return err;

	/*
	 * F-182 (RCCB-target, optional 8th arg fe_off_hex): overwrite the
	 * match-leaf AD row 0 with the FE_ENTER AD's four words BEFORE the
	 * tree goes live (attach_cc below).  Implements the vendor .106
	 * topology (E-HM15): RCCB -> CC group tree -> match leaf IS the
	 * FE_ENTER-form AD, instead of the bare FE_ENTER AD as the RCCB root
	 * (the form that stalls the frame parser, fmfp_ps 0x80800000).
	 *
	 * The FE_ENTER AD is exactly 4 words (CC_AD_ENTRY_SIZE == 16) so it
	 * fits the CC AD-table row verbatim.  Writing it here, pre-live, is
	 * mandatory: a raw overwrite of the AD table AFTER attach_cc (the
	 * tree is a live-walked FMan structure) faults the FMan controller
	 * without the RM 5.12.14.1 FMFP_EXTC sync protocol (observed: board
	 * watchdog-reset, 2026-08-09).
	 */
	if (fe_off) {
		err = fman_pcd_cc_static_get_base(pcd, port_id, &cc_base);
		if (err)
			goto out_destroy;
		muram = fman_get_muram(fman_pcd_get_fman(pcd));
		if (!muram) {
			err = -ENXIO;
			goto out_destroy;
		}
		group = (void __iomem *)fman_muram_offset_to_vbase(muram,
								   cc_base);
		/* group[0].word0 low24 = AD-table MURAM offset (0115 SDK
		 * CONT_LOOKUP layout; word1 carries match_off|LCL_MASK). */
		ad_off = ioread32be((u32 __iomem *)group);
		ad_off &= 0xFFFFFF;
		if (!ad_off) {
			err = -EINVAL;
			goto out_destroy;
		}
		ad = (void __iomem *)fman_muram_offset_to_vbase(muram, ad_off);
		fe = (void __iomem *)fman_muram_offset_to_vbase(muram, fe_off);
		for (i = 0; i < 4; i++)
			iowrite32be(ioread32be((u32 __iomem *)((u8 __iomem *)fe +
								 4 * i)),
				    (u32 __iomem *)((u8 __iomem *)ad + 4 * i));
	}

	/*
	 * F-183 (2026-08-09): the CC CONT_LOOKUP comparator compares the
	 * KeyGen-EXTRACTED composite at IC byte 0x50 (CC_IC_KG_KEY_OFFSET),
	 * 16 bytes.  With the FE-VM harness EKFC 0x801c0006 the extraction
	 * is 14 bytes: PORT_ID(1)|SIP(4)|DIP(4)|PROTO(1)|SPORT(2)|DPORT(2),
	 * so the window starts with the PORT_ID byte (0x00).  The 0115 match
	 * key cc_pack_key() emits is packed for the 12-byte mainline RSS
	 * EKFC 0x00180006 (SIP|DIP|SPORT|DPORT) and can never match this
	 * window: byte0 = PORT_ID(0x00) vs key SIP[0](0x0a), mask 0xff ->
	 * permanent CC miss -> frames never reach the FE_ENTER leaf.  Pack
	 * match row 0 in the 14-byte EKFC window layout, pre-live (same
	 * rule as the F-182 AD row above).
	 */
	if (fe_off) {
		u8 key16[16] = { 0 }, msk16[16] = { 0 };
		void __iomem *match;
		u32 match_off;

		match_off = ioread32be((u32 __iomem *)group + 1);
		match_off &= 0x7FFFFF;	/* strip numKeys<<24 and LCL_MASK */
		if (!match_off) {
			err = -EINVAL;
			goto out_destroy;
		}
		match = (void __iomem *)fman_muram_offset_to_vbase(muram,
								    match_off);
		key16[0] = 0x00; msk16[0] = 0xff;	/* PORT_ID = 0 */
		memcpy(&key16[1], &src_ip, 4);		/* SIP, net order */
		memset(&msk16[1], 0xff, 4);
		memcpy(&key16[5], &dst_ip, 4);		/* DIP, net order */
		memset(&msk16[5], 0xff, 4);
		key16[9] = proto; msk16[9] = 0xff;	/* PROTO */
		/* bytes 10-11 SPORT: wildcard (mask 0) - ehash is exact */
		{
			u16 dp = cpu_to_be16(dport);
			memcpy(&key16[12], &dp, 2);
			msk16[12] = msk16[13] = 0xff;
		}
		/* bytes 14-15: pad, wildcard */
		for (i = 0; i < 16; i++) {
			iowrite8(key16[i], (u8 __iomem *)match + i);
			iowrite8(msk16[i], (u8 __iomem *)match + 16 + i);
		}
	}

	err = fman_pcd_cc_static_get_base(pcd, port_id, &cc_base);
	if (!err) {
		rxport = fman_port_lookup_rx(fman_pcd_get_fman(pcd), port_id);
		if (!rxport)
			err = -ENODEV;
	}
	if (!err)
		err = fman_pcd_port_ensure_params_page(pcd, rxport);
	if (!err)
		err = fman_port_set_cc_base(rxport, cc_base);
	if (!err) {
		err = fman_pcd_kg_port_attach_cc(pcd, port_id, cc_base);
		if (err)
			(void)fman_port_set_cc_base(rxport, 0);
	}
out_destroy:
	if (err) {
		fman_pcd_cc_static_destroy(pcd, port_id);
		return err;
	}

	pr_info("fman_pcd cc_test: port 0x%02x tree installed, FMBM_RCCB bound to 0x%x, KG CC-dispatched, key fqid 0x%x%s%s\n",
		port_id, cc_base, fqid,
		fqid ? " (hardware enqueue-AD)" : " (soft fall-through)",
		fe_off ? " (FE_ENTER match leaf)" : "");
	return 0;
}

/*
 * install_v6 <port> <proto> <src-ip6> <dst-ip6> <sport> <dport> <fqid-hex>
 *
 * T-M6-8 VLAN-v6 V6-2 silicon de-risk (plans/ASK2-VLAN-REARCH.md, F-236):
 * arm ONE dual-lane (46-byte, family-discriminated) CC key matching a real
 * IPv6 5-tuple, with a PLAIN enqueue action to @fqid -- no HMTD, no VLAN
 * edit. This is deliberately the smallest possible experiment: V6-1
 * (cc_pack_key_dual(), board patch 0185) built the key packer and F-236
 * built the KeyGen GEC opt-in, but NEITHER has ever driven a real frame
 * through a CC-tree comparator before this. Point @fqid at a software
 * capture sink (fman_port_oh_test's capture_init, T-M6-8 phase 1f) to get
 * a definitive HIT/MISS signal: if a real matching v6 frame's classified
 * and delivered there, the dual-lane extraction + comparator both work on
 * this silicon. Uses fman_pcd_kg_port_attach_cc_dual(), NOT the plain
 * fman_pcd_kg_port_attach_cc() install_vlan uses -- the whole point is
 * exercising the new GEC-extraction opt-in.
 */
static int cc_test_install_v6(struct fman_pcd *pcd, const char *args)
{
	struct fman_pcd_cc_hw_spec *spec = NULL;
	struct fman_port *rxport;
	struct fman *fm;
	char src_str[48], dst_str[48];
	u8 src6[16], dst6[16];
	u32 fqid, cc_base;
	u8 port_id, proto;
	u16 sport, dport;
	int n, err;

	n = sscanf(args, "install_v6 %hhi %hhu %47s %47s %hu %hu %x",
		   &port_id, &proto, src_str, dst_str, &sport, &dport, &fqid);
	if (n != 7 || port_id >= ARRAY_SIZE(cc_test_vlan_hm) ||
	    !(proto == 6 || proto == 17) || !fqid)
		return -EINVAL;
	if (in6_pton(src_str, -1, src6, -1, NULL) <= 0 ||
	    in6_pton(dst_str, -1, dst6, -1, NULL) <= 0)
		return -EINVAL;

	fm = fman_pcd_get_fman(pcd);
	if (!fm)
		return -ENODEV;

	spec = kzalloc(sizeof(*spec), GFP_KERNEL);
	if (!spec)
		return -ENOMEM;
	spec->num_keys = 1;
	spec->miss_qband = 0;
	spec->miss_fqid = 0;	/* miss stays on the existing RSS/SW path */
	spec->dual_lane = true;
	spec->keys[0].present = FMAN_PCD_CC_HW_F_IPV6 |
			       FMAN_PCD_CC_HW_F_PROTO |
			       FMAN_PCD_CC_HW_F_SRC_IP |
			       FMAN_PCD_CC_HW_F_DST_IP |
			       FMAN_PCD_CC_HW_F_SRC_PORT |
			       FMAN_PCD_CC_HW_F_DST_PORT;
	spec->keys[0].proto = proto;
	memcpy(spec->keys[0].src_ip6, src6, 16);
	memcpy(spec->keys[0].dst_ip6, dst6, 16);
	spec->keys[0].src_port_be = cpu_to_be16(sport);
	spec->keys[0].dst_port_be = cpu_to_be16(dport);
	spec->keys[0].target_qband = 0;
	spec->keys[0].target_fqid = fqid;
	spec->keys[0].hm_handle = 0;

	err = fman_pcd_cc_static_install(pcd, port_id, spec);
	kfree(spec);
	if (err)
		return err;

	err = fman_pcd_cc_static_get_base(pcd, port_id, &cc_base);
	if (err)
		goto out_destroy_cc;
	rxport = fman_port_lookup_rx(fm, port_id);
	if (!rxport) {
		err = -ENODEV;
		goto out_destroy_cc;
	}
	err = fman_pcd_port_ensure_params_page(pcd, rxport);
	if (err)
		goto out_destroy_cc;
	err = fman_port_set_cc_base(rxport, cc_base);
	if (err)
		goto out_destroy_cc;
	err = fman_pcd_kg_port_attach_cc_dual(pcd, port_id, cc_base);
	if (err) {
		(void)fman_port_set_cc_base(rxport, 0);
		goto out_destroy_cc;
	}

	pr_info("fman_pcd cc_test: IPv6 dual-lane port 0x%02x CC base 0x%x -> fqid 0x%x %pI6c:%u -> %pI6c:%u proto %u\n",
		port_id, cc_base, fqid, src6, sport, dst6, dport, proto);
	return 0;

out_destroy_cc:
	(void)fman_pcd_kg_port_detach_cc(pcd, port_id);
	fman_pcd_cc_static_destroy(pcd, port_id);
	return err;
}

/*
 * install_v4gec <port> <proto> <src-ip> <dst-ip> <sport> <dport> <fqid-hex>
 *
 * T-M6-8 VLAN-v6 V6-2 isolating experiment (2026-09-02, after install_v6's
 * null result): identical dual-lane machinery to install_v6 -- same
 * fman_pcd_kg_port_attach_cc_dual() (F-236, EKFC forced to 0, GEC words
 * written), same cc_pack_key_dual() 46-byte packer via spec->dual_lane --
 * but a real IPv4 5-tuple instead of IPv6, exercising the DIFFERENT GEC
 * codes (0x0b family/addr vs 0x1b) and the v4 lane of the family byte.
 *
 * Purpose: isolate whether EKFC=0 (GEC-only sourcing) itself is what the
 * CC-tree comparator can't see, independent of anything IPv6-specific.
 * If this ALSO misses a confirmed-arriving matching v4 frame, that's a
 * clean, family-independent result: GEC-sourced composites (EKFC=0) don't
 * reach wherever the CC comparator reads from, full stop -- not a v6
 * quirk, not an offset-for-this-width quirk. If it HITS, the v6 miss is
 * specific to something else (the v6 GEC codes, the wider key, etc).
 */
static int cc_test_install_v4gec(struct fman_pcd *pcd, const char *args)
{
	struct fman_pcd_cc_hw_spec *spec = NULL;
	struct fman_port *rxport;
	struct fman *fm;
	char src_str[40], dst_str[40];
	u32 src_ip, dst_ip, fqid, cc_base;
	u8 port_id, proto;
	u16 sport, dport;
	int n, err;

	n = sscanf(args, "install_v4gec %hhi %hhu %39s %39s %hu %hu %x",
		   &port_id, &proto, src_str, dst_str, &sport, &dport, &fqid);
	if (n != 7 || port_id >= ARRAY_SIZE(cc_test_vlan_hm) ||
	    !(proto == 6 || proto == 17) || !fqid)
		return -EINVAL;
	if (!in4_pton(src_str, -1, (u8 *)&src_ip, -1, NULL) ||
	    !in4_pton(dst_str, -1, (u8 *)&dst_ip, -1, NULL))
		return -EINVAL;

	fm = fman_pcd_get_fman(pcd);
	if (!fm)
		return -ENODEV;

	spec = kzalloc(sizeof(*spec), GFP_KERNEL);
	if (!spec)
		return -ENOMEM;
	spec->num_keys = 1;
	spec->miss_qband = 0;
	spec->miss_fqid = 0;	/* miss stays on the existing RSS/SW path */
	spec->dual_lane = true;
	spec->keys[0].present = FMAN_PCD_CC_HW_F_PROTO |
			       FMAN_PCD_CC_HW_F_SRC_IP |
			       FMAN_PCD_CC_HW_F_DST_IP |
			       FMAN_PCD_CC_HW_F_SRC_PORT |
			       FMAN_PCD_CC_HW_F_DST_PORT;
	spec->keys[0].proto = proto;
	spec->keys[0].src_ip_be = src_ip;
	spec->keys[0].dst_ip_be = dst_ip;
	spec->keys[0].src_port_be = cpu_to_be16(sport);
	spec->keys[0].dst_port_be = cpu_to_be16(dport);
	spec->keys[0].target_qband = 0;
	spec->keys[0].target_fqid = fqid;
	spec->keys[0].hm_handle = 0;

	err = fman_pcd_cc_static_install(pcd, port_id, spec);
	kfree(spec);
	if (err)
		return err;

	err = fman_pcd_cc_static_get_base(pcd, port_id, &cc_base);
	if (err)
		goto out_destroy_cc;
	rxport = fman_port_lookup_rx(fm, port_id);
	if (!rxport) {
		err = -ENODEV;
		goto out_destroy_cc;
	}
	err = fman_pcd_port_ensure_params_page(pcd, rxport);
	if (err)
		goto out_destroy_cc;
	err = fman_port_set_cc_base(rxport, cc_base);
	if (err)
		goto out_destroy_cc;
	err = fman_pcd_kg_port_attach_cc_dual(pcd, port_id, cc_base);
	if (err) {
		(void)fman_port_set_cc_base(rxport, 0);
		goto out_destroy_cc;
	}

	pr_info("fman_pcd cc_test: IPv4 dual-lane (GEC-only isolating test) port 0x%02x CC base 0x%x -> fqid 0x%x %pI4:%u -> %pI4:%u proto %u\n",
		port_id, cc_base, fqid, &src_ip, sport, &dst_ip, dport, proto);
	return 0;

out_destroy_cc:
	(void)fman_pcd_kg_port_detach_cc(pcd, port_id);
	fman_pcd_cc_static_destroy(pcd, port_id);
	return err;
}

/*
 * install_v6pid <port> <proto> <src-ip6> <dst-ip6> <sport> <dport> <fqid-hex>
 *
 * T-M6-8 VLAN-v6 V6-2c hybrid EKFC+GEC isolating experiment (F-238,
 * 2026-09-02, after install_v6/install_v4gec's family-independent MISS):
 * install_v6 and install_v4gec both proved an all-GEC (EKFC=0) composite
 * is invisible to the CC-tree comparator, regardless of family. This verb
 * tests the other half of that finding -- keep KGSE_EKFC nonzero
 * (KG_SCH_KN_PORT_ID alone, 0x80000000) instead of zeroing it, via
 * fman_pcd_kg_port_attach_cc_dual_ekfc() (F-238), and pack the matching
 * 47-byte PORT_ID-prefixed key via cc_pack_key_dual_pid()
 * (spec->dual_lane_pid). If a real matching v6 frame HITS here, the
 * comparator needs a genuine nonzero EKFC known field, not GEC content, to
 * see a GEC-sourced composite -- and the fix for VLAN-v6 is to always
 * carry PORT_ID (or another known field) alongside the GEC lanes. If it
 * STILL misses, the gap is elsewhere (not an EKFC-vs-GEC sourcing issue).
 */
static int cc_test_install_v6pid(struct fman_pcd *pcd, const char *args)
{
	struct fman_pcd_cc_hw_spec *spec = NULL;
	struct fman_port *rxport;
	struct fman *fm;
	char src_str[48], dst_str[48];
	u8 src6[16], dst6[16];
	u32 fqid, cc_base;
	u8 port_id, proto;
	u16 sport, dport;
	int n, err;

	n = sscanf(args, "install_v6pid %hhi %hhu %47s %47s %hu %hu %x",
		   &port_id, &proto, src_str, dst_str, &sport, &dport, &fqid);
	if (n != 7 || port_id >= ARRAY_SIZE(cc_test_vlan_hm) ||
	    !(proto == 6 || proto == 17) || !fqid)
		return -EINVAL;
	if (in6_pton(src_str, -1, src6, -1, NULL) <= 0 ||
	    in6_pton(dst_str, -1, dst6, -1, NULL) <= 0)
		return -EINVAL;

	fm = fman_pcd_get_fman(pcd);
	if (!fm)
		return -ENODEV;

	spec = kzalloc(sizeof(*spec), GFP_KERNEL);
	if (!spec)
		return -ENOMEM;
	spec->num_keys = 1;
	spec->miss_qband = 0;
	spec->miss_fqid = 0;	/* miss stays on the existing RSS/SW path */
	spec->dual_lane = true;
	spec->dual_lane_pid = true;
	spec->keys[0].present = FMAN_PCD_CC_HW_F_IPV6 |
			       FMAN_PCD_CC_HW_F_PROTO |
			       FMAN_PCD_CC_HW_F_SRC_IP |
			       FMAN_PCD_CC_HW_F_DST_IP |
			       FMAN_PCD_CC_HW_F_SRC_PORT |
			       FMAN_PCD_CC_HW_F_DST_PORT;
	spec->keys[0].proto = proto;
	memcpy(spec->keys[0].src_ip6, src6, 16);
	memcpy(spec->keys[0].dst_ip6, dst6, 16);
	spec->keys[0].src_port_be = cpu_to_be16(sport);
	spec->keys[0].dst_port_be = cpu_to_be16(dport);
	spec->keys[0].target_qband = 0;
	spec->keys[0].target_fqid = fqid;
	spec->keys[0].hm_handle = 0;

	err = fman_pcd_cc_static_install(pcd, port_id, spec);
	kfree(spec);
	if (err)
		return err;

	err = fman_pcd_cc_static_get_base(pcd, port_id, &cc_base);
	if (err)
		goto out_destroy_cc;
	rxport = fman_port_lookup_rx(fm, port_id);
	if (!rxport) {
		err = -ENODEV;
		goto out_destroy_cc;
	}
	err = fman_pcd_port_ensure_params_page(pcd, rxport);
	if (err)
		goto out_destroy_cc;
	err = fman_port_set_cc_base(rxport, cc_base);
	if (err)
		goto out_destroy_cc;
	err = fman_pcd_kg_port_attach_cc_dual_ekfc(pcd, port_id, cc_base);
	if (err) {
		(void)fman_port_set_cc_base(rxport, 0);
		goto out_destroy_cc;
	}

	pr_info("fman_pcd cc_test: IPv6 dual-lane+PID (hybrid EKFC+GEC) port 0x%02x CC base 0x%x -> fqid 0x%x %pI6c:%u -> %pI6c:%u proto %u\n",
		port_id, cc_base, fqid, src6, sport, dst6, dport, proto);
	return 0;

out_destroy_cc:
	(void)fman_pcd_kg_port_detach_cc(pcd, port_id);
	fman_pcd_cc_static_destroy(pcd, port_id);
	return err;
}

/* F-248(cc-test-install-l2): install_l2 <port> <dst_mac> <target-fqid-hex>
 *
 * T-M6-2 B2 (plans/ASK2-BRIDGE-OFFLOAD-PLAN.md): install ONE CC leaf
 * matching only the bridge FDB L2 composite's destination-MAC field
 * (FMAN_PCD_CC_HW_F_MAC_DST, cc_pack_key_l2()/CC_KEY_SIZE_L2=15 --
 * patch 0205/0206), arm the port's KeyGen scheme for the L2 extraction
 * (fman_pcd_kg_port_attach_cc_l2(), EKFC 0xe4000000 -- patch 0207), and
 * point the port's FMBM_RCCB at the tree, exactly like every other
 * install_* variant above (fman_pcd_cc_static_get_base ->
 * fman_pcd_port_ensure_params_page -> fman_port_set_cc_base ->
 * kg_port_attach_cc_*). miss_fe_off is left 0 (miss stays on the
 * existing RSS/SW path) -- the coexistence proof's non-zero-miss case
 * is a separate, later install once the read-only oracle question this
 * command exists to answer (plan §8.1, probe3 mode 2 -- F-247) is
 * settled; this is deliberately the simplest possible arm.
 *
 * spec is heap-allocated (kzalloc/kfree), not stack: struct
 * fman_pcd_cc_hw_spec carries a 64-entry key array and does not belong
 * on a kernel stack frame, matching every other install_* variant in
 * this file.
 */
static int cc_test_install_l2(struct fman_pcd *pcd, const char *args)
{
	struct fman_pcd_cc_hw_spec *spec = NULL;
	struct fman_port *rxport;
	struct fman *fm;
	char mac_str[32];
	u8 dst_mac[ETH_ALEN];
	u32 fqid, cc_base;
	u8 port_id;
	int n, err;

	n = sscanf(args, "install_l2 %hhi %31s %x", &port_id, mac_str, &fqid);
	if (n != 3 || port_id >= ARRAY_SIZE(cc_test_vlan_hm))
		return -EINVAL;
	if (!mac_pton(mac_str, dst_mac))
		return -EINVAL;

	fm = fman_pcd_get_fman(pcd);
	if (!fm)
		return -ENODEV;

	spec = kzalloc(sizeof(*spec), GFP_KERNEL);
	if (!spec)
		return -ENOMEM;
	spec->bridge_l2 = true;
	spec->num_keys = 1;
	spec->miss_qband = 0;
	spec->miss_fqid = 0;	/* miss stays on the existing RSS/SW path */
	/* F-249(install-l2-fe-coexist): plan §8.2 coexistence -- if ASK ehash is already
	 * engaged anywhere (shared FE_ENTER root), CC miss continues into
	 * it instead of falling through to plain RSS. 0 (no-op, same as
	 * before) if nothing has ehash engaged yet.
	 */
	spec->miss_fe_off = fman_pcd_fe_root_get_offset(fm);
	spec->keys[0].present = FMAN_PCD_CC_HW_F_MAC_DST;
	ether_addr_copy(spec->keys[0].dst_mac, dst_mac);
	spec->keys[0].target_qband = 0;
	spec->keys[0].target_fqid = fqid;

	err = fman_pcd_cc_static_install(pcd, port_id, spec);
	kfree(spec);
	if (err)
		return err;

	err = fman_pcd_cc_static_get_base(pcd, port_id, &cc_base);
	if (err)
		goto out_destroy_cc;
	rxport = fman_port_lookup_rx(fm, port_id);
	if (!rxport) {
		err = -ENODEV;
		goto out_destroy_cc;
	}
	err = fman_pcd_port_ensure_params_page(pcd, rxport);
	if (err)
		goto out_destroy_cc;
	err = fman_port_set_cc_base(rxport, cc_base);
	if (err)
		goto out_destroy_cc;
	err = fman_pcd_kg_port_attach_cc_l2(pcd, port_id, cc_base);
	if (err) {
		(void)fman_port_set_cc_base(rxport, 0);
		goto out_destroy_cc;
	}

	pr_info("fman_pcd cc_test: bridge L2 DA-match port 0x%02x CC base 0x%x -> fqid 0x%x DA %pM\n",
		port_id, cc_base, fqid, dst_mac);
	return 0;

out_destroy_cc:
	(void)fman_pcd_kg_port_detach_cc(pcd, port_id);
	fman_pcd_cc_static_destroy(pcd, port_id);
	return err;
}

/* F-250(cc-test-install-l2fwd): install_l2fwd <port> <dst_mac> <target-fqid-hex>
 *
 * Plan §8.2b hypothesis test (see this fixup's own module docstring
 * for the full reasoning): identical to install_l2 except the CC
 * leaf's AD chains via NADEN through a minimal single-op
 * IPV4_FORWARD HMTD instead of a bare fqid-only enqueue. Semantically
 * valid for real IPv4/UDP frames (dec_ttl+l4_csum, exactly like the
 * routed-forward op install_vlan's own "pop" path already uses) --
 * a successfully-forwarded frame's TTL reads one less than sent,
 * independently confirming it walked the HMTD. NOT the final bridge
 * design (plan §1: untagged bridging should need no header edit) --
 * purely to test whether bare (non-NADEN) cross-port enqueue is the
 * gap, or whether the problem lies elsewhere.
 */
static int cc_test_install_l2fwd(struct fman_pcd *pcd, const char *args)
{
	struct fman_pcd_cc_hw_spec *spec = NULL;
	struct fman_pcd_hm_hw_spec hm;
	struct fman_port *rxport;
	struct fman *fm;
	char mac_str[32];
	u8 dst_mac[ETH_ALEN];
	u32 fqid, cc_base, hm_handle = 0;
	u8 port_id;
	int n, err;

	n = sscanf(args, "install_l2fwd %hhi %31s %x", &port_id, mac_str, &fqid);
	if (n != 3 || port_id >= ARRAY_SIZE(cc_test_vlan_hm))
		return -EINVAL;
	if (!mac_pton(mac_str, dst_mac))
		return -EINVAL;

	fm = fman_pcd_get_fman(pcd);
	if (!fm)
		return -ENODEV;
	if (cc_test_vlan_hm[port_id])
		return -EBUSY;

	memset(&hm, 0, sizeof(hm));
	hm.num_ops = 1;
	hm.ops[0].type = FMAN_PCD_HM_HW_OP_IPV4_FORWARD;
	hm.ops[0].ipv4_forward.dec_ttl = 1;
	hm.ops[0].ipv4_forward.l4_csum = 1;
	err = fman_pcd_hm_install(pcd, port_id, &hm, &hm_handle);
	if (err)
		return err;

	spec = kzalloc(sizeof(*spec), GFP_KERNEL);
	if (!spec) {
		err = -ENOMEM;
		goto out_put_hm;
	}
	spec->bridge_l2 = true;
	spec->num_keys = 1;
	spec->miss_qband = 0;
	spec->miss_fqid = 0;
	spec->miss_fe_off = fman_pcd_fe_root_get_offset(fm);
	spec->keys[0].present = FMAN_PCD_CC_HW_F_MAC_DST;
	ether_addr_copy(spec->keys[0].dst_mac, dst_mac);
	spec->keys[0].target_qband = 0;
	spec->keys[0].target_fqid = fqid;
	spec->keys[0].hm_handle = hm_handle;

	err = fman_pcd_cc_static_install(pcd, port_id, spec);
	kfree(spec);
	spec = NULL;
	if (err)
		goto out_put_hm;

	err = fman_pcd_cc_static_get_base(pcd, port_id, &cc_base);
	if (err)
		goto out_destroy_cc;
	rxport = fman_port_lookup_rx(fm, port_id);
	if (!rxport) {
		err = -ENODEV;
		goto out_destroy_cc;
	}
	err = fman_pcd_port_ensure_params_page(pcd, rxport);
	if (err)
		goto out_destroy_cc;
	err = fman_port_set_cc_base(rxport, cc_base);
	if (err)
		goto out_destroy_cc;
	err = fman_pcd_kg_port_attach_cc_l2(pcd, port_id, cc_base);
	if (err) {
		(void)fman_port_set_cc_base(rxport, 0);
		goto out_destroy_cc;
	}

	cc_test_vlan_hm[port_id] = hm_handle;
	pr_info("fman_pcd cc_test: bridge L2+HMTD DA-match port 0x%02x CC base 0x%x HMTD 0x%x -> fqid 0x%x DA %pM\n",
		port_id, cc_base, hm_handle, fqid, dst_mac);
	return 0;

out_destroy_cc:
	(void)fman_pcd_kg_port_detach_cc(pcd, port_id);
	fman_pcd_cc_static_destroy(pcd, port_id);
out_put_hm:
	(void)fman_pcd_hm_destroy(pcd, port_id, hm_handle);
	return err;
}

/*
 * install_vlan <port> <proto> <src-ip> <dst-ip> <sport> <dport>
 *              <target-fqid-hex> <pop|push> <vid> [tpid-hex] [pcp]
 *
 * T-M6-8 R3 de-risk (plans/ASK2-VLAN-REARCH.md): install ONE CC 5-tuple leaf
 * whose RESULT action chains a real VLAN HMTD via NADEN before enqueueing to
 * @target_fqid.  This is the replacement for the retired inline FE-VM VLAN
 * opcode path (which froze at 5+tnums): the tag edit runs in the FMan
 * Header-Manipulation engine (a separate engine), so the freeze cannot recur.
 * A single hand-armed flow proves the CC+HMTD datapath sustains past 21 frames
 * before the ask.ko rewire (R4).  One HMTD per test port; freed on "clear".
 */
static int cc_test_install_vlan(struct fman_pcd *pcd, const char *args)
{
	struct fman_pcd_cc_hw_spec *spec = NULL;
	struct fman_pcd_hm_hw_spec hm;
	struct fman_port *rxport;
	struct fman *fm;
	char src_str[40], dst_str[40], dir[8];
	u32 src_ip, dst_ip, fqid, cc_base, hm_handle = 0;
	unsigned int tpid = 0x8100, pcp = 0;
	u8 port_id, proto;
	u16 sport, dport, vid;
	bool is_push;
	int n, err;

	n = sscanf(args,
		   "install_vlan %hhi %hhu %39s %39s %hu %hu %x %7s %hu %x %u",
		   &port_id, &proto, src_str, dst_str, &sport, &dport,
		   &fqid, dir, &vid, &tpid, &pcp);
	if (n < 9 || n > 11 || port_id >= ARRAY_SIZE(cc_test_vlan_hm) ||
	    !(proto == 6 || proto == 17) || !fqid)
		return -EINVAL;
	is_push = !strcmp(dir, "push");
	if (!is_push && strcmp(dir, "pop"))
		return -EINVAL;
	if (is_push && (vid == 0 || vid > 4094 || tpid > 0xffff || pcp > 7))
		return -EINVAL;
	if (!in4_pton(src_str, -1, (u8 *)&src_ip, -1, NULL) ||
	    !in4_pton(dst_str, -1, (u8 *)&dst_ip, -1, NULL))
		return -EINVAL;

	fm = fman_pcd_get_fman(pcd);
	if (!fm)
		return -ENODEV;
	if (cc_test_vlan_hm[port_id])
		return -EBUSY;

	memset(&hm, 0, sizeof(hm));
	hm.num_ops = 1;
	if (is_push) {
		hm.ops[0].type = FMAN_PCD_HM_HW_OP_VLAN_INSERT;
		hm.ops[0].vlan_insert.tpid_be = (u16)tpid;
		hm.ops[0].vlan_insert.vid = vid;
		hm.ops[0].vlan_insert.pcp = (u8)pcp;
	} else {
		hm.ops[0].type = FMAN_PCD_HM_HW_OP_VLAN_STRIP;
	}
	err = fman_pcd_hm_install(pcd, port_id, &hm, &hm_handle);
	if (err)
		return err;

	spec = kzalloc(sizeof(*spec), GFP_KERNEL);
	if (!spec) {
		err = -ENOMEM;
		goto out_put_hm;
	}
	spec->num_keys = 1;
	spec->miss_qband = 0;
	spec->miss_fqid = 0;	/* miss stays on the existing RSS/SW path */
	spec->keys[0].present = FMAN_PCD_CC_HW_F_ETHERTYPE |
			       FMAN_PCD_CC_HW_F_PROTO |
			       FMAN_PCD_CC_HW_F_SRC_IP |
			       FMAN_PCD_CC_HW_F_DST_IP |
			       FMAN_PCD_CC_HW_F_SRC_PORT |
			       FMAN_PCD_CC_HW_F_DST_PORT;
	spec->keys[0].ethertype_be = cpu_to_be16(ETH_P_IP);
	spec->keys[0].proto = proto;
	spec->keys[0].src_ip_be = src_ip;
	spec->keys[0].dst_ip_be = dst_ip;
	spec->keys[0].src_port_be = cpu_to_be16(sport);
	spec->keys[0].dst_port_be = cpu_to_be16(dport);
	spec->keys[0].target_qband = 0;
	spec->keys[0].target_fqid = fqid;
	spec->keys[0].hm_handle = hm_handle;

	err = fman_pcd_cc_static_install(pcd, port_id, spec);
	kfree(spec);
	spec = NULL;
	if (err)
		goto out_put_hm;

	err = fman_pcd_cc_static_get_base(pcd, port_id, &cc_base);
	if (err)
		goto out_destroy_cc;
	rxport = fman_port_lookup_rx(fm, port_id);
	if (!rxport) {
		err = -ENODEV;
		goto out_destroy_cc;
	}
	err = fman_pcd_port_ensure_params_page(pcd, rxport);
	if (err)
		goto out_destroy_cc;
	err = fman_port_set_cc_base(rxport, cc_base);
	if (err)
		goto out_destroy_cc;
	err = fman_pcd_kg_port_attach_cc(pcd, port_id, cc_base);
	if (err) {
		(void)fman_port_set_cc_base(rxport, 0);
		goto out_destroy_cc;
	}

	cc_test_vlan_hm[port_id] = hm_handle;
	pr_info("fman_pcd cc_test: VLAN-%s port 0x%02x CC base 0x%x HMTD 0x%x -> fqid 0x%x %pI4:%u -> %pI4:%u proto %u vid %u\n",
		is_push ? "PUSH" : "POP", port_id, cc_base, hm_handle, fqid,
		&src_ip, sport, &dst_ip, dport, proto, is_push ? vid : 0);
	return 0;

out_destroy_cc:
	(void)fman_pcd_kg_port_detach_cc(pcd, port_id);
	fman_pcd_cc_static_destroy(pcd, port_id);
out_put_hm:
	(void)fman_pcd_hm_destroy(pcd, port_id, hm_handle);
	return err;
}

/*
 * install_vlanr <port> <proto> <sip> <dip> <sport> <dport> <fqid-hex>
 *               <pop|push> <vid> <dst-mac> <src-mac> [tpid-hex] [pcp]
 *
 * T-M6-8 R4b de-risk: like install_vlan but the HMTD is the COMBINED
 * routed-VLAN chain - the tag edit PLUS the L3 next-hop rewrite (rebuild L2
 * to dst-mac/src-mac + decrement IPv4 TTL).  Proves a real routed-VLAN flow
 * forwards through CC+HMTD with correct egress L2 and TTL, closing the R3b
 * gap (VLAN_STRIP-only) before the ask.ko rewire (R4c).
 *   POP+route : VLAN_STRIP, RMV_ETHERNET, INSRT_GENERIC(L2), IPV4_FORWARD
 *   PUSH+route: RMV_ETHERNET, INSRT_GENERIC(L2), IPV4_FORWARD, VLAN_INSERT
 */
static int cc_test_install_vlanr(struct fman_pcd *pcd, const char *args)
{
	struct fman_pcd_cc_hw_spec *spec = NULL;
	struct fman_pcd_hm_hw_spec hm;
	struct fman_pcd_hm_hw_op *op;
	struct fman_port *rxport;
	struct fman *fm;
	char src_str[40], dst_str[40], dir[8], dmac[24], smac[24];
	u32 src_ip, dst_ip, fqid, cc_base, hm_handle = 0;
	u32 fe_miss_off = 0, ad_off;
	unsigned int tpid = 0x8100, pcp = 0, i;
	struct muram_info *muram;
	void __iomem *group, *ad, *fe;
	u8 port_id, proto, dmb[ETH_ALEN], smb[ETH_ALEN];
	u16 sport, dport, vid;
	bool is_push;
	int n, err;

	n = sscanf(args,
		   "install_vlanr %hhi %hhu %39s %39s %hu %hu %x %7s %hu %23s %23s %x %u %x",
		   &port_id, &proto, src_str, dst_str, &sport, &dport, &fqid,
		   dir, &vid, dmac, smac, &tpid, &pcp, &fe_miss_off);
	if (n < 11 || n > 14 || port_id >= ARRAY_SIZE(cc_test_vlan_hm) ||
	    !(proto == 6 || proto == 17) || !fqid)
		return -EINVAL;
	is_push = !strcmp(dir, "push");
	if (!is_push && strcmp(dir, "pop"))
		return -EINVAL;
	if (is_push && (vid == 0 || vid > 4094 || tpid > 0xffff || pcp > 7))
		return -EINVAL;
	if (!in4_pton(src_str, -1, (u8 *)&src_ip, -1, NULL) ||
	    !in4_pton(dst_str, -1, (u8 *)&dst_ip, -1, NULL))
		return -EINVAL;
	if (!mac_pton(dmac, dmb) || !mac_pton(smac, smb))
		return -EINVAL;

	fm = fman_pcd_get_fman(pcd);
	if (!fm)
		return -ENODEV;
	if (cc_test_vlan_hm[port_id])
		return -EBUSY;

	memset(&hm, 0, sizeof(hm));
	if (is_push) {
		hm.ops[0].type = FMAN_PCD_HM_HW_OP_RMV_ETHERNET;
		op = &hm.ops[1];
		op->type = FMAN_PCD_HM_HW_OP_INSRT_GENERIC;
		op->insrt_generic.size = 2 * ETH_ALEN + 2;
		memcpy(&op->insrt_generic.hdr[0], dmb, ETH_ALEN);
		memcpy(&op->insrt_generic.hdr[ETH_ALEN], smb, ETH_ALEN);
		op->insrt_generic.hdr[2 * ETH_ALEN]     = 0x08;
		op->insrt_generic.hdr[2 * ETH_ALEN + 1] = 0x00;
		op = &hm.ops[2];
		op->type = FMAN_PCD_HM_HW_OP_IPV4_FORWARD;
		op->ipv4_forward.dec_ttl = 1;
		op->ipv4_forward.l4_csum = 1;
		op = &hm.ops[3];
		op->type = FMAN_PCD_HM_HW_OP_VLAN_INSERT;
		op->vlan_insert.tpid_be = (u16)tpid;
		op->vlan_insert.vid = vid;
		op->vlan_insert.pcp = (u8)pcp;
		hm.num_ops = 4;
	} else {
		hm.ops[0].type = FMAN_PCD_HM_HW_OP_VLAN_STRIP;
		hm.ops[1].type = FMAN_PCD_HM_HW_OP_RMV_ETHERNET;
		op = &hm.ops[2];
		op->type = FMAN_PCD_HM_HW_OP_INSRT_GENERIC;
		op->insrt_generic.size = 2 * ETH_ALEN + 2;
		memcpy(&op->insrt_generic.hdr[0], dmb, ETH_ALEN);
		memcpy(&op->insrt_generic.hdr[ETH_ALEN], smb, ETH_ALEN);
		op->insrt_generic.hdr[2 * ETH_ALEN]     = 0x08;
		op->insrt_generic.hdr[2 * ETH_ALEN + 1] = 0x00;
		op = &hm.ops[3];
		op->type = FMAN_PCD_HM_HW_OP_IPV4_FORWARD;
		op->ipv4_forward.dec_ttl = 1;
		op->ipv4_forward.l4_csum = 1;
		hm.num_ops = 4;
	}

	err = fman_pcd_hm_install(pcd, port_id, &hm, &hm_handle);
	if (err)
		return err;

	spec = kzalloc(sizeof(*spec), GFP_KERNEL);
	if (!spec) {
		err = -ENOMEM;
		goto out_put_hm;
	}
	spec->num_keys = 1;
	spec->keys[0].present = FMAN_PCD_CC_HW_F_ETHERTYPE |
			       FMAN_PCD_CC_HW_F_PROTO |
			       FMAN_PCD_CC_HW_F_SRC_IP |
			       FMAN_PCD_CC_HW_F_DST_IP |
			       FMAN_PCD_CC_HW_F_SRC_PORT |
			       FMAN_PCD_CC_HW_F_DST_PORT;
	spec->keys[0].ethertype_be = cpu_to_be16(ETH_P_IP);
	spec->keys[0].proto = proto;
	spec->keys[0].src_ip_be = src_ip;
	spec->keys[0].dst_ip_be = dst_ip;
	spec->keys[0].src_port_be = cpu_to_be16(sport);
	spec->keys[0].dst_port_be = cpu_to_be16(dport);
	spec->keys[0].target_fqid = fqid;
	spec->keys[0].hm_handle = hm_handle;

	err = fman_pcd_cc_static_install(pcd, port_id, spec);
	kfree(spec);
	spec = NULL;
	if (err)
		goto out_put_hm;

	err = fman_pcd_cc_static_get_base(pcd, port_id, &cc_base);
	if (err)
		goto out_destroy_cc;

	/*
	 * R4c-pre coexistence gate: when @fe_miss_off is supplied, overwrite the
	 * trailing CC MISS AD row (row num_keys == 1) with the FE_ENTER AD's four
	 * words BEFORE the tree is attached. Topology:
	 *   RCCB -> CC tree -- VLAN key HIT -> NADEN VLANR HMTD -> TX FQ
	 *                   `- MISS -> FE_ENTER -> ehash routed/NAT
	 * F-182 pre-live AD-copy applied to the miss row; a post-attach overwrite
	 * faults the FMan controller (RM 5.12.14.1 FMFP_EXTC sync).
	 */
	if (fe_miss_off) {
		muram = fman_get_muram(fm);
		if (!muram) {
			err = -ENXIO;
			goto out_destroy_cc;
		}
		group = (void __iomem *)fman_muram_offset_to_vbase(muram,
								   cc_base);
		ad_off = ioread32be((u32 __iomem *)group) & 0xFFFFFF;
		if (!ad_off) {
			err = -EINVAL;
			goto out_destroy_cc;
		}
		ad = (void __iomem *)fman_muram_offset_to_vbase(muram, ad_off);
		fe = (void __iomem *)fman_muram_offset_to_vbase(muram,
								fe_miss_off);
		/* one key => miss row is row 1; each AD row is 16 bytes */
		ad = (void __iomem *)((u8 __iomem *)ad + 16);
		for (i = 0; i < 4; i++)
			iowrite32be(ioread32be((u32 __iomem *)((u8 __iomem *)fe +
								 4 * i)),
				    (u32 __iomem *)((u8 __iomem *)ad + 4 * i));
	}

	rxport = fman_port_lookup_rx(fm, port_id);
	if (!rxport) {
		err = -ENODEV;
		goto out_destroy_cc;
	}
	err = fman_pcd_port_ensure_params_page(pcd, rxport);
	if (err)
		goto out_destroy_cc;
	err = fman_port_set_cc_base(rxport, cc_base);
	if (err)
		goto out_destroy_cc;
	err = fman_pcd_kg_port_attach_cc(pcd, port_id, cc_base);
	if (err) {
		(void)fman_port_set_cc_base(rxport, 0);
		goto out_destroy_cc;
	}

	cc_test_vlan_hm[port_id] = hm_handle;
	pr_info("fman_pcd cc_test: VLANR-%s port 0x%02x CC base 0x%x HMTD 0x%x -> fqid 0x%x dst %pM src %pM%s\n",
		is_push ? "PUSH" : "POP", port_id, cc_base, hm_handle, fqid,
		dmb, smb, fe_miss_off ? " miss->FE coexist" : "");
	return 0;

out_destroy_cc:
	(void)fman_pcd_kg_port_detach_cc(pcd, port_id);
	fman_pcd_cc_static_destroy(pcd, port_id);
out_put_hm:
	(void)fman_pcd_hm_destroy(pcd, port_id, hm_handle);
	return err;
}

/* F-241(probe3-atomic): atomic widen -> arm -> wait -> snapshot -> restore ->
 * detach, all inside one kernel call. See file-header comment for
 * the exposure-window rationale. mode 0 = plain all-GEC
 * (cc_test_install_v6), mode 1 = hybrid EKFC+GEC
 * (cc_test_install_v6pid). Returns 0 on success (regardless of
 * whether a frame was actually captured in the wait window -- check
 * cc_test_probe3_valid/the probe3 read node for that), negative
 * errno on setup failure. */
static int cc_test_probe3(struct fman_pcd *pcd, const char *kbuf)
{
	char tail[160];
	char reprefixed[192];
	struct fman_port *rxport;
	u32 saved_ricp;
	int mode, n, err, werr;
	u8 port_id;

	n = sscanf(kbuf, "probe3 %d %159[^\n]", &mode, tail);
	/* F-247(probe3-l2): mode 2 added alongside the existing 0/1. */
	if (n != 2 || (mode != 0 && mode != 1 && mode != 2))
		return -EINVAL;
	if (sscanf(tail, "%hhi", &port_id) != 1 ||
	    port_id >= ARRAY_SIZE(cc_test_saved_ricp))
		return -EINVAL;

	rxport = fman_port_lookup_rx(fman_pcd_get_fman(pcd), port_id);
	if (!rxport)
		return -ENODEV;

	if (cc_test_ricp_widened[port_id])
		return -EBUSY;

	/* F-247(probe3-l2): mode 2 = bridge FDB L2 composite. */
	if (mode == 2)
		n = snprintf(reprefixed, sizeof(reprefixed), "install_l2 %s", tail);
	else if (mode == 1)
		n = snprintf(reprefixed, sizeof(reprefixed), "install_v6pid %s", tail);
	else
		n = snprintf(reprefixed, sizeof(reprefixed), "install_v6 %s", tail);
	if (n >= sizeof(reprefixed))
		return -EINVAL;

	werr = fman_port_widen_ricp(rxport, &saved_ricp);
	if (werr)
		return werr;
	cc_test_saved_ricp[port_id] = saved_ricp;
	cc_test_ricp_widened[port_id] = true;

	fman_pcd_probe2_valid = false;

	/* F-247(probe3-l2): mode 2 dispatch. */
	if (mode == 2)
		err = cc_test_install_l2(pcd, reprefixed);
	else
		err = (mode == 1) ? cc_test_install_v6pid(pcd, reprefixed)
				   : cc_test_install_v6(pcd, reprefixed);
	if (err) {
		(void)fman_port_restore_ricp(rxport, saved_ricp);
		cc_test_ricp_widened[port_id] = false;
		return err;
	}

	msleep(300);

	if (fman_pcd_probe2_valid) {
		memcpy(cc_test_probe3_buf, fman_pcd_probe2_buf, CC_TEST_PROBE3_LEN);
		cc_test_probe3_valid = true;
	} else {
		cc_test_probe3_valid = false;
	}

	/* Same teardown order as the `clear` verb. */
	(void)fman_pcd_kg_port_detach_cc(pcd, port_id);
	(void)fman_port_set_cc_base(rxport, 0);
	usleep_range(5000, 6000);
	fman_pcd_cc_static_destroy(pcd, port_id);

	(void)fman_port_restore_ricp(rxport, saved_ricp);
	cc_test_ricp_widened[port_id] = false;

	pr_info("fman_pcd cc_test: probe3 mode=%d port 0x%02x done, %s\n",
		mode, port_id, cc_test_probe3_valid ? "captured" : "no frame in window");
	return 0;
}

/* F-243(sp-lcv-poc): parser soft-parser code RAM. FM_MM_PRS=0xc7000 within the
 * FMan block (vendor fm_common.h, cross-checked live against this
 * project's own already-validated FM_MM_KG offset). User code region
 * starts at instruction index 0x020 / byte offset 0x040 (vendor
 * SP_OFFSET=0x20 convention). Vendor FM_PCD_PrsLoadSw() (fm_prs.c)
 * treats this RAM as an array of 32-bit words (WRITE_UINT32) even
 * though the instruction format is semantically 16-bit -- a first
 * attempt using 16-bit iowrite16be() writes was silently dropped
 * (readback showed the old value), confirming this MMIO block needs
 * full 32-bit-granularity access; writes now pack pairs of
 * consecutive 16-bit big-endian instruction words into one 32-bit
 * big-endian write each, matching the vendor loader exactly. */
#define SP_CODE_PHYS_BASE 0x01ac7000UL
#define SP_CODE_REGION_SIZE 0x1000UL
#define SP_USER_CODE_BYTE_OFF 0x040U

/* F-244(sp-magic-byte): magic-byte PoC, replacing F-243's LCV-based sequence
 * (see this file's own F-243 header for why that verification was
 * unusable). STORE_IV_TO_RA writes an unambiguous literal (0xC3)
 * straight into Parse Result byte 14 (struct fman_prs_result's
 * route_type -- IPv6-only, absent-by-default, never rewritten by a
 * later hard-parse stage), then JMP HXS RETURN_HXS resumes normal
 * parsing. Ground-truth-verified against
 * fmc/source/spa/fm_sp_assembler.tab.c
 * (_fmsp_store_iv_to_ra_action(): hw_words[0] = 0x0800 |
 * ((num_bytes-1)<<7) | range_end, hw_words[1] = imm & 0xffff). */
static const u32 cc_test_sp_poc_code32[2] = {
	0x080E00C3U, /* STORE_IV_TO_RA (0x0800|0<<7|14=0x080E), imm 0x00C3 */
	0x1FFE0000U, /* JMP HXS RETURN_HXS (0x1FFE), pad */
};

/* F-243(sp-lcv-poc): load the PoC bytecode into the parser's soft-parser code
 * RAM. Global (not per-port) -- the code sits inert until some port's
 * pmda[].ssa (see fman_port_sp_arm()) points at it. */
static int cc_test_sp_load(void)
{
	void __iomem *base;
	int i;

	base = ioremap(SP_CODE_PHYS_BASE, SP_CODE_REGION_SIZE);
	if (!base)
		return -ENOMEM;

	for (i = 0; i < ARRAY_SIZE(cc_test_sp_poc_code32); i++)
		iowrite32be(cc_test_sp_poc_code32[i],
			    base + SP_USER_CODE_BYTE_OFF + i * 4);

	for (i = 0; i < ARRAY_SIZE(cc_test_sp_poc_code32); i++) {
		u32 rb = ioread32be(base + SP_USER_CODE_BYTE_OFF + i * 4);

		if (rb != cc_test_sp_poc_code32[i]) {
			pr_err("fman_pcd cc_test: sp_load readback mismatch at word %d (wrote 0x%08x, read 0x%08x)\n",
			       i, cc_test_sp_poc_code32[i], rb);
			iounmap(base);
			return -EIO;
		}
	}
	iounmap(base);
	pr_info("fman_pcd cc_test: sp_load OK, %zu-byte LCV-injection PoC at code offset 0x%03x\n",
		sizeof(cc_test_sp_poc_code32), SP_USER_CODE_BYTE_OFF);
	return 0;
}

/* F-246(sp-global-enable): FMPR_RPIMAC (FM_MM_PRS+PRS_REGS_OFFSET+0x04, i.e.
 * SP_CODE_PHYS_BASE+0x844 -- fm_prs.c:112 baseAddr+PRS_REGS_OFFSET
 * (fm_prs.h:308, =0x840) locates struct fman_prs_regs, whose 2nd
 * word is fmpr_rpimac, fsl_fman_prs.h:50-52) bit 0 -- the global,
 * whole-parser-block soft-parser EXECUTION UNIT enable. Distinct
 * from pmda[]'s per-port shadow RAM (no stop_port_hwp bracket needed
 * -- matches the vendor's own PrsEnable()/PrsDisable(), fman_prs.c,
 * which write this register directly with no port bracket either).
 * CORRECTION 2026-09-04: original cut of this fixup used +0x04
 * (missing the +0x840 register-block offset), landing inside the
 * soft-parser code RAM's empty header instead of the real register
 * -- board test never actually exercised FMPR_RPIMAC. Retest
 * needed with the corrected offset before drawing conclusions. */
#define SP_RPIMAC_BYTE_OFF 0x844U
#define SP_RPIMAC_EN 0x00000001U

static int cc_test_sp_global_set(bool enable)
{
	void __iomem *base;
	u32 val, rb;

	base = ioremap(SP_CODE_PHYS_BASE, SP_CODE_REGION_SIZE);
	if (!base)
		return -ENOMEM;

	val = ioread32be(base + SP_RPIMAC_BYTE_OFF);
	if (enable)
		val |= SP_RPIMAC_EN;
	else
		val &= ~SP_RPIMAC_EN;
	iowrite32be(val, base + SP_RPIMAC_BYTE_OFF);

	rb = ioread32be(base + SP_RPIMAC_BYTE_OFF);
	iounmap(base);
	if (rb != val) {
		pr_err("fman_pcd cc_test: sp_global_%s readback mismatch (wrote 0x%08x, read 0x%08x)\n",
		       enable ? "enable" : "disable", val, rb);
		return -EIO;
	}
	pr_info("fman_pcd cc_test: soft-parser execution unit %s (FMPR_RPIMAC=0x%08x)\n",
		enable ? "globally enabled" : "globally disabled", rb);
	return 0;
}

static ssize_t cc_test_write(struct file *file, const char __user *buf,
			     size_t count, loff_t *ppos)
{
	struct seq_file *m = file->private_data;
	struct fman_pcd *pcd = m->private;
	char *kbuf;
	u8 port_id;
	u8 slot_id; /* F-245(sp-arm-any-slot) */
	int ret;

	if (!pcd || count == 0 || count > 256)
		return -EINVAL;

	kbuf = memdup_user_nul(buf, count);
	if (IS_ERR(kbuf))
		return PTR_ERR(kbuf);

	kbuf[strcspn(kbuf, "\n")] = 0;

	if (sscanf(kbuf, "clear %hhi", &port_id) == 1) {
		struct fman_port *rxport;

		/* 0115 teardown order: detach the graft FIRST, then unbind
		 * the port's FMBM_RCCB root, then free the MURAM tables. */
		(void)fman_pcd_kg_port_detach_cc(pcd, port_id);
		rxport = fman_port_lookup_rx(fman_pcd_get_fman(pcd), port_id);
		if (rxport)
			(void)fman_port_set_cc_base(rxport, 0);
		/* R4c teardown hardening: detach + clear RCCB first, then let
		 * in-flight FMan tasks drain before freeing live-walked MURAM.
		 * F-135/F-136 proved that freeing before drain can bus-lock FMan. */
		usleep_range(5000, 6000);
		fman_pcd_cc_static_destroy(pcd, port_id);
		if (port_id < ARRAY_SIZE(cc_test_vlan_hm) &&
		    cc_test_vlan_hm[port_id]) {
			(void)fman_pcd_hm_destroy(pcd, port_id,
						 cc_test_vlan_hm[port_id]);
			cc_test_vlan_hm[port_id] = 0;
		}
		pr_info("fman_pcd cc_test: port 0x%02x graft detached, tree/HMTD destroyed\n",
			port_id);
		ret = count;
	} else if (strncmp(kbuf, "install_vlanr ", 14) == 0) {
		ret = cc_test_install_vlanr(pcd, kbuf);
		if (ret == 0)
			ret = count;
	} else if (strncmp(kbuf, "install_v6 ", 11) == 0) {
		ret = cc_test_install_v6(pcd, kbuf);
		if (ret == 0)
			ret = count;
	} else if (strncmp(kbuf, "install_v4gec ", 14) == 0) {
		ret = cc_test_install_v4gec(pcd, kbuf);
		if (ret == 0)
			ret = count;
	} else if (strncmp(kbuf, "install_v6pid ", 14) == 0) {
		ret = cc_test_install_v6pid(pcd, kbuf);
		if (ret == 0)
			ret = count;
	} else if (strncmp(kbuf, "install_vlan ", 13) == 0) {
		ret = cc_test_install_vlan(pcd, kbuf);
		if (ret == 0)
			ret = count;
	} else if (strncmp(kbuf, "install_l2fwd ", 14) == 0) {
		ret = cc_test_install_l2fwd(pcd, kbuf);
		if (ret == 0)
			ret = count;
	} else if (strncmp(kbuf, "install_l2 ", 11) == 0) {
		ret = cc_test_install_l2(pcd, kbuf);
		if (ret == 0)
			ret = count;
	} else if (strncmp(kbuf, "install ", 8) == 0) {
		ret = cc_test_install(pcd, kbuf);
		if (ret == 0)
			ret = count;
	} else if (sscanf(kbuf, "ricp_widen %hhi", &port_id) == 1) {
		/* F-240(ricp-widen): widen the port's BMI IC copy window so probe2
		 * (F-239) can reach CC_IC_KG_KEY_OFFSET. Narrow exposure window
		 * -- restore with ricp_restore as soon as the capture is read. */
		struct fman_port *rxport =
			fman_port_lookup_rx(fman_pcd_get_fman(pcd), port_id);

		if (!rxport || port_id >= ARRAY_SIZE(cc_test_saved_ricp)) {
			ret = -EINVAL;
		} else if (cc_test_ricp_widened[port_id]) {
			pr_warn("fman_pcd cc_test: port 0x%02x RICP already widened\n",
				port_id);
			ret = -EBUSY;
		} else {
			int werr = fman_port_widen_ricp(rxport,
							 &cc_test_saved_ricp[port_id]);

			if (werr) {
				ret = werr;
			} else {
				cc_test_ricp_widened[port_id] = true;
				pr_info("fman_pcd cc_test: port 0x%02x RICP widened for CC-comparator capture\n",
					port_id);
				ret = count;
			}
		}
	} else if (sscanf(kbuf, "ricp_restore %hhi", &port_id) == 1) {
		struct fman_port *rxport =
			fman_port_lookup_rx(fman_pcd_get_fman(pcd), port_id);

		if (!rxport || port_id >= ARRAY_SIZE(cc_test_saved_ricp)) {
			ret = -EINVAL;
		} else if (!cc_test_ricp_widened[port_id]) {
			pr_warn("fman_pcd cc_test: port 0x%02x RICP not widened\n",
				port_id);
			ret = -EINVAL;
		} else {
			int rerr = fman_port_restore_ricp(rxport,
							   cc_test_saved_ricp[port_id]);

			cc_test_ricp_widened[port_id] = false;
			if (rerr) {
				ret = rerr;
			} else {
				pr_info("fman_pcd cc_test: port 0x%02x RICP restored\n",
					port_id);
				ret = count;
			}
		}
	} else if (strncmp(kbuf, "probe3 ", 7) == 0) {
		/* F-241(probe3-atomic): atomic widen/arm/wait/snapshot/restore/detach. */
		ret = cc_test_probe3(pcd, kbuf);
		if (ret == 0)
			ret = count;
	} else if (strncmp(kbuf, "sp_global_enable", 16) == 0) {
		/* F-246(sp-global-enable): turn the soft-parser execution unit ON, globally
		 * (all ports). Inert unless some port's pmda[].ssa also points
		 * at loaded code (sp_arm). */
		ret = cc_test_sp_global_set(true);
		if (ret == 0)
			ret = count;
	} else if (strncmp(kbuf, "sp_global_disable", 18) == 0) {
		/* F-246(sp-global-enable): turn it back off (mainline default state). */
		ret = cc_test_sp_global_set(false);
		if (ret == 0)
			ret = count;
	} else if (strncmp(kbuf, "sp_load", 7) == 0) {
		/* F-243(sp-lcv-poc): load the LCV-injection PoC bytecode (global). */
		ret = cc_test_sp_load();
		if (ret == 0)
			ret = count;
	} else if (sscanf(kbuf, "sp_arm %hhi %hhi", &port_id, &slot_id) == 2 ||
		    (sscanf(kbuf, "sp_arm %hhi", &port_id) == 1 &&
		     (slot_id = 6, true))) {
		/* F-245(sp-arm-any-slot): slot_id defaults to 6 (IPv6 HXS) when omitted, for
		 * backward compatibility with the F-244 test procedure. */
		struct fman_port *rxport =
			fman_port_lookup_rx(fman_pcd_get_fman(pcd), port_id);

		if (!rxport || port_id >= ARRAY_SIZE(cc_test_saved_ssa)) {
			ret = -EINVAL;
		} else if (cc_test_sp_armed[port_id]) {
			pr_warn("fman_pcd cc_test: port 0x%02x soft-sequence already armed\n",
				port_id);
			ret = -EBUSY;
		} else {
			/* PRS_HDR_SW_PRS_EN(0x400) | instruction index 0x020 */
			int aerr = fman_port_sp_arm(rxport, slot_id, 0x00000420,
						     &cc_test_saved_ssa[port_id]);

			if (aerr) {
				ret = aerr;
			} else {
				cc_test_sp_armed[port_id] = true;
				cc_test_saved_slot[port_id] = slot_id;
				pr_info("fman_pcd cc_test: port 0x%02x HXS slot %u soft-sequence armed\n",
					port_id, slot_id);
				ret = count;
			}
		}
	} else if (sscanf(kbuf, "sp_disarm %hhi", &port_id) == 1) {
		struct fman_port *rxport =
			fman_port_lookup_rx(fman_pcd_get_fman(pcd), port_id);

		if (!rxport || port_id >= ARRAY_SIZE(cc_test_saved_ssa)) {
			ret = -EINVAL;
		} else if (!cc_test_sp_armed[port_id]) {
			pr_warn("fman_pcd cc_test: port 0x%02x soft-sequence not armed\n",
				port_id);
			ret = -EINVAL;
		} else {
			int derr = fman_port_sp_disarm(rxport, cc_test_saved_slot[port_id],
							cc_test_saved_ssa[port_id]);

			cc_test_sp_armed[port_id] = false;
			if (derr) {
				ret = derr;
			} else {
				pr_info("fman_pcd cc_test: port 0x%02x IPv6 soft-sequence disarmed\n",
					port_id);
				ret = count;
			}
		}
	} else {
		ret = -EINVAL;
	}

	kfree(kbuf);
	return ret;
}

/* F-241(probe3-atomic): frozen probe3 snapshot, same format as fman_pcd_probe2_show
 * (fman_pcd.c) -- immune to later traffic overwriting the live probe2
 * buffer between the atomic capture and the human reading this node. */
static int cc_test_probe3_show(struct seq_file *s, void *unused)
{
	int i;

	if (!cc_test_probe3_valid) {
		seq_puts(s, "idle (no probe3 capture yet, or none in the last capture window)\n");
		return 0;
	}
	seq_puts(s, "parse-result-base window, offsets relative to +0 (frozen probe3 snapshot):\n");
	for (i = 0; i < CC_TEST_PROBE3_LEN; i += 16) {
		int j, n = min(16, CC_TEST_PROBE3_LEN - i);

		seq_printf(s, "%+04d:", i);
		for (j = 0; j < n; j++)
			seq_printf(s, " %02x", cc_test_probe3_buf[i + j]);
		seq_puts(s, "\n");
	}
	return 0;
}

static int cc_test_probe3_open(struct inode *inode, struct file *file)
{
	return single_open(file, cc_test_probe3_show, inode->i_private);
}

static const struct file_operations cc_test_probe3_fops = {
	.owner		= THIS_MODULE,
	.open		= cc_test_probe3_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

static const struct file_operations fman_pcd_cc_test_fops = {
	.owner = THIS_MODULE,
	.open = cc_test_open,
	.read = seq_read,
	.write = cc_test_write,
	.llseek = seq_lseek,
	.release = single_release,
};

void fman_pcd_cc_test_debugfs_init(struct dentry *parent,
				   struct fman_pcd *pcd)
{
	if (IS_ERR_OR_NULL(parent) || !pcd)
		return;
	debugfs_create_file("cc_test", 0600, parent, pcd,
			    &fman_pcd_cc_test_fops);
	/* F-241(probe3-atomic): frozen atomic-capture read node. */
	debugfs_create_file("probe3", 0444, parent, pcd,
			    &cc_test_probe3_fops);
}
