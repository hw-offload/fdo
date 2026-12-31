/* SPDX-License-Identifier: GPL-2.0 */
/*
 * include/linux/fsl/fman_pcd.h - Public API of the FMan PCD subsystem.
 *
 * Authoritative reference: LS1046A Reference Manual chapter 8 (RM 8.7-8.10).
 *
 * Consumers call into this API to install exact-match flow rules at line
 * rate.  All function calls are process-context (use a mutex inside) and
 * not atomic-safe.  The fast path (per-packet) does not go through this
 * API - hardware does the lookup directly against the MURAM-resident
 * tables programmed by these calls.
 *
 * What this header exposes
 * ------------------------
 * Only the orchestration surface: subsystem init/release and MURAM
 * accounting.  The KG/CC/manip/plcr/parser/replicator APIs land as the
 * corresponding .c files do.  Forward declarations are placed here so
 * that #include <linux/fsl/fman_pcd.h> from consumers remains stable
 * across the per-engine series.
 */

#ifndef __LINUX_FSL_FMAN_PCD_H
#define __LINUX_FSL_FMAN_PCD_H

#include <linux/types.h>
#include <linux/build_bug.h>
#include <linux/io.h>

struct fman;

/*
 * ABI versioning macro.  Bumped when the public surface changes in an
 * incompatible way.  Consumers can #if-guard against this.
 */
#define FMAN_PCD_API_VERSION	1

/*
 * Opaque handles.  All defined in their respective .c files.
 */
struct fman_pcd;
struct fman_pcd_plcr_hw_profile;
struct fman_pcd_kg_scheme;
struct fman_pcd_cc_tree;
struct fman_pcd_cc_node;
struct fman_pcd_manip;
struct fman_pcd_plcr_profile;
struct fman_pcd_replic_group;

/**
 * struct fman_pcd_muram_budget - MURAM accounting snapshot.
 * @reserved_bytes:   total bytes reserved at fman_pcd_init() time
 * @used_bytes:       bytes currently allocated to schemes/trees/profiles
 * @free_bytes:       reserved - used (recomputed under lock for atomicity)
 * @high_water_bytes: peak value of used_bytes since init
 *
 * Small, cheap-to-copy struct returned by value from
 * fman_pcd_get_muram_budget().  Consumed by debugfs muram_budget and by
 * cli op-mode.
 */
struct fman_pcd_muram_budget {
	size_t reserved_bytes;
	size_t used_bytes;
	size_t free_bytes;
	size_t high_water_bytes;
};

/*
 * Orchestration API.
 *
 * fman_pcd_init() is called by fman_probe() after fman_muram_init().
 * fman_pcd_release() is called via devm_add_action_or_reset() on
 * unbind/probe-failure.  Consumers should retrieve the per-FMan handle
 * with fman_get_pcd() (declared in the fman driver's fman.h via the
 * integration patch on fman.c).
 */
struct fman_pcd *fman_pcd_init(struct fman *fman);
void fman_pcd_release(struct fman_pcd *pcd);
struct fman_pcd_muram_budget fman_pcd_get_muram_budget(struct fman_pcd *pcd);

/*
 * KeyGen (KG) API.
 *
 * The KeyGen engine extracts a configurable byte-mask out of every
 * incoming frame and feeds it to a hash that selects one of N
 * Classifier-Continue (CC) targets, a direct frame queue, or a default
 * policer profile.  The hardware programming lives in fman_pcd_kg.c.
 *
 * Reference: LS1046A RM 8.7.4 (KeyGen scheme registers), 8.7.5 (KG
 * extract record format).  All extract offsets are in bytes from the
 * start of the parse result described in RM 8.7.3.
 */

/**
 * enum fman_pcd_kg_extract_from - source for one extract slot.
 * @FMAN_PCD_KG_EXTRACT_FROM_FRAME:        raw byte at fixed frame offset
 * @FMAN_PCD_KG_EXTRACT_FROM_PARSE_RESULT: byte at offset inside parse result
 * @FMAN_PCD_KG_EXTRACT_FROM_DEFAULT:      use the per-port default value
 *
 * Mirrors the KGSE_EKDV (KeyGen Scheme Extract Definition - Value) field
 * documented in RM 8.7.5 Table 8-105.
 */
enum fman_pcd_kg_extract_from {
	FMAN_PCD_KG_EXTRACT_FROM_FRAME = 0,
	FMAN_PCD_KG_EXTRACT_FROM_PARSE_RESULT,
	FMAN_PCD_KG_EXTRACT_FROM_DEFAULT,
};

/**
 * enum fman_pcd_kg_next_engine - post-KeyGen dispatch target for a scheme.
 * @FMAN_PCD_KG_NEXT_ENGINE_ENQUEUE: enqueue the frame directly via BMI to the
 *                                   scheme's FQID (the historical default).
 * @FMAN_PCD_KG_NEXT_ENGINE_PLCR:    hand the frame to the policer profile in
 *                                   @policer_profile_id (KGSE_PPC) before the
 *                                   profile's own green/yellow/red NIA decides
 *                                   enqueue-vs-drop. The destination FQID is
 *                                   still taken from the scheme (@default_fqid).
 *
 * Mirrors the KGSE_MODE next-action-NIA encoding (RM 8.7.4): ENQUEUE selects
 * NIA_ENG_BMI|ENQ_FRAME; PLCR selects the policer-engine NIA with the
 * scheme's KGSE_PPC carrying the absolute profile id.
 */
enum fman_pcd_kg_next_engine {
	FMAN_PCD_KG_NEXT_ENGINE_ENQUEUE = 0,
	FMAN_PCD_KG_NEXT_ENGINE_PLCR,
};

/**
 * struct fman_pcd_kg_extract_spec - one extract slot inside a scheme.
 * @src:    where the byte run comes from (frame / parse result / default)
 * @offset: starting byte offset (0..63 for parse result, 0..127 for frame)
 * @size:   number of bytes to extract (1..16); total across all slots must
 *          not exceed the FMan KG generic extract buffer of 36 bytes
 * @mask:   per-byte AND-mask applied before hashing (0xff = no mask)
 *
 * Used to build the IPv4/IPv6 5-tuple key (typical flow: SIP, DIP, proto,
 * SPORT, DPORT - all sourced from FMAN_PCD_KG_EXTRACT_FROM_PARSE_RESULT
 * with the standard FMan parser offsets).
 */
struct fman_pcd_kg_extract_spec {
	enum fman_pcd_kg_extract_from src;
	u8 offset;
	u8 size;
	u8 mask;
};

/**
 * struct fman_pcd_kg_scheme_params - immutable scheme description.
 * @id:         requested scheme id (0..31 on FMan v3); -1 = first free
 * @num_extracts:  count of populated entries in @extracts (1..8)
 * @extracts:   per-slot extract specs
 * @default_fqid: fallback FQID when CC chaining is not used
 * @use_hash:   true = hash extracts and select target via CC; false = direct
 *              FQID via @default_fqid only
 * @next_engine: post-KeyGen dispatch target (enqueue vs policer). Defaults to
 *              FMAN_PCD_KG_NEXT_ENGINE_ENQUEUE (value 0) for callers that
 *              zero-initialise this struct, preserving the historical
 *              enqueue-only behaviour.
 * @policer_profile_id: absolute FMan policer profile id to route through when
 *              @next_engine == FMAN_PCD_KG_NEXT_ENGINE_PLCR; ignored otherwise.
 *
 * Mainline LS1046A FMan v3 silicon has 32 KG schemes (8 per netcfg
 * partition).  Each scheme is single-attach to a port.
 */
struct fman_pcd_kg_scheme_params {
	int id;
	u8 num_extracts;
	struct fman_pcd_kg_extract_spec extracts[8];
	u32 default_fqid;
	bool use_hash;
	enum fman_pcd_kg_next_engine next_engine;
	u8 policer_profile_id;
};

/**
 * fman_pcd_kg_scheme_create() - allocate and program a new KG scheme.
 * @pcd:    PCD subsystem handle from fman_pcd_init()
 * @params: scheme parameters; not retained after the call returns
 *
 * Programs the FMan KGSE_* registers for the chosen scheme id, attaches
 * the scheme to @pcd->kg_schemes, and returns a handle that can be passed
 * to fman_pcd_kg_bind_port() / fman_pcd_kg_attach_cc().
 *
 * Return: handle on success, ERR_PTR(-EBUSY) if @params->id is already in
 * use, ERR_PTR(-EOPNOTSUPP) for an unsupported extract shape.
 */
struct fman_pcd_kg_scheme *
fman_pcd_kg_scheme_create(struct fman_pcd *pcd,
			  const struct fman_pcd_kg_scheme_params *params);

/**
 * fman_pcd_kg_bind_port() - bind a scheme to an FMan ingress port.
 * @scheme:  handle from fman_pcd_kg_scheme_create()
 * @port_id: FMan hardware BMI RX port id from fman_port_get_id() (0x08..0x27)
 *
 * Writes the scheme's match-vector bit for @port_id and updates the
 * port's PCD configuration so that frames classified to this scheme
 * enter the KG hash pipeline.
 *
 * Return: 0 on success, -EINVAL on bad args, -EBUSY if already bound.
 */
int fman_pcd_kg_bind_port(struct fman_pcd_kg_scheme *scheme, u8 port_id);

/**
 * fman_pcd_kg_unbind_port() - unbind a scheme from its hardware port.
 * @scheme: scheme handle from fman_pcd_kg_scheme_create()
 *
 * Exact inverse of fman_pcd_kg_bind_port().  NULL-safe, idempotent.
 *
 * Return: 0 on success; negative errno.
 */
int fman_pcd_kg_unbind_port(struct fman_pcd_kg_scheme *scheme);

/**
 * fman_pcd_kg_port_attach_policer() - route an RX port's existing RSS
 *                                     scheme through a policer profile.
 * @pcd:        PCD handle for the owning FMan (fman_get_pcd()).
 * @hw_port_id: BMI hardware RX port id (0x08-0x0d 1G, 0x10-0x11 10G).
 * @profile_id: relative policer profile id to dispatch frames to.
 *
 * Every FMan RX port is initialised with a single hard-coded RSS-hashing
 * KeyGen scheme (keygen_port_hashing_init()) that all ingress frames are
 * dispatched to.  This reprograms THAT scheme's next-engine in place to
 * the policer profile, preserving its hash spreading and FQID base, so
 * conforming frames still reach the per-flow RX FQs while the policer
 * meters and drops excess.  It deliberately does NOT create a second
 * scheme: the silicon's scheme-select picks the lowest-id scheme bound to
 * the port, so a competing higher-id scheme would never be consulted.
 *
 * Return: 0 on success, -ENODEV if the port has no RSS scheme, or a
 * negative errno from the underlying KGSE_* reprogram.
 */
int fman_pcd_kg_port_attach_policer(struct fman_pcd *pcd, u8 hw_port_id,
				    u8 profile_id);

/**
 * fman_pcd_kg_port_detach_policer() - restore an RX port's RSS scheme to
 *                                     plain BMI-enqueue next-engine.
 * @pcd:        PCD handle for the owning FMan (fman_get_pcd()).
 * @hw_port_id: BMI hardware RX port id used in the matching attach call.
 *
 * Reverse of fman_pcd_kg_port_attach_policer().  The RSS scheme itself is
 * left intact (it is the port's permanent hashing scheme); only its
 * next-engine is reset to direct enqueue.  NULL/-ENODEV-safe.
 *
 * Return: 0 on success or a negative errno.
 */
int fman_pcd_kg_port_detach_policer(struct fman_pcd *pcd, u8 hw_port_id);

/**
 * fman_pcd_kg_attach_cc() - chain a scheme to a Classifier-Continue tree.
 * @scheme: handle from fman_pcd_kg_scheme_create()
 * @cc:     classifier tree from fman_pcd_cc_tree_create()
 *
 * Writes the CC tree's root group-table MURAM offset into KGSE_CCBS;
 * a non-zero CCBS dispatches frames through the CC engine implicitly
 * (HW-proven on FMan v3 - the NIA stays BMI direct-enqueue).
 *
 * Return: 0 on success, -EINVAL on bad args, -ENXIO without KeyGen.
 */
int fman_pcd_kg_attach_cc(struct fman_pcd_kg_scheme *scheme,
			  struct fman_pcd_cc_tree *cc);

/**
 * fman_pcd_kg_port_attach_cc() - graft an RX port's existing RSS scheme
 * onto an installed CC tree.
 * @pcd:          PCD subsystem handle (fman_get_pcd())
 * @hw_port_id:   hardware RX port id (0x08..0x27; eth3 = 0x10)
 * @cc_group_off: MURAM byte offset of the CC root group table
 *                (fman_pcd_cc_static_get_base())
 *
 * In-place reprogram of the port's lowest-id bound KeyGen scheme: the
 * RSS hashing, match vector and base FQID are preserved; KGSE_CCBS is
 * set to @cc_group_off so every frame walks the CC tree first.  A CC
 * miss falls through to the tree's miss action.
 *
 * Return: 0 on success, -ENODEV if the port has no bound scheme,
 * -EINVAL on bad args, -ENXIO without KeyGen.
 */
int fman_pcd_kg_port_attach_cc(struct fman_pcd *pcd, u8 hw_port_id,
			       u32 cc_group_off);

/**
 * fman_pcd_kg_port_attach_cc_l2() - like fman_pcd_kg_port_attach_cc(), but
 * arms the port's scheme for the T-M6-2 B2 bridge FDB L2 composite
 * (PORT_ID|DA|SA|ETYPE, matches cc_pack_key_l2()/CC_KEY_SIZE_L2) instead
 * of the plain 14-byte IP-tuple EKFC composite. No GEC/dual-lane needed:
 * every L2 field is a hard-parser known field with its own EKFC bit.
 * Board-confirmed EKFC value: 0xe4000000 (PORT_ID|MACDST|MACSRC|ETYPE),
 * identical to the live vendor L2/bridge scheme observed on `.106`.
 *
 * Return: same as fman_pcd_kg_port_attach_cc().
 */
int fman_pcd_kg_port_attach_cc_l2(struct fman_pcd *pcd, u8 hw_port_id,
				  u32 cc_group_off);

/**
 * fman_pcd_kg_port_attach_cc_dual() - like fman_pcd_kg_port_attach_cc(),
 * but arms the port's scheme for the 46-byte dual-lane GEC extraction
 * (T-M6-8 VLAN-v6 V6-2, F-236) instead of the plain 16-byte v4 EKFC
 * composite -- required when the CC tree being attached was installed
 * with struct fman_pcd_cc_hw_spec.dual_lane set.
 *
 * Return: same as fman_pcd_kg_port_attach_cc().
 */
int fman_pcd_kg_port_attach_cc_dual(struct fman_pcd *pcd, u8 hw_port_id,
				    u32 cc_group_off);

/**
 * fman_pcd_kg_port_attach_cc_dual_ekfc() - like
 * fman_pcd_kg_port_attach_cc_dual(), but leaves KGSE_EKFC set to
 * KG_SCH_KN_PORT_ID (0x80000000) instead of zeroing it (T-M6-8 VLAN-v6
 * V6-2c, F-238 isolating experiment: does the CC-tree comparator need a
 * real nonzero EKFC known field, not just GEC content, to see a
 * GEC-sourced composite?). Pairs with struct fman_pcd_cc_hw_spec.dual_lane
 * + a tree installed via cc_pack_key_dual_pid()'s 47-byte PORT_ID-prefixed
 * layout -- NOT plain cc_pack_key_dual().
 *
 * Return: same as fman_pcd_kg_port_attach_cc().
 */
int fman_pcd_kg_port_attach_cc_dual_ekfc(struct fman_pcd *pcd, u8 hw_port_id,
					 u32 cc_group_off);

/**
 * fman_pcd_kg_port_attach_oh_cc() - create and bind a catch-all KeyGen
 * scheme routing an O/H port's frames into a CC tree (T-M6-8 Option D
 * phase 1h).
 *
 * Unlike the RX attach_cc family above, which all REPROGRAM an existing
 * scheme (valid only because RX ports always get a default RSS scheme
 * bound during normal fman_port_init()), an O/H port brought up via the
 * debug harness never gets any scheme bound -- this allocates a FRESH
 * one instead. match_vector is left 0 (the documented catch-all
 * convention this driver already uses for policer pass-through schemes),
 * so no key extraction happens; the CC tree's own miss slot (a real
 * hardware enqueue-AD) handles dispatch for every frame.
 *
 * @pcd:           PCD subsystem handle (fman_get_pcd())
 * @hw_port_id:    O/H hardware port id (0x02-0x07)
 * @cc_group_off:  MURAM byte offset of the CC tree root
 *                 (fman_pcd_cc_static_get_base())
 * @scheme_id_out: out param, the allocated scheme id -- keep it to later
 *                 call fman_pcd_kg_port_detach_oh_cc()
 *
 * Return: 0 on success; -EINVAL bad args; -ENXIO no KeyGen; -ENOSPC no
 * free scheme id.
 */
int fman_pcd_kg_port_attach_oh_cc(struct fman_pcd *pcd, u8 hw_port_id,
				  u32 cc_group_off, u8 *scheme_id_out);

/**
 * fman_pcd_kg_port_detach_oh_cc() - reverse of
 * fman_pcd_kg_port_attach_oh_cc(): unbind and free the scheme it created.
 * @pcd:        PCD subsystem handle
 * @scheme_id:  the id returned by fman_pcd_kg_port_attach_oh_cc().
 *              Idempotent -- an already-gone or out-of-range id is a
 *              no-op.
 */
void fman_pcd_kg_port_detach_oh_cc(struct fman_pcd *pcd, u8 scheme_id);

/**
 * fman_pcd_kg_port_detach_cc() - restore an RX port's RSS scheme to the
 * plain BMI-enqueue path (reverse of fman_pcd_kg_port_attach_cc()).
 * @pcd:        PCD subsystem handle
 * @hw_port_id: hardware RX port id (0x08..0x27)
 *
 * Idempotent: a port with no bound scheme is a no-op.
 *
 * Return: 0 on success or if nothing was attached; negative errno.
 */
int fman_pcd_kg_port_detach_cc(struct fman_pcd *pcd, u8 hw_port_id);

/**
 * fman_pcd_kg_port_arm_fe() - arm the FE-VM datapath on a single RX port.
 * @pcd:          PCD subsystem handle
 * @hw_port_id:   hardware RX port id (0x08..0x27)
 * @fe_enter_off: MURAM offset of the FE_ENTER root AD (must equal the
 *                engaged pcd->fe_root_ad_off)
 * @saved_engine: out - the scheme's prior next_engine, for restore
 *
 * Reprograms the port's KGSE scheme to next_engine=CC with
 * KGSE_CCBS = @fe_enter_off and sets the BMI fmbm_rccb (HW-proven
 * KGSE_CCBS approach, patch 0118).  NIA stays BMI direct-enqueue.
 *
 * @programming_started: out - KG state may have been modified
 *
 * Return: 0 on success; negative errno, with state uncertain if
 * programming started.
 */
int fman_pcd_kg_port_arm_fe(struct fman_pcd *pcd, u8 hw_port_id,
			    u32 fe_enter_off, u8 *saved_engine,
			    u32 ekfc, bool *programming_started,
			    const struct fman_pcd_plcr_hw_profile *punt);

/**
 * fman_pcd_kg_port_disarm_fe() - reverse of fman_pcd_kg_port_arm_fe().
 * @pcd:          PCD subsystem handle
 * @hw_port_id:   hardware RX port id (0x08..0x27)
 * @saved_engine: prior next_engine (currently unused; detach restores
 *                the plain BMI-enqueue path unconditionally)
 *
 * Clears the BMI fmbm_rccb and restores the RSS scheme via
 * fman_pcd_kg_port_detach_cc().  Returns 0 or a negative error;
 * an error leaves hardware state uncertain and must not be retried.
 */
int fman_pcd_kg_port_disarm_fe(struct fman_pcd *pcd, u8 hw_port_id,
				u8 saved_engine);


/* ── FE-VM engage/flow API (§10.1) ── */


/* F-094: Structured flow action — replaces raw (key, key_size, enq_off) params.
 * Key is MSB-first EKFC extraction order (SIPDIPPROTOSPORTDPORT).
 */
#define FMAN_FE_FLOW_KEY_MAX   56   /* fits 256B DDR record minus header */
/* F-259: routed FE key = 46-byte dual-lane 5-tuple (F-224) + outer VID (2)
 * + PPPoE session ID (2). The single size for routed tables and keys. */
#define FMAN_PCD_FE_ROUTED_KEY_SIZE 50
/* F-357 (X2): NATPT probe record (opcodes 04 11 51|52 41 01). The word
 * holds flags in [26:24] (24 = TTL/hop limit from the replaced header,
 * 25 = 6to4 TOS copy, 26 = 6to4 template ID), the template length in
 * [23:16] and, for 6to4, the first IPv4 ID in [15:0]. */
#define FMAN_PCD_NATPT_4TO6	1
#define FMAN_PCD_NATPT_6TO4	2
#define FMAN_PCD_NATPT_TMPL_MAX	40
#define FMAN_PCD_NATPT_WORD_MASK	0x07ffffffU
#define FMAN_PCD_NATPT_WORD_TTL	(1U << 24)
#define FMAN_PCD_NATPT_WORD_TPL_ID	(1U << 26)
/* F-358 (W3-3): the FE record emitter builds INSERT_L3_HDR (0x44). */
#define FMAN_PCD_FE_TNL_INSERT	1

struct fman_pcd_fe_flow_action {
	u8   key[FMAN_FE_FLOW_KEY_MAX];
	u8   key_size;
	unsigned long enq_off;		/* ENQ FE MURAM offset for HIT dispatch */
	u32  flags;			/* F-280: low byte = FMAN_PCD_FE_OWNER_* */
	u64  owner_token;		/* F-286: 0 for legacy callers */
	/* F-198 (T-M7-2 S1): tx_fqid!=0 selects the direct-to-wire
	 * INSERT_L2_HDR+ENQUEUE terminal.  MAC order matches Ethernet:
	 * dst=next-hop, src=egress-port; eth_type is host endian. */
	u32  tx_fqid;
	u8   next_hop_mac[6];
	u8   egress_mac[6];
	u16  eth_type;
	/* F-204 (T-M6-1 Phase 2a): ehash table selector. 0 = IPv4 (the
	 * only silicon-dispatched table today); 1 = the dormant IPv6
	 * table (F-140). SEPARATE from hw_port_id, which stays the ingress
	 * FMan port for own-port miss-FQID resolution (F-195). */
	u8   table_idx;
	u8   _rsvd_204[3];
	/* F-241 (0194 ethtool-ntuple ehash bridge): explicit per-record
	 * RX-reinjection FQID for the plain ENQUEUE_PKT terminal (the
	 * ethtool -N action queue). 0 keeps the F-188/F-193 default:
	 * tx_fqid if set (TX terminal), else the port's own miss/default
	 * RX FQID. ask.ko passes 0 everywhere - byte-identical records. */
	u32  rx_fqid;
	/* F-247 (0196): HIT terminal = the EXIT FE (the discard) instead of
	 * the ENQUEUE_PKT. The record's ctx pointer then names the EXIT
	 * singleton (the DEALLOCATE terminal); rx_fqid/tx_fqid are ignored. */
	u8   drop_action;
	/* F-230 (T-M6-7.1): NAT/PAT rewrite. nat_flags==0 => no NAT (record
	 * byte-identical to the plain routed path). Addresses are network
	 * byte order; v4 uses the low 4 bytes of nat_sip/dip. */
	u8   nat_flags;
	u8   nat_sip[16];
	u8   nat_dip[16];
	__be16 nat_sport;
	__be16 nat_dport;
	/* T-M6-8d (ehash-vlan-revival): VLAN pop/push, vendor fill_actions()
	 * mechanism (inline FE-VM opcodes in the same ehash record used for
	 * routing/NAT) instead of the CC-tree+NADEN+HMTD path. vlan_flags==0
	 * => no VLAN edit (record byte-identical to the plain routed path). */
	u8   vlan_flags;
	u16  vlan_ingress_vid;	/* host order; STRIP_ALL_VLAN validation */
	u16  vlan_push_tci;	/* host order; PCP<<13|DEI<<12|VID */
	u16  vlan_push_tpid;	/* host order; outer EtherType, e.g. 0x8100 */
	u16  pppoe_sid;		/* F-261: egress PPPoE session, host order */
	/* F-262: egress IP MTU for the vendor PREEMPTIVE_CHECKS (05) +
	 * ENQUEUE fragmentation context; 0 = no check (byte-identical
	 * record). Only honoured on L2/TX records. */
	u16  egress_mtu;
	/* F-328 (G10 Phase 3): enable 210.10.1 MURAM DSCP->FQID lookup
	 * (word2[31:24] |= DSCP_FQ_MAP_ENABLE 0x01, word2[23:0] = fe_frag_off)
	 * on unmarked flows egressing the port owning the DSCP map. */
	bool dscp_fq_map;
	u8   sec_plcr_pp_no;	/* F-344 (W1-6f): 0x05 pp_no when sec_police */
	bool sec_police;	/* F-344 (W1-6f): 0x05 PREEMPT_POLICE_PKT */
	/* F-358 (W3-3): INSERT_L3_HDR (0x44) outer header; 0 = no tunnel,
	 * 1 = 4o6 (40 B IPv6 header), 2 = 6o4 (20 B IPv4 header). */
	u8   tnl_type;
	u8   tnl_hdr_len;
	u8   tnl_hdr[40];
	/* F-350 (W3-2): optional outer S-tag for 2-tag QinQ push (0 = single-tag). */
	u16  vlan_push_tci2;
	u16  vlan_push_tpid2;
	/* F-350 (W3-1): set INSERT_VLAN_HDR bit 30 (DSCP->PCP MURAM lookup). */
	bool dscp_pcp_map;
	/* F-354 (W3-1): egress hw port id; bit 30 needs the PCP map owner. */
	u8   dscp_pcp_port;
	/* F-357 (X2): NATPT lab probe; tx_fqid only, no other edit. */
	u8   natpt_dir;		/* F-357: FMAN_PCD_NATPT_4TO6/_6TO4, 0 = none */
	u8   natpt_tmpl_len;	/* F-357: 40 (4to6) or 20 (6to4) */
	u32  natpt_word;	/* F-357: host-order NATPT parameter word */
	u8   natpt_tmpl[FMAN_PCD_NATPT_TMPL_MAX];	/* F-357: output L3 header */
};

/* T-M6-8d: vlan_flags bits, mirroring ask.ko's ASK_VLANF_*. */
#define FMAN_PCD_VLANF_POP	(1u << 0)
#define FMAN_PCD_VLANF_PUSH	(1u << 1)
/* F-260: strip an ingress PPPoE session header (STRIP_PPPoE_HDR 0x14). */
#define FMAN_PCD_VLANF_PPPOE_STRIP	(1u << 2)
/* F-261: insert an egress PPPoE session header (INSERT_PPPoE_HDR 0x43). */
#define FMAN_PCD_VLANF_PPPOE_INSERT	(1u << 3)
/* F-268: bridge record (B7b): with POP or PUSH, no TTL/hop-limit
 * decrement and ENQUEUE mtu 0xffff (vendor fill_bridge_actions). */
#define FMAN_PCD_VLANF_BRIDGE	(1u << 4)
/* F-342 (W1-6a): IPsec outbound LAN->SEC skips pre-SEC fragmentation
 * (word2[31:24] |= 0x08 FRAG_DISABLE) while keeping 05 DF=1 PMTUD punt. */
#define FMAN_PCD_VLANF_FRAG_DISABLE	(1u << 5)
/* F-342 (W1-6a): O/H port outbound ESP record (bare ENQUEUE_PKT, no L2
 * rewrite) enables post-SEC hardware fragmentation to egress_mtu. */
#define FMAN_PCD_VLANF_OH_FRAG		(1u << 6)
/* F-343 (W1-6c): internal NAT-T inbound 0x06+0x17+0x03 record marker. */
#define FMAN_PCD_VLANF_NATT_INBOUND	(1u << 7)

/* VLAN rewrite parameters threaded into the ehash record emitter, the
 * vlan-equivalent of struct fman_pcd_nat_params below. */
struct fman_pcd_vlan_params {
	u8  flags;		/* FMAN_PCD_VLANF_* */
	u16 ingress_vid;
	u16 push_tci;
	u16 push_tpid;
	u16 pppoe_sid;		/* F-261: INSERT_PPPoE_HDR session, host order */
	u16 egress_mtu;		/* F-262: 05 + ENQ mtu/bpid/word2; 0 = none */
	bool dscp_fq_map;	/* F-328: ENQ word2 |= DSCP_FQ_MAP_ENABLE */
	__be32 natt_spi;	/* F-343: initial SPI for slot 0 */
	u8  sec_plcr_pp_no;	/* F-344: 0x05 PREEMPT_POLICE_PKT profile */
	bool sec_police;	/* F-344: set OpMask |= 0x04 */
	u8  tnl_type;		/* F-358 (W3-3): 1 = 4o6, 2 = 6o4 */
	u8  tnl_hdr_len;	/* F-358: 40 (4o6) or 20 (6o4) */
	u8  tnl_hdr[40];	/* F-358: outer header template */
	u16 push_tci2;		/* F-350 (W3-2): outer S-tag TCI */
	u16 push_tpid2;		/* F-350 (W3-2): outer S-tag TPID (0 = single) */
	bool dscp_pcp_map;	/* F-350 (W3-1): INSERT_VLAN_HDR bit 30 */
	u8   natpt_dir;		/* F-357: FMAN_PCD_NATPT_4TO6/_6TO4, 0 = none */
	u8   natpt_tmpl_len;	/* F-357: 40 (4to6) or 20 (6to4) */
	u32  natpt_word;	/* F-357: host-order NATPT parameter word */
	u8   natpt_tmpl[FMAN_PCD_NATPT_TMPL_MAX];	/* F-357: output L3 header */
};

/* F-230: NAT rewrite parameters threaded into the ehash record emitter.
 * flags bits mirror ask.ko ASK_NATF_*: SNAT=1, DNAT=2, SPAT=4, DPAT=8. */
#define FMAN_PCD_NATF_SNAT	(1u << 0)
#define FMAN_PCD_NATF_DNAT	(1u << 1)
#define FMAN_PCD_NATF_SPAT	(1u << 2)
#define FMAN_PCD_NATF_DPAT	(1u << 3)
struct fman_pcd_nat_params {
	u8     flags;
	bool   is_v6;
	u8     sip[16];
	u8     dip[16];
	__be16 sport;
	__be16 dport;
};

int fman_pcd_fe_engage(struct fman *fm, u8 hw_port_id,
			 u32 enq_fqid);

/* F-255 (T-M6-2 B1): per-port FE key profile. A port has one KeyGen scheme,
 * hence one key format and one per-port ehash table; the profile selects
 * it. fman_pcd_fe_engage() == ROUTED. Re-engaging an armed port with a
 * different profile returns -EBUSY (disengage first). */
enum fman_pcd_fe_profile {
	FMAN_PCD_FE_PROFILE_ROUTED = 0,	/* 46B dual-lane IPv4/IPv6 5-tuple */
	FMAN_PCD_FE_PROFILE_L2_DA  = 1,	/* 16B DA + SA + TCI + EtherType (bridge flows) */
	FMAN_PCD_FE_PROFILE_NR
};
#define FMAN_PCD_FE_L2_DA_KEY_SIZE	16	/* DA(6)+SA(6)+TCI(2)+EtherType(2), plan §13.32 */
int fman_pcd_fe_engage_profile(struct fman *fm, u8 hw_port_id,
			       u32 enq_fqid, enum fman_pcd_fe_profile profile);
/* F-352: request ehash-MISS policing when the routed profile first arms. */
int fman_pcd_fe_engage_routed_punt(struct fman *fm, u8 port_id,
				  const struct fman_pcd_plcr_hw_profile *punt);
int fman_pcd_fe_punt_read_counters(struct fman *fm, u8 port_id, u8 *profile_id,
				  u32 *green, u32 *yellow, u32 *red);
int fman_pcd_fe_disengage(struct fman *fm, u8 hw_port_id);	/* F-289 */
/* F-339: flow table on an O/H port; start() does it all for an unused one. */
int fman_pcd_fe_oh_start(struct fman *fm, u8 hw_port_id, u32 miss_fqid, u32 *channel);
struct fman_pcd_fe_class_cfg;
int fman_pcd_fe_oh_start_with_class(struct fman *fm, u8 hw_port_id, u32 miss_fqid,
				    const struct fman_pcd_fe_class_cfg *cls_cfg,
				    u8 *cls_idx_out, u32 *channel);
int fman_pcd_fe_oh_attach(struct fman *fm, u8 hw_port_id, u32 miss_fqid);
int fman_pcd_fe_oh_detach(struct fman *fm, u8 hw_port_id);
u32 fman_pcd_fe_oh_discards(struct fman *fm, u8 hw_port_id);
int fman_pcd_port_icid(struct fman *fm, u8 hw_port_id);
int fman_pcd_fe_disengage_prepared(struct fman *fm, u8 hw_port_id,
				    int (*prepare)(void *), void *data);
int fman_pcd_fe_flow_add(struct fman *fm, u8 hw_port_id,
			 const struct fman_pcd_fe_flow_action *action);
int fman_pcd_fe_flow_del(struct fman *fm, u8 hw_port_id,
			 const u8 *key, u8 key_size);
/* F-280: ehash record owner, carried in fman_pcd_fe_flow_action.flags.
 * A key held by one owner is refused (-EEXIST) to the others and only its
 * owner can delete it; a same-owner re-insert keeps the F-219 eviction.
 * fman_pcd_fe_flow_del() deletes as FMAN_PCD_FE_OWNER_FDO. */
#define FMAN_PCD_FE_OWNER_MASK		0xffU
#define FMAN_PCD_FE_OWNER_FDO		0x00U	/* fdo.ko, legacy */
#define FMAN_PCD_FE_OWNER_ASK		FMAN_PCD_FE_OWNER_FDO
#define FMAN_PCD_FE_OWNER_FLOWER	0x01U	/* 0198 tc-flower */
#define FMAN_PCD_FE_OWNER_NTUPLE	0x02U	/* 0194 ethtool ntuple */
#define FMAN_PCD_FE_OWNER_WGFP		0x03U	/* dpaa_wgfp */
#define FMAN_PCD_FE_OWNER_DEBUGFS	0x04U	/* reserved for debugfs */
int fman_pcd_fe_flow_del_owner(struct fman *fm, u8 hw_port_id,
			       const u8 *key, u8 key_size, u32 owner);
u64 fman_pcd_fe_alloc_token(void);
int fman_pcd_fe_flow_del_identified(struct fman *fm, u8 hw_port_id,
				    const u8 *key, u8 key_size, u32 owner,
				    u64 owner_token);
unsigned int fman_pcd_ehash_sync_wedged_count(void);

/* F-242 (0194): return the ingress port's own v4 ehash-table key
 * size (14 = single-lane 5-tuple, 46 = dual-lane family format),
 * or -ENODEV when the port has no table. Record keys must match
 * this size or the walker never compares them. */
int fman_pcd_fe_ehash_keysize(struct fman *fm, u8 hw_port_id);
/* F-228 (T-M8-3): read one flow's silicon packet/byte counters by key. */
int fman_pcd_fe_flow_get_stats(struct fman *fm, u8 hw_port_id,
			       const u8 *key, u8 key_size,
			       u64 *packets, u64 *bytes, u32 *timestamp);
int fman_pcd_fe_flow_get_stats_identified(struct fman *fm, u8 hw_port_id,
					  const u8 *key, u8 key_size,
					  u32 owner, u64 owner_token,
					  u64 *packets, u64 *bytes,
					  u32 *timestamp);
/* F-315: report (owner token, packets, bytes) of every record owned by @owner in up to @budget
 * records, resuming at *@cursor ((table index << 16) | bucket; start at 0). Returns 1 when the pass
 * wrapped (cursor back at 0), 0 when more remains, -EINVAL on bad arguments. @fn runs under the
 * driver's stats spinlock: it must not sleep and must not call back into the FMan PCD API. */
typedef void (*fman_pcd_fe_stats_fn)(void *arg, u64 owner_token, u64 packets, u64 bytes);
int fman_pcd_fe_stats_scan(struct fman *fm, u32 owner, u32 *cursor, u32 budget,
			   fman_pcd_fe_stats_fn fn, void *arg);

/* F-109: Return the MURAM offset of the first ENQ FE object, or 0 if
 * the FE pool is not engaged.  Replaces debugfs fe_enq parsing. */
unsigned long fman_pcd_fe_enq_get_offset(struct fman *fm);

/*
 * F-266: control punt (ask.ko tcp_ctl_punt, ttl_punt). A soft-parser program
 * sends the selected frames of an armed RX port to its default FQ instead of
 * KeyGen/FE. fman_pcd_ctl_punt_set() makes the port match @mask; 0 disarms
 * it, and the last disarm restores the parser code words.
 */
#define FMAN_PCD_PUNT_TCP_CTL	0x1	/* TCP SYN/FIN/RST */
#define FMAN_PCD_PUNT_TTL	0x2	/* IPv4 TTL / IPv6 hop limit <= 1 */
#define FMAN_PCD_PUNT_ALL	(FMAN_PCD_PUNT_TCP_CTL | FMAN_PCD_PUNT_TTL)
int fman_pcd_ctl_punt_set(struct fman *fm, u8 hw_port_id, u32 mask);

/*
 * F-323 (G4 multi-table dispatch): attach per-port secondary ehash class
 * tables (rows 1..FMAN_PCD_FE_MAX_CLASSES inside scaffold_gro) dispatched
 * by soft-parser $nia = 0x480300 | scheme_id from a dedicated HXS slot.
 * Row 0 remains the primary routed/L2 table.
 */
#define FMAN_PCD_FE_MAX_CLASSES		3
#define FMAN_PCD_FE_CLASS_CODE_MAX	16
#define FMAN_PCD_FE_CLASS_MAC_MAX	2
#define FMAN_PCD_FE_CLASS_MAC_WORDS	9
#define FMAN_PCD_FE_L2_DA_EKFC		0x74000000U
struct fman_pcd_fe_class_cfg {
	u8   hxs_slot;			/* parser HXS slot (0..15), e.g. 0=ETH, 11=UDP, 12=IPsec */
	u8   key_size;			/* 1..56 bytes */
	u32  hash_mask;			/* power-of-2 minus 1, <= 0x7fff */
	u8   hash_shift;		/* 0..3 */
	bool custom_gec;		/* true: program gec[0..7] + ekfc; false: ekfc only */
	u32  ekfc;
	u32  gec[8];
	u8   code_words;		/* 0 = built-in direct-dispatch/MAC-filter; else 1..16 */
	u8   patch_word_idx;		/* custom code word to OR scheme_id into; 0xff = none */
	u32  code[FMAN_PCD_FE_CLASS_CODE_MAX];
	/* F-324 (G5b): ETH HXS (slot 0) DA-MAC exclusion filter (1..2 unicast MACs). */
	u8   mac_exclude_cnt;
	u8   mac_exclude[FMAN_PCD_FE_CLASS_MAC_MAX][6];
};
int fman_pcd_fe_class_attach(struct fman *fm, u8 hw_port_id,
			     const struct fman_pcd_fe_class_cfg *cfg,
			     u8 *class_idx_out);
int fman_pcd_fe_class_detach(struct fman *fm, u8 hw_port_id, u8 class_idx);
int fman_pcd_fe_class_update_macs(struct fman *fm, u8 hw_port_id,
				  u8 class_idx, const u8 macs[][6],
				  u8 mac_cnt);
int fman_pcd_fe_class_stats(struct fman *fm, u8 hw_port_id, u8 class_idx,
			    u8 *scheme_id_out, u32 *spc_out);
int fman_pcd_fe_class_flow_del_identified(struct fman *fm, u8 hw_port_id,
					  u8 class_idx, const u8 *key,
					  u8 key_size, u32 owner,
					  u64 owner_token);
int fman_pcd_fe_class_flow_get_stats_identified(struct fman *fm, u8 hw_port_id,
						u8 class_idx, const u8 *key,
						u8 key_size, u32 owner,
						u64 owner_token,
						u64 *packets, u64 *bytes,
						u32 *timestamp);

#define FMAN_PCD_FE_NATT_MAX_SPI	16

int fman_pcd_fe_natt_add(struct fman *fm, u8 hw_port_id, u8 table_idx,
			 const u8 *key, u8 key_size, u32 owner,
			 u64 owner_token, __be32 spi, u32 sec_fqid,
			 u8 *slot_out);
int fman_pcd_fe_natt_del(struct fman *fm, u8 hw_port_id, u8 table_idx,
			 const u8 *key, u8 key_size, u32 owner,
			 u64 owner_token, u8 slot);


/**
 * fman_pcd_kg_scheme_destroy() - tear down a previously created scheme.
 * @scheme: handle from fman_pcd_kg_scheme_create().  NULL-safe.
 *
 * Detaches all port bindings, clears the KGSE_* registers, removes the
 * scheme from @pcd->kg_schemes, and frees the handle.
 */
void fman_pcd_kg_scheme_destroy(struct fman_pcd_kg_scheme *scheme);


/*
 * Static Coarse-Classifier (CC) install surface (spec sec 5.4).
 *
 * The dpaa1 CC steering API exported from the dpaa driver
 * (fman_cc_tree_install() in dpaa_fman_caps.c) consumes a host-endian
 * 5-tuple key/tree shape that is module-private to fsl_dpa.ko. To program
 * the FMan CC silicon (which lives in fsl_dpaa_fman.ko alongside the MURAM
 * allocator) without a circular include, dpaa_fman_caps.c normalises its
 * host-endian struct fman_cc_static_tree into the neutral, already
 * big-endian-ready descriptor below and hands it to the fman-side installer.
 *
 * A field participates in the match iff its mask word is non-zero. All
 * multi-byte fields here are FMan big-endian (the dpaa-side translator does
 * the host->BE conversion); the install body copies them verbatim into the
 * MURAM match-key record.
 */

/* Bounds mirror FMAN_CC_MAX_STATIC_KEYS in dpaa_fman_caps.h (kept in sync
 * by review; the install body re-checks num_keys against this). Raised
 * 32 -> 64 2026-08-31, T-M6-8 VLAN throughput investigation.
 */
#define FMAN_PCD_CC_HW_MAX_KEYS	64

/* Match-key field-presence bitmask for struct fman_pcd_cc_hw_key.present. */
#define FMAN_PCD_CC_HW_F_ETHERTYPE	BIT(0)
#define FMAN_PCD_CC_HW_F_PROTO		BIT(1)
#define FMAN_PCD_CC_HW_F_SRC_IP		BIT(2)
#define FMAN_PCD_CC_HW_F_DST_IP		BIT(3)
#define FMAN_PCD_CC_HW_F_SRC_PORT	BIT(4)
#define FMAN_PCD_CC_HW_F_DST_PORT	BIT(5)
#define FMAN_PCD_CC_HW_F_IPV6		BIT(6)
/* T-M6-2 (2026-09-10, B0, dormant): L2 bridge FDB match key.  Presence bit +
 * byte slot only -- no packer emits this yet (cc_pack_key()/_v6()/_dual()
 * are all untouched) and no caller sets it, so every existing key stays
 * byte-identical.  The final match-key layout (DA-only vs the vendor's
 * PORT_ID|DA|SA|ETYPE composite) is an open silicon question
 * (plans/ASK2-BRIDGE-OFFLOAD-PLAN.md §8.1) to be resolved via the
 * hash_probe/fe_scaffold oracle before a bridge-specific packer is written
 * in B1/B2; this field exists now so that work has a normalised struct slot
 * to target instead of also needing a header patch.
 */
#define FMAN_PCD_CC_HW_F_MAC_DST	BIT(7)
/* T-M6-2 (2026-09-15, B1): source MAC, completing the vendor 15-byte
 * PORT_ID|DA|SA|ETYPE bridge FDB match key alongside the existing
 * FMAN_PCD_CC_HW_F_MAC_DST (B0) and FMAN_PCD_CC_HW_F_ETHERTYPE (already
 * present above, reused as-is -- no new ethertype field needed). Board-
 * confirmed 2026-09-14: live .106 KeyGen scheme 11 (EKFC 0xe4000000 =
 * PORT_ID|MACDST|MACSRC|ETYPE, the vendor's own L2/bridge classification
 * scheme, by far the highest live-traffic scheme observed) has a
 * group-table row keysize field of 15, matching PORT_ID(1)+DA(6)+SA(6)+
 * ETYPE(2) exactly -- resolves the "open silicon question" B0's comment
 * above flagged. Presence bit + byte slot only, same as B0's MAC_DST: no
 * packer emits this yet.
 */
#define FMAN_PCD_CC_HW_F_MAC_SRC	BIT(8)

/**
 * struct fman_pcd_cc_hw_key - one normalised CC match key (FMan BE layout).
 * @present:      bitmask of FMAN_PCD_CC_HW_F_* fields that participate
 * @ethertype_be: L2 EtherType, FMan big-endian
 * @proto:        L4 protocol (IANA), single byte
 * @src_ip_be:    IPv4 source (BE) when !FMAN_PCD_CC_HW_F_IPV6
 * @dst_ip_be:    IPv4 dest   (BE)
 * @src_ip_mask_be: per-byte AND mask for @src_ip_be, same BE byte order.
 *                The CC match row ANDs both the extracted composite and the
 *                stored key with this mask before comparing (RM 8.7.4.2),
 *                so any byte pattern is valid, not just 0x00/0xff per byte -
 *                a real prefix mask (e.g. 255.255.255.0) works.
 * @dst_ip_mask_be: per-byte AND mask for @dst_ip_be, same BE byte order
 * @src_ip6:      IPv6 source (16 bytes, network order)
 * @dst_ip6:      IPv6 dest   (16 bytes, network order)
 * @src_port_be:  L4 source port (BE)
 * @dst_port_be:  L4 dest   port (BE)
 * @dst_mac:      L2 destination MAC (6 bytes, network order).  Valid only
 *                when FMAN_PCD_CC_HW_F_MAC_DST is set.  T-M6-2 bridge FDB
 *                match key; dormant until a bridge key packer exists (B1).
 * @src_mac:      L2 source MAC (6 bytes, network order).  Valid only when
 *                FMAN_PCD_CC_HW_F_MAC_SRC is set.  T-M6-2 bridge FDB match
 *                key, completes the PORT_ID|DA|SA|ETYPE composite with
 *                @dst_mac and @ethertype_be.
 * @target_qband: qband to steer matching frames to (validated by caller);
 *                informational when @target_fqid is 0 (fall-through)
 * @target_fqid:  target frame-queue id for matching frames.  Non-zero =
 *                the leaf AD encodes the REAL RM 8.7.4.3 hardware
 *                enqueue-AD and a silicon HIT enqueues directly to this
 *                FQ (per-key FQ steering).  0 = the DUT-validated soft
 *                fall-through encoding: the frame proceeds to the normal
 *                scheme dispatch (hashed RX FQs).  The dpaa flavor layer
 *                owns the qband->FQID resolution.
 * @hm_handle:    HM node MURAM handle (HMTD offset) to chain after match
 *                (0 = none).  Honoured only with a non-zero @target_fqid
 *                (the NADEN walk needs a post-manip enqueue target).
 */
struct fman_pcd_cc_hw_key {
	u32 present;
	u16 ethertype_be;
	u8  proto;
	u8  src_ip6[16];
	u8  dst_ip6[16];
	u32 src_ip_be;
	u32 dst_ip_be;
	u32 src_ip_mask_be;
	u32 dst_ip_mask_be;
	u16 src_port_be;
	u16 dst_port_be;
	u8  dst_mac[6];
	u8  src_mac[6];
	u16 target_qband;
	u32 target_fqid;
	u32 hm_handle;
};

/**
 * struct fman_pcd_cc_hw_spec - a port's complete normalised static CC tree.
 * @num_keys:    number of valid entries in @keys (0..FMAN_PCD_CC_HW_MAX_KEYS)
 * @miss_qband:  qband for frames matching no key
 * @miss_fqid:   FQID for frames matching no key; non-zero = hardware
 *               enqueue-AD in the miss slot (steers ALL non-matching
 *               traffic - use deliberately), 0 = miss traffic stays on
 *               the port's existing RSS path (the default)
 * @miss_fe_off: FE_ENTER AD MURAM offset for the unified CC-fronted model;
 *               non-zero copies the four-word FE_ENTER AD into the trailing
 *               miss row before the tree is published, so CC misses continue
 *               through the enhanced-external-hash routed/NAT path. 0 keeps
 *               the legacy miss_fqid/RSS behaviour.
 * @keys:        evaluated in order; first match wins
 */
struct fman_pcd_cc_hw_spec {
	u16 num_keys;
	u16 miss_qband;
	u32 miss_fqid;
	u32 miss_fe_off;
	struct fman_pcd_cc_hw_key keys[FMAN_PCD_CC_HW_MAX_KEYS];
	bool dual_lane;	/* T-M6-8 VLAN-v6 V6-2: use the 46-byte family-
			 * discriminated dual-lane key (cc_pack_key_dual(),
			 * CC_KEY_SIZE_DUAL) instead of the plain 16-byte v4
			 * key (cc_pack_key(), CC_KEY_SIZE) -- and skip the
			 * FMAN_PCD_CC_HW_F_IPV6 rejection loop. False for
			 * every existing caller, so the shipped v4-only VLAN
			 * CC-tree path is byte-identical. The port's KeyGen
			 * scheme must separately be armed via
			 * fman_pcd_kg_port_attach_cc_dual() (not the plain
			 * fman_pcd_kg_port_attach_cc()) or the extracted key
			 * width won't match what this tree compares.
			 */
	bool dual_lane_pid;	/* T-M6-8 VLAN-v6 V6-2c: like @dual_lane, but
				 * packs the 47-byte PORT_ID-prefixed layout
				 * (cc_pack_key_dual_pid(), CC_KEY_SIZE_DUAL_PID)
				 * for use with a scheme armed via
				 * fman_pcd_kg_port_attach_cc_dual_ekfc(). Ignored
				 * unless @dual_lane is also set; @dual_lane alone
				 * (this false) keeps the plain 46-byte
				 * cc_pack_key_dual() path byte-identical.
				 */
	bool bridge_l2;	/* T-M6-2 B2: use the 15-byte PORT_ID|DA|SA|ETYPE
			 * bridge FDB key (cc_pack_key_l2(), CC_KEY_SIZE_L2)
			 * for every key in this tree, instead of the plain
			 * IP-oriented packers. Mutually exclusive with
			 * @dual_lane in practice (a tree is either all-IP or
			 * all-L2, mirroring how @dual_lane itself works) --
			 * not enforced here, caller's responsibility, same as
			 * every other @*_lane combination. False for every
			 * existing caller, so every existing CC tree stays
			 * byte-identical. The port's KeyGen scheme must
			 * separately be armed for the L2 extraction (B2/B3),
			 * or the extracted key width/content won't match what
			 * this tree compares.
			 */
};

/**
 * fman_pcd_cc_static_install() - program a static CC tree into MURAM.
 * @pcd:     PCD subsystem handle (fman_get_pcd(fm))
 * @port_id: FMan port id (1..10 on LS1046A) this tree serves
 * @hw:      normalised, BE-ready static tree spec
 *
 * Allocates a MURAM match-key table + action-descriptor (AD) table, encodes
 * each key's CONT_LOOKUP AD per LS1046A RM 8.7.4.1, writes the tree
 * group-table[0] entry, records per-port state on pcd->cc_trees, and returns
 * 0. Re-installing on a port that already has a tree first tears the old one
 * down (idempotent rebuild — the static/commit lifecycle). On any MURAM or
 * validation failure no partial state is left installed.
 *
 * Return: 0 on success; -EINVAL bad args; -ENOSPC MURAM exhausted; -EBUSY
 * concurrent install race.
 */
struct fman_port;

int fman_pcd_cc_static_install(struct fman_pcd *pcd, u8 port_id,
			       const struct fman_pcd_cc_hw_spec *hw);

/**
 * fman_pcd_port_ensure_params_page() - FM_CTL ctrl-params page bringup (0116)
 *
 * Allocate + program the per-port 256-byte FM_CTL control-parameters page
 * (FMBM_RGPR) that the AC 0x28 PRE_BMI_ENQ_FRAME ucode - the mandatory CC
 * result-AD exit on A006675/SW006 silicon - consumes.  Must be called
 * before fman_port_set_cc_base() on every CC install; idempotent (one
 * page per port, kept for the port lifetime).  Returns 0 on success.
 */
int fman_pcd_port_ensure_params_page(struct fman_pcd *pcd,
				     struct fman_port *port);

/**
 * fman_pcd_cc_static_get_base() - fetch a port's installed CC tree MURAM base.
 * @pcd:          PCD subsystem handle
 * @port_id:      FMan port id whose installed tree to query
 * @cc_muram_off: out param - RAW MURAM byte offset of the tree root (no >>4)
 *
 * The offset is suitable for writing into the BMI RX port FMBM_RCCB register
 * via fman_port_set_cc_base() (board patch 0105) - the productive port-bind
 * that points the silicon datapath at the installed static CC tree.
 *
 * Returns 0 on success, -EINVAL on bad arguments, -ENODEV if no tree installed.
 */
int fman_pcd_cc_static_get_base(struct fman_pcd *pcd, u8 port_id,
				u32 *cc_muram_off);

/**
 * fman_pcd_cc_static_destroy() - tear down a port's static CC tree.
 * @pcd:     PCD subsystem handle
 * @port_id: FMan port id whose tree to remove. No-op if none installed.
 *
 * Frees the MURAM tables, unlinks per-port state, returns nothing.
 */
void fman_pcd_cc_static_destroy(struct fman_pcd *pcd, u8 port_id);

/**
 * fman_pcd_cc_bridge_key_add() - add/update a bridge FDB DA-match leaf.
 * @spec:         caller-owned per-port shadow tree (host memory only)
 * @dst_mac:      destination MAC of the FDB entry (6 bytes, network order)
 * @target_fqid:  egress port's TX FQ to enqueue a DA match to
 * @miss_fe_off:  FE_ENTER AD MURAM offset for @spec's miss row (see
 *                struct fman_pcd_cc_hw_spec.miss_fe_off)
 *
 * T-M6-2 B1: host-side only. Builds/updates @spec in memory; does not
 * touch MURAM or hardware. A subsequent fman_pcd_cc_static_install(pcd,
 * port_id, spec) (caller's responsibility, not this function's) is what
 * actually programs silicon. Idempotent: an existing entry for @dst_mac
 * has its @target_fqid refreshed in place rather than duplicated.
 *
 * Returns 0 on success, -EINVAL on bad arguments, -ENOSPC if @spec is full
 * (FMAN_PCD_CC_HW_MAX_KEYS).
 */
int fman_pcd_cc_bridge_key_add(struct fman_pcd_cc_hw_spec *spec,
			       const u8 dst_mac[6], u32 target_fqid,
			       u32 miss_fe_off);

/**
 * fman_pcd_cc_bridge_key_remove() - remove a bridge FDB DA-match leaf.
 * @spec:    caller-owned per-port shadow tree (host memory only)
 * @dst_mac: destination MAC of the FDB entry to remove
 *
 * T-M6-2 B1: host-side only, mirrors fman_pcd_cc_bridge_key_add(). Removes
 * the matching entry and compacts @spec->keys[] so the valid range stays
 * @spec->keys[0 .. num_keys). Does not touch MURAM or hardware.
 *
 * Returns 0 on success, -EINVAL on bad arguments, -ENOENT if @dst_mac was
 * not present.
 */
int fman_pcd_cc_bridge_key_remove(struct fman_pcd_cc_hw_spec *spec,
				  const u8 dst_mac[6]);

/* R4c: MURAM offset of the engaged FE_ENTER root AD (0 if not engaged). */
unsigned long fman_pcd_fe_root_get_offset(struct fman *fm);


/*
 * Header-Manipulation (HM) install surface (spec sec 5.5).
 *
 * The dpaa1 HM steering API exported from the dpaa driver
 * (fman_hm_node_install() in dpaa_fman_caps.c) consumes a host-endian
 * ordered-op-list (struct fman_hm_spec) that is module-private to
 * fsl_dpa.ko. To program the FMan HMTD/HMCT silicon (which lives in
 * fsl_dpaa_fman.ko alongside the MURAM allocator) without a circular
 * include, dpaa_fman_caps.c normalises its host-endian struct fman_hm_spec
 * into the neutral, big-endian-ready descriptor below and hands it to the
 * fman-side installer.  Multi-byte fields here carry host values that the
 * silicon-programming layer assembles and writes big-endian via
 * iowrite32be (see fman_pcd_manip.c).
 */

#define FMAN_PCD_HM_HW_MAX_OPS	8
#define FMAN_PCD_HM_INSRT_GENERIC_MAX	32

/**
 * enum fman_pcd_hm_hw_op_type - one ordered header-manip operation kind.
 * @FMAN_PCD_HM_HW_OP_VLAN_STRIP:  remove one VLAN tag at L2 offset 12
 * @FMAN_PCD_HM_HW_OP_VLAN_INSERT: insert one VLAN tag at L2 offset 12
 * @FMAN_PCD_HM_HW_OP_MPLS_PUSH:   push one MPLS label entry at offset 14
 * @FMAN_PCD_HM_HW_OP_MPLS_POP:    pop  one MPLS label entry at offset 14
 *
 * Values mirror enum fman_hm_op_type in dpaa_fman_caps.h (kept in sync by
 * review; the dpaa-side translator maps one-to-one).
 */
enum fman_pcd_hm_hw_op_type {
	FMAN_PCD_HM_HW_OP_VLAN_STRIP	= 0,
	FMAN_PCD_HM_HW_OP_VLAN_INSERT	= 1,
	FMAN_PCD_HM_HW_OP_MPLS_PUSH	= 2,
	FMAN_PCD_HM_HW_OP_MPLS_POP	= 3,
	FMAN_PCD_HM_HW_OP_RMV_ETHERNET	= 4,
	FMAN_PCD_HM_HW_OP_INSRT_GENERIC	= 5,
	FMAN_PCD_HM_HW_OP_IPV4_FORWARD	= 6,
	FMAN_PCD_HM_HW_OP_IPV6_FORWARD	= 7,
};

/**
 * struct fman_pcd_hm_hw_op - one normalised HM operation (host values).
 * @type:        which operation (enum fman_pcd_hm_hw_op_type)
 * @vlan_insert: VLAN-insert params (valid iff type == VLAN_INSERT)
 * @mpls_push:   MPLS-push  params (valid iff type == MPLS_PUSH)
 *
 * VLAN_STRIP / MPLS_POP carry no params (fixed offset/size).  The encoder
 * in fman_pcd_manip.c assembles the inline payload words from these host
 * fields and writes them big-endian into the HMCT.
 */
struct fman_pcd_hm_hw_op {
	enum fman_pcd_hm_hw_op_type type;
	union {
		struct {
			u16 tpid_be;	/* host TPID, e.g. 0x8100 */
			u16 vid;	/* 12-bit VLAN id */
			u8  pcp;	/* 3-bit priority */
		} vlan_insert;
		struct {
			u32 label;	/* 20-bit MPLS label */
			u8  tc;	/* 3-bit traffic class */
			u8  s;	/* bottom-of-stack bit */
			u8  ttl;	/* time-to-live */
		} mpls_push;
		struct {
			u8 size;	/* new-header bytes (1..32) */
			u8 hdr[FMAN_PCD_HM_INSRT_GENERIC_MAX];
		} insrt_generic;
		struct {
			u8 dec_ttl;	/* nonzero: decrement IPv4 TTL */
			u8 l4_csum;	/* nonzero: recompute L3+L4 checksums */
		} ipv4_forward;
		struct {
			u8 dec_hl;	/* nonzero: decrement IPv6 Hop Limit */
		} ipv6_forward;
	};
};

/**
 * struct fman_pcd_hm_hw_spec - a complete ordered HM op list.
 * @num_ops: number of valid entries in @ops (1..FMAN_PCD_HM_HW_MAX_OPS)
 * @ops:     applied in array order at runtime
 */
struct fman_pcd_hm_hw_spec {
	u8 num_ops;
	struct fman_pcd_hm_hw_op ops[FMAN_PCD_HM_HW_MAX_OPS];
};

/**
 * fman_pcd_hm_install() - program one ordered-op-list HM node into MURAM.
 * @pcd:     PCD subsystem handle (fman_get_pcd(fm))
 * @port_id: FMan port id this node is installed for
 * @spec:    neutral, big-endian-ready op list
 * @handle:  on success, receives the HMTD MURAM byte offset (the opaque
 *           handle for fman_pcd_hm_destroy() and a CC action's hm_handle)
 *
 * Return: 0 on success (writes @handle); negative errno on failure.
 */
int fman_pcd_hm_install(struct fman_pcd *pcd, u8 port_id,
			const struct fman_pcd_hm_hw_spec *spec, u32 *handle);

/**
 * fman_pcd_hm_destroy() - tear down one HM node by handle.
 * @pcd:     PCD subsystem handle
 * @port_id: FMan port id (matched against the node for safety)
 * @handle:  the HMTD MURAM offset returned by fman_pcd_hm_install()
 *
 * Idempotent: a handle matching no live node is a no-op returning 0.
 *
 * Return: 0 always.
 */
int fman_pcd_hm_destroy(struct fman_pcd *pcd, u8 port_id, u32 handle);


/* Standalone MANIP template API (v1.3 inline CC-key path). */
enum fman_pcd_manip_type {
	FMAN_PCD_MANIP_RMV_ETHERNET = 0,
	FMAN_PCD_MANIP_INSRT_GENERIC = 1,
	FMAN_PCD_MANIP_FIELD_UPDATE_IPV4_FORWARD = 2,
};

struct fman_pcd_manip_params {
	enum fman_pcd_manip_type type;
	union {
		struct { u8 size; u8 hdr[FMAN_PCD_HM_INSRT_GENERIC_MAX]; } insrt_generic;
		struct { bool recompute_cksum; bool rewrite_dscp; u8 new_dscp; } ipv4_forward;
	};
};

struct fman_pcd_manip *
fman_pcd_manip_create(struct fman_pcd *pcd,
		      enum fman_pcd_manip_type type,
		      const struct fman_pcd_manip_params *params,
		      const char *label);
void fman_pcd_manip_destroy(struct fman_pcd_manip *manip);
unsigned long fman_pcd_manip_hmtd_off(const struct fman_pcd_manip *manip);
struct fman_pcd_manip *
fman_pcd_manip_chain_create(struct fman_pcd *pcd,
			    struct fman_pcd_manip * const *manips,
			    u8 n_manips);
void fman_pcd_manip_chain_destroy(struct fman_pcd_manip *chain);
/*
 * Policer (srTCM/trTCM) install surface (spec sec 5.6).
 *
 * The dpaa1 policer API exported from the dpaa driver
 * (fman_policer_install() in dpaa_fman_caps.c) consumes a host-endian
 * struct fman_policer_profile (bits/sec rates, byte bursts) that is
 * module-private to fsl_dpa.ko. To program the FMan policer profile
 * record (which lives in fsl_dpaa_fman.ko alongside the MURAM allocator)
 * without a circular include, dpaa_fman_caps.c normalises its host-endian
 * profile into the neutral descriptor below and hands it to the fman-side
 * installer.  The neutral fields carry HOST values; the fman-side encoder
 * does the exp/mant rate-field and 256-byte burst quantisation per
 * LS1046A RM 8.7.6 and writes the 16-byte big-endian MURAM record (see
 * fman_pcd_plcr.c).
 */

/**
 * struct fman_pcd_plcr_hw_profile - one normalised policer profile (host).
 * @trtcm:       true = two-rate trTCM (RFC 2698); false = srTCM (RFC 2697)
 * @color_aware: true = honour the incoming frame colour (colour-aware)
 * @cir_bps:     committed information rate, bits/sec (both modes)
 * @cbs_bytes:   committed burst size, bytes (both modes)
 * @pir_bps:     peak information rate, bits/sec (trTCM only; 0 for srTCM)
 * @pbs_bytes:   peak/excess burst size, bytes (trTCM PBS / srTCM EBS)
 *
 * The fman-side installer encodes @cir_bps/@pir_bps into the FMan
 * exp<<29|mant<<13 rate field and @cbs_bytes/@pbs_bytes into 256-byte
 * burst mantissas, saturating at the silicon ceiling on overflow.
 */
#define FMAN_PCD_PLCR_SEC_PROFILE_ID	254
#define FMAN_PCD_PLCR_PUNT_PROFILE_BASE	240
#define FMAN_PCD_PLCR_PUNT_PROFILE_COUNT	8
#define FMAN_PCD_PLCR_POST_FE_NIA	0x26U

struct fman_pcd_plcr_hw_profile {
	bool trtcm;
	bool color_aware;
	bool drop_yellow;	/* F-329: discard yellow frames too */
	bool pkt_mode;		/* F-344: packet-rate mode (pps / packets) */
	bool no_pmr;		/* F-344: absolute profile, skip FMPL_PMR */
	u32 next_nia;		/* F-329: 24-bit pass NIA; 0 = BMI enqueue */
	u64 cir_bps;
	u32 cbs_bytes;
	u64 pir_bps;
	u32 pbs_bytes;
};

/**
 * fman_pcd_plcr_install() - program one srTCM/trTCM policer profile.
 * @pcd:        PCD subsystem handle (fman_get_pcd(fm))
 * @port_id:    FMan port id this profile is installed for
 * @profile_id: caller-chosen silicon slot id (0..255)
 * @hw:         neutral profile spec (host bps/bytes; encoded by this body)
 *
 * Allocates a 16-byte MURAM profile record, encodes the rate/burst/mode
 * fields per RM 8.7.6, writes the record, and registers the profile on
 * pcd->plcr_profiles. Re-installing on a populated (port, slot) tears the
 * old profile down first (idempotent rebuild).
 *
 * Return: 0 on success; negative errno on failure.
 */
int fman_pcd_plcr_install(struct fman_pcd *pcd, u8 port_id, u8 profile_id,
			  const struct fman_pcd_plcr_hw_profile *hw);

/**
 * fman_pcd_plcr_destroy() - tear down one policer profile by slot.
 * @pcd:        PCD subsystem handle
 * @port_id:    FMan port id (matched against the profile for safety)
 * @profile_id: the silicon slot id to release
 *
 * Idempotent: a (port, slot) matching no live profile is a no-op.
 */
void fman_pcd_plcr_destroy(struct fman_pcd *pcd, u8 port_id, u8 profile_id);
/* F-329 (G10 Phase 4): reap, live pass-NIA update, & HW readback. */
void fman_pcd_plcr_destroy_all(struct fman_pcd *pcd);
int fman_pcd_plcr_update_next_nia(struct fman_pcd *pcd, u8 port_id,
				  u8 profile_id, u32 next_nia);
int fman_pcd_plcr_read_nias(struct fman_pcd *pcd, u8 port_id,
			    u8 profile_id, u32 *pegnia, u32 *peynia);
int fman_pcd_plcr_read_counters(struct fman_pcd *pcd, u8 port_id,
				u8 profile_id, u32 *green, u32 *yellow,
				u32 *red);

/**
 * fman_pcd_offload_engage() - flip one RX port S0 (RSS) -> S1 (AC_CC).
 * @fman:       owning FMan (ask.ko holds this opaque handle from fman_bind())
 * @hw_port_id: hardware RX port id (0x08..0x27; eth3 = 0x10)
 *
 * The single coarse mode-switch entry the out-of-tree ask.ko calls to engage
 * hardware offload on a port.  Resolves the PCD internally (fman_get_pcd()),
 * installs a benign single-key CC tree and grafts the port's KeyGen scheme
 * onto it (KGSE_CCBS) - the exact reversible sequence proven by the cc_test
 * harness (0107) and the 100x S0<->S1 soak.  M1 carries no classification
 * semantics; the engaged port is not trafficked by the mode-switch gate.
 *
 * Return: 0 on success; -ENODEV if the FMan has no PCD; negative errno from
 * the install/graft on failure (no partial state is left installed).
 */
int fman_pcd_offload_engage(struct fman *fman, u8 hw_port_id);

/**
 * fman_pcd_offload_disengage() - flip one RX port S1 (AC_CC) -> S0 (RSS).
 * @fman:       owning FMan
 * @hw_port_id: hardware RX port id (eth3 = 0x10)
 *
 * Reverse of fman_pcd_offload_engage(): detaches the KGSE_CCBS graft (restores
 * RSS) then frees the CC tree.  Idempotent - a port with nothing engaged is a
 * safe no-op.
 */
void fman_pcd_offload_disengage(struct fman *fman, u8 hw_port_id);

/* F-328 (G10 Phase 3): program 210.10.1 MURAM DSCP->FQID lookup table. */
int fman_pcd_dscp_map_set(struct fman *fm, u8 dscp, u32 fqid);
void fman_pcd_dscp_map_clear_all(struct fman *fm);

/* F-354 (W3-1): FMan-global 8-byte DSCP group -> PCP map read by
 * INSERT_VLAN_HDR bit 30; one owner port per FMan. @n is 8 (one PCP
 * per DSCP >> 3 group) or 64 (per DSCP, must be constant per group).
 * port_state: 1 owner with usable map, 0 not the owner, <0 owner whose
 * map cannot be represented (flows must stay in software). */
int fman_pcd_dscp_pcp_map_set(struct fman *fm, u8 hw_port_id,
			      const u8 *map, unsigned int n);
int fman_pcd_dscp_pcp_map_clear(struct fman *fm, u8 hw_port_id);
int fman_pcd_dscp_pcp_port_state(struct fman *fm, u8 hw_port_id);

/* F-347: 210.10.1 ehash 320B record stats/timestamp extension at +256.
 * Microcode reads the 32-bit MURAM slot pointed to by @timestamp_counter
 * via big-endian memw.read and writes it to @timestamp (+272) via
 * big-endian memw.write. Host MURAM writers MUST use iowrite32be().
 */
#define FMAN_EHASH_STATS_EXT_OFF	256U

struct fman_ehash_stats_ext {
	__be64 packet_count;
	__be64 packet_bytes;
	__be32 timestamp;
	__be32 reserved;
	__be32 timestamp_counter;
	__be32 pad;
};
static_assert(sizeof(struct fman_ehash_stats_ext) == 32);
static_assert(FMAN_EHASH_STATS_EXT_OFF +
	      offsetof(struct fman_ehash_stats_ext, timestamp) == 272);
static_assert(FMAN_EHASH_STATS_EXT_OFF +
	      offsetof(struct fman_ehash_stats_ext, timestamp_counter) == 280);

static inline void fman_pcd_muram_write_timestamp_be32(void __iomem *slot,
						       u32 ts_host)
{
	iowrite32be(ts_host, slot);
}

static inline u32 fman_pcd_muram_read_timestamp_be32(const void __iomem *slot)
{
	return ioread32be(slot);
}

/* F-362: prototypes for exported FMan PCD / KeyGen helpers. */
struct fman_pcd_fe_context_params;
void fman_pcd_fe_set_port_v6(struct fman *fm, u8 hw_port_id, bool enable);
int fman_pcd_fe_context_build(void __iomem *ctx, u16 offset,
			      const struct fman_pcd_fe_context_params *p);
int fman_pcd_port_recover(struct fman_pcd *pcd, u8 port_id);
int fman_pcd_kg_detach_cc(struct fman_pcd_kg_scheme *scheme);
int fman_pcd_kg_scheme_set_ekfc(struct fman_pcd_kg_scheme *scheme, u32 ekfc);

#endif /* __LINUX_FSL_FMAN_PCD_H */
