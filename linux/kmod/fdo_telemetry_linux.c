// SPDX-License-Identifier: GPL-2.0-only
/*
 * fdo_telemetry_linux.c — Unified OS-neutral observability handlers for FMan,
 * MURAM, HC INV0 SYNC, BMan, QMan CGR/FQ, CEETM, FMPL Policer, CAAM/IPsec SAs,
 * multicast, tunnels, and live multicast event notifications.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/slab.h>
#include <linux/fsl/fman_pcd.h>
#include <soc/fsl/bman.h>
#include <soc/fsl/qman.h>
#include <net/genetlink.h>
#include <uapi/linux/fdo/fdo.h>

#include "include/fdo_internal.h"
#include "pcd/fdo_fman_compat.h"
#include "fdo_core/fdo_telemetry.h"

/* Wire-identical to <linux/fsl/fdo_substrate.h>; defined via fdo_core/fdo_abi.h */
extern int fdo_get_substrate_info(struct fdo_substrate_info *out);
extern size_t fdo_substrate_muram_avail(struct fman *fman);

/* Declared in 0004 dpaa_ceetm (include/linux/fsl/dpaa_ceetm.h when built) */
extern bool dpaa_ceetm_is_active(struct net_device *dev);
extern bool dpaa_ceetm_dscp_map_active(struct net_device *dev);
extern bool dpaa_ceetm_red_qdisc_offloaded(struct net_device *dev, u32 handle);

/* 0001 FMan BMI stats + port helpers */
struct fman_port_bmi_stats {
	u32 rx_frames;
	u32 rx_bad;
	u32 rx_large;
	u32 rx_filtered;
	u32 rx_discard;
	u32 rx_dma_err;
	u32 rx_out_of_buffers;
	u32 tx_frames;
	u32 tx_discard;
	u32 tx_len_err;
	u32 tx_unsupp_fmt;
	bool rx_stats_en;
	bool tx_stats_en;
};

extern u32  fman_get_fpm_port_status(struct fman *fman, u8 port_id);
extern u32  fman_get_fpm_task_status(struct fman *fman, u8 tnum);
extern u8   fman_cc_engaged_get(struct fman *fman);
extern u8   fman_port_get_total_tnums(struct fman_port *port);
extern bool fman_port_rx_enabled(struct fman_port *port);
extern int  fman_port_get_bmi_stats(struct fman_port *port,
				    struct fman_port_bmi_stats *out);

#define FDO_TELEMETRY_MAX_SAS    256U
#define FDO_TELEMETRY_MAX_CGRS   256U
#define FDO_TELEMETRY_MAX_QBMAN  128U
#define FDO_TELEMETRY_MAX_QOS    32U
#define FDO_TELEMETRY_MAX_PORTS  16U

static void fdo_query_fq_depth(u32 fqid, u32 *frames_out, u32 *bytes_out,
			       u8 *state_out)
{
	struct qman_fq fq;
	struct qm_mcr_queryfq_np np;

	*frames_out = 0;
	*bytes_out  = 0;
	if (state_out)
		*state_out = 0;
	if (!fqid)
		return;

	memset(&fq, 0, sizeof(fq));
	fq.fqid = fqid;
	if (qman_query_fq_np(&fq, &np) == 0) {
		*frames_out = be32_to_cpu(np.frm_cnt) & qm_mcr_frm_cnt_mask;
		*bytes_out  = be32_to_cpu(np.byte_cnt);
		if (state_out)
			*state_out = np.state & QM_MCR_NP_STATE_MASK;
	}
}

static u32 fdo_count_congested_cgrs(void)
{
	u32 i, cnt = 0;

	for (i = 0; i < FDO_TELEMETRY_MAX_CGRS; i++) {
		struct qman_cgr cgr = { .cgrid = i };
		bool congested = false;

		if (qman_query_cgr_congested(&cgr, &congested) == 0 && congested)
			cnt++;
	}
	return cnt;
}

/* ------------------------------------------------------------------------- */
/* FDO_CMD_GET_HEALTH                                                        */
/* ------------------------------------------------------------------------- */
int fdo_telemetry_get_health_doit(struct sk_buff *skb, struct genl_info *info,
				  struct genl_family *fam)
{
	struct fdo_health_snapshot h;
	struct fdo_substrate_info sub;
	struct fdo_pcd_health_counters pc;
	struct fdo_xfrm_telemetry xt;
	struct fman *fm = fdo_hw_get_fman();
	struct fman_pcd *pcd = fm ? fman_get_pcd(fm) : NULL;
	struct fman_port *oh;
	struct sk_buff *rep;
	struct nlattr *nest;
	void *hdr;
	u32 muram_total = 0, muram_free = 0, muram_ft = 0;

	memset(&h, 0, sizeof(h));
	memset(&sub, 0, sizeof(sub));

	if (fdo_get_substrate_info(&sub) == 0) {
		h.ucode_family      = sub.ucode_family;
		h.ucode_major       = sub.ucode_major;
		h.ucode_minor       = sub.ucode_minor;
		h.ucode_source      = sub.ucode_source;
		h.substrate_version = sub.version;
		h.substrate_flags   = sub.flags;
		if (sub.ucode_family == 210U)
			h.ucode_tier = FDO_TIER_210_AUTONOMOUS;
		else if (sub.ucode_family == 106U || sub.ucode_family == 108U)
			h.ucode_tier = FDO_TIER_106_ASSISTED;
	}

	if (fm) {
		h.fpm_port_status  = fman_get_fpm_port_status(fm, 0);
		h.fpm_task_status  = fman_get_fpm_task_status(fm, 0);
		h.cc_engaged_count = fman_cc_engaged_get(fm);
		h.hc_inv0_faulted  = fman_fpm_inv0_faulted(fm) ? 1U : 0U;
		oh = fman_port_lookup_oh(fm, FDO_IPSEC_OH_PORT);
		if (oh)
			h.ipsec_oh_discards = fman_port_oh_discards(oh);
	}

	(void)fdo_hw_muram_info(&muram_total, &muram_free, &muram_ft);
	h.muram_total_bytes        = muram_total;
	h.muram_free_bytes         = muram_free;
	h.muram_flow_table_bytes   = muram_ft;
	h.muram_largest_free_bytes = fm ? (u32)fdo_substrate_muram_avail(fm) : 0;

	fman_pcd_get_health_counters(pcd, &pc);
	h.hc_sent                    = pc.hc.sent;
	h.hc_confirmed               = pc.hc.confirmed;
	h.hc_err_frames              = pc.hc.err_frames;
	h.hc_timeouts                = pc.hc.timeouts;
	h.hc_bad_seq                 = pc.hc.bad_seq;
	h.hc_ern                     = pc.hc.ern;
	if (pc.hc.failed)
		h.hc_inv0_faulted = 1U;
	h.ehash_sync_timeouts        = pc.ehash_sync_timeouts;
	h.ehash_sync_recovered       = pc.ehash_sync_recovered;
	h.ehash_sync_wedged          = pc.ehash_sync_wedged;
	h.ehash_insert_sync_timeouts = pc.ehash_insert_sync_timeouts;
	h.ehash_poison_clears        = pc.ehash_poison_clears;
	h.fe_disengage_retained      = pc.fe_disengage_retained;
	h.quarantined_flows          = pc.quarantined_flows;
	h.quarantined_cu             = pc.quarantined_cu;
	h.quarantined_mc             = pc.quarantined_mc;
	h.bman_frag_bpid             = pc.frag_pool_bpid;

	h.bman_probed = bman_is_probed() > 0 ? 1U : 0U;

	fdo_xfrm_get_telemetry(&xt);
	h.bman_release_timeouts = xt.bman_release_timeouts;
	h.bman_steer_bpid       = xt.steer_bpid;
	h.bman_steer_seeded     = xt.steer_seeded;
	h.ipsec_sas_total       = xt.sas_total;
	h.ipsec_sas_in          = xt.sas_in;
	h.ipsec_sas_out         = xt.sas_out;
	h.ipsec_steer_errors    = xt.steer_errors;
	h.ipsec_in_relabelled   = xt.in_relabelled;

	h.qman_congested_cgrs = fdo_count_congested_cgrs();
	h.qman_ern_total      = pc.hc.ern;

	fdo_mc_get_telemetry(&h.mc_groups, &h.mc_hw_roots);
	fdo_tnl_get_telemetry(&h.tnl_ok, &h.tnl_rejected);

	/* Deterministic OS-neutral verdict evaluation from core/ */
	fdo_health_eval(&h);

	rep = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	if (!rep)
		return -ENOMEM;

	hdr = genlmsg_put_reply(rep, info, fam, 0, FDO_CMD_GET_HEALTH);
	if (!hdr)
		goto err_free;

	nest = nla_nest_start(rep, FDO_ATTR_HEALTH);
	if (!nest)
		goto err_cancel;

	if (nla_put_u32(rep, FDO_HEALTH_ATTR_VERDICT, h.verdict) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_REASON_MASK, h.verdict_reason_mask) ||
	    nla_put_u8(rep,  FDO_HEALTH_ATTR_UCODE_TIER, h.ucode_tier) ||
	    nla_put_u8(rep,  FDO_HEALTH_ATTR_UCODE_SOURCE, h.ucode_source) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_SUBSTRATE_VERSION, h.substrate_version) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_SUBSTRATE_FLAGS, h.substrate_flags) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_FPM_PORT_STATUS, h.fpm_port_status) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_FPM_TASK_STATUS, h.fpm_task_status) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_CC_ENGAGED_COUNT, h.cc_engaged_count) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_MURAM_TOTAL_BYTES, h.muram_total_bytes) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_MURAM_FREE_BYTES, h.muram_free_bytes) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_MURAM_LARGEST_FREE_BYTES, h.muram_largest_free_bytes) ||
	    nla_put_u8(rep,  FDO_HEALTH_ATTR_HC_INV0_FAULTED, h.hc_inv0_faulted) ||
	    nla_put_u64_64bit(rep, FDO_HEALTH_ATTR_HC_SENT, h.hc_sent, FDO_HEALTH_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(rep, FDO_HEALTH_ATTR_HC_CONFIRMED, h.hc_confirmed, FDO_HEALTH_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(rep, FDO_HEALTH_ATTR_HC_ERR_FRAMES, h.hc_err_frames, FDO_HEALTH_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(rep, FDO_HEALTH_ATTR_HC_TIMEOUTS, h.hc_timeouts, FDO_HEALTH_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(rep, FDO_HEALTH_ATTR_HC_BAD_SEQ, h.hc_bad_seq, FDO_HEALTH_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(rep, FDO_HEALTH_ATTR_HC_ERN, h.hc_ern, FDO_HEALTH_ATTR_UNSPEC) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_EHASH_SYNC_TIMEOUTS, h.ehash_sync_timeouts) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_EHASH_SYNC_RECOVERED, h.ehash_sync_recovered) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_EHASH_SYNC_WEDGED, h.ehash_sync_wedged) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_EHASH_INSERT_SYNC_TIMEOUTS, h.ehash_insert_sync_timeouts) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_EHASH_POISON_CLEARS, h.ehash_poison_clears) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_FE_DISENGAGE_RETAINED, h.fe_disengage_retained) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_QUARANTINED_FLOWS, h.quarantined_flows) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_QUARANTINED_CU, h.quarantined_cu) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_QUARANTINED_MC, h.quarantined_mc) ||
	    nla_put_u8(rep,  FDO_HEALTH_ATTR_BMAN_PROBED, h.bman_probed) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_BMAN_DEPLETED_POOLS, h.bman_depleted_pools) ||
	    nla_put_u64_64bit(rep, FDO_HEALTH_ATTR_BMAN_RELEASE_TIMEOUTS, h.bman_release_timeouts, FDO_HEALTH_ATTR_UNSPEC) ||
	    nla_put_u8(rep,  FDO_HEALTH_ATTR_BMAN_STEER_BPID, h.bman_steer_bpid) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_BMAN_STEER_SEEDED, h.bman_steer_seeded) ||
	    nla_put_u8(rep,  FDO_HEALTH_ATTR_BMAN_FRAG_BPID, h.bman_frag_bpid) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_QMAN_CONGESTED_CGRS, h.qman_congested_cgrs) ||
	    nla_put_u64_64bit(rep, FDO_HEALTH_ATTR_QMAN_ERN_TOTAL, h.qman_ern_total, FDO_HEALTH_ATTR_UNSPEC) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_IPSEC_SAS_TOTAL, h.ipsec_sas_total) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_IPSEC_SAS_IN, h.ipsec_sas_in) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_IPSEC_SAS_OUT, h.ipsec_sas_out) ||
	    nla_put_u64_64bit(rep, FDO_HEALTH_ATTR_IPSEC_STEER_ERRORS, h.ipsec_steer_errors, FDO_HEALTH_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(rep, FDO_HEALTH_ATTR_IPSEC_IN_RELABELLED, h.ipsec_in_relabelled, FDO_HEALTH_ATTR_UNSPEC) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_IPSEC_OH_DISCARDS, h.ipsec_oh_discards) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_MC_GROUPS, h.mc_groups) ||
	    nla_put_u32(rep, FDO_HEALTH_ATTR_MC_HW_ROOTS, h.mc_hw_roots) ||
	    nla_put_u64_64bit(rep, FDO_HEALTH_ATTR_TNL_OK, h.tnl_ok, FDO_HEALTH_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(rep, FDO_HEALTH_ATTR_TNL_REJECTED, h.tnl_rejected, FDO_HEALTH_ATTR_UNSPEC)) {
		nla_nest_cancel(rep, nest);
		goto err_cancel;
	}

	nla_nest_end(rep, nest);
	genlmsg_end(rep, hdr);
	return genlmsg_reply(rep, info);

err_cancel:
	genlmsg_cancel(rep, hdr);
err_free:
	nlmsg_free(rep);
	return -EMSGSIZE;
}

/* ------------------------------------------------------------------------- */
/* FDO_CMD_GET_HW_PORTS                                                      */
/* ------------------------------------------------------------------------- */
struct fdo_hw_port_row {
	struct fdo_hw_port_telemetry t;
	char ifname[IFNAMSIZ];
};

static size_t fdo_collect_hw_ports(struct fdo_hw_port_row *rows, size_t max_rows)
{
	struct fman *fm = fdo_hw_get_fman();
	struct net_device *dev;
	struct fman_port *oh;
	size_t n = 0;

	if (!fm || !rows || max_rows == 0)
		return 0;

	rcu_read_lock();
	for_each_netdev_rcu(&init_net, dev) {
		struct fdo_hw_port_row *r;
		u8 pid = 0;

		if (n >= max_rows)
			break;
		if (fdo_hw_dev_port(dev, &pid))
			continue;

		r = &rows[n];
		memset(r, 0, sizeof(*r));
		r->t.port_id = pid;
		r->t.ifindex = (u32)dev->ifindex;
		strscpy(r->ifname, dev->name, sizeof(r->ifname));
		n++;
	}
	rcu_read_unlock();

	/* Populate FMan/FDO/LFQ_HW state outside RCU (acquires mutexes) */
	{
		size_t i;

		for (i = 0; i < n; i++) {
			struct fdo_hw_port_row *r = &rows[i];
			struct fdo_hw_port_state ps;
			struct fman_port *rxp;
			struct fman_port_bmi_stats bmi;
			u32 fqid;

			if (fdo_hw_get_port_state(r->t.port_id, &ps)) {
				r->t.engaged     = ps.engaged ? 1U : 0U;
				r->t.fe_retained = ps.fe_retained ? 1U : 0U;
				r->t.punt_mask   = ps.punt_mask;
			}
			r->t.family_mask = fdo_hw_port_family_mask(r->t.port_id);

			rxp = fman_port_lookup_rx(fm, r->t.port_id);
			if (rxp) {
				r->t.total_tnums = fman_port_get_total_tnums(rxp);
				r->t.rx_enabled  = fman_port_rx_enabled(rxp) ? 1U : 0U;
				memset(&bmi, 0, sizeof(bmi));
				if (fman_port_get_bmi_stats(rxp, &bmi) == 0) {
					r->t.bmi_rx_frames         = bmi.rx_frames;
					r->t.bmi_rx_bad            = bmi.rx_bad;
					r->t.bmi_rx_large          = bmi.rx_large;
					r->t.bmi_rx_filtered       = bmi.rx_filtered;
					r->t.bmi_rx_discard        = bmi.rx_discard;
					r->t.bmi_rx_dma_err        = bmi.rx_dma_err;
					r->t.bmi_rx_out_of_buffers = bmi.rx_out_of_buffers;
					r->t.bmi_tx_frames         = bmi.tx_frames;
					r->t.bmi_tx_discard        = bmi.tx_discard;
					r->t.bmi_tx_len_err        = bmi.tx_len_err;
					r->t.bmi_tx_unsupp_fmt     = bmi.tx_unsupp_fmt;
					r->t.rx_stats_en           = bmi.rx_stats_en ? 1U : 0U;
					r->t.tx_stats_en           = bmi.tx_stats_en ? 1U : 0U;
				}
			}

			fqid = fdo_hw_get_noconf_fqid((int)r->t.ifindex);
			r->t.lfq_hw_fqid = fqid;
			fdo_query_fq_depth(fqid, &r->t.lfq_hw_frames,
					   &r->t.lfq_hw_bytes, NULL);
		}
	}

	/* Include O/H 0x05 (IPsec/tunnel) if active */
	oh = fman_port_lookup_oh(fm, FDO_IPSEC_OH_PORT);
	if (oh && n < max_rows) {
		struct fdo_hw_port_row *r = &rows[n];

		memset(r, 0, sizeof(*r));
		r->t.port_id    = FDO_IPSEC_OH_PORT;
		r->t.is_oh_port = 1U;
		r->t.oh_discards = fman_port_oh_discards(oh);
		strscpy(r->ifname, "oh0x05", sizeof(r->ifname));
		n++;
	}

	return n;
}

int fdo_telemetry_get_hw_ports_dumpit(struct sk_buff *skb,
				      struct netlink_callback *cb,
				      struct genl_family *fam)
{
	struct fdo_hw_port_row *rows;
	size_t i, n;
	long start = cb->args[0];

	rows = kcalloc(FDO_TELEMETRY_MAX_PORTS, sizeof(*rows), GFP_KERNEL);
	if (!rows)
		return -ENOMEM;

	n = fdo_collect_hw_ports(rows, FDO_TELEMETRY_MAX_PORTS);
	for (i = (size_t)start; i < n; i++) {
		const struct fdo_hw_port_telemetry *t = &rows[i].t;
		void *hdr = genlmsg_put(skb, NETLINK_CB(cb->skb).portid,
					cb->nlh->nlmsg_seq, fam, NLM_F_MULTI,
					FDO_CMD_GET_HW_PORTS);

		if (!hdr)
			break;
		if (nla_put_u8(skb,  FDO_HW_PORT_ATTR_PORT_ID, t->port_id) ||
		    nla_put_u32(skb, FDO_HW_PORT_ATTR_IFINDEX, t->ifindex) ||
		    nla_put_string(skb, FDO_HW_PORT_ATTR_IFNAME, rows[i].ifname) ||
		    nla_put_u8(skb,  FDO_HW_PORT_ATTR_ENGAGED, t->engaged) ||
		    nla_put_u8(skb,  FDO_HW_PORT_ATTR_FAMILY_MASK, t->family_mask) ||
		    nla_put_u8(skb,  FDO_HW_PORT_ATTR_FE_RETAINED, t->fe_retained) ||
		    nla_put_u8(skb,  FDO_HW_PORT_ATTR_RX_ENABLED, t->rx_enabled) ||
		    nla_put_u8(skb,  FDO_HW_PORT_ATTR_IS_OH_PORT, t->is_oh_port) ||
		    nla_put_u32(skb, FDO_HW_PORT_ATTR_PUNT_MASK, t->punt_mask) ||
		    nla_put_u32(skb, FDO_HW_PORT_ATTR_TOTAL_TNUMS, t->total_tnums) ||
		    nla_put_u32(skb, FDO_HW_PORT_ATTR_BMI_RX_FRAMES, t->bmi_rx_frames) ||
		    nla_put_u32(skb, FDO_HW_PORT_ATTR_BMI_RX_BAD, t->bmi_rx_bad) ||
		    nla_put_u32(skb, FDO_HW_PORT_ATTR_BMI_RX_LARGE, t->bmi_rx_large) ||
		    nla_put_u32(skb, FDO_HW_PORT_ATTR_BMI_RX_FILTERED, t->bmi_rx_filtered) ||
		    nla_put_u32(skb, FDO_HW_PORT_ATTR_BMI_RX_DISCARD, t->bmi_rx_discard) ||
		    nla_put_u32(skb, FDO_HW_PORT_ATTR_BMI_RX_DMA_ERR, t->bmi_rx_dma_err) ||
		    nla_put_u32(skb, FDO_HW_PORT_ATTR_BMI_RX_OOB, t->bmi_rx_out_of_buffers) ||
		    nla_put_u32(skb, FDO_HW_PORT_ATTR_BMI_TX_FRAMES, t->bmi_tx_frames) ||
		    nla_put_u32(skb, FDO_HW_PORT_ATTR_BMI_TX_DISCARD, t->bmi_tx_discard) ||
		    nla_put_u32(skb, FDO_HW_PORT_ATTR_BMI_TX_LEN_ERR, t->bmi_tx_len_err) ||
		    nla_put_u32(skb, FDO_HW_PORT_ATTR_BMI_TX_UNSUPP_FMT, t->bmi_tx_unsupp_fmt) ||
		    nla_put_u8(skb,  FDO_HW_PORT_ATTR_BMI_RX_STATS_EN, t->rx_stats_en) ||
		    nla_put_u8(skb,  FDO_HW_PORT_ATTR_BMI_TX_STATS_EN, t->tx_stats_en) ||
		    nla_put_u32(skb, FDO_HW_PORT_ATTR_OH_DISCARDS, t->oh_discards) ||
		    nla_put_u32(skb, FDO_HW_PORT_ATTR_LFQ_HW_FQID, t->lfq_hw_fqid) ||
		    nla_put_u32(skb, FDO_HW_PORT_ATTR_LFQ_HW_FRAMES, t->lfq_hw_frames) ||
		    nla_put_u32(skb, FDO_HW_PORT_ATTR_LFQ_HW_BYTES, t->lfq_hw_bytes)) {
			genlmsg_cancel(skb, hdr);
			break;
		}
		genlmsg_end(skb, hdr);
	}

	cb->args[0] = (long)i;
	kfree(rows);
	return skb->len;
}

/* ------------------------------------------------------------------------- */
/* FDO_CMD_GET_QOS_STATS (FMPL policers + QMan CEETM per-port status)        */
/* ------------------------------------------------------------------------- */
struct fdo_qos_row {
	struct fdo_qos_telemetry q;
	char ifname[IFNAMSIZ];
};

static size_t fdo_collect_qos(struct fdo_qos_row *rows, size_t max_rows)
{
	struct net_device *dev;
	u8 pp_no = 0;
	size_t n = 0;

	/* 1. Shared SEC/punt FMPL policer */
	if (n < max_rows && fdo_hw_sec_plcr_get(&pp_no)) {
		u32 g = 0, y = 0, r = 0;
		u64 drops = 0;
		struct fdo_qos_row *row = &rows[n];

		memset(row, 0, sizeof(*row));
		row->q.kind       = FDO_QOS_KIND_POLICER;
		row->q.profile_id = pp_no;
		row->q.active     = 1U;
		strscpy(row->ifname, "sec-policer", sizeof(row->ifname));
		if (fdo_hw_sec_plcr_get_stats(&g, &y, &r, &drops) == 0) {
			row->q.green_packets  = g;
			row->q.yellow_packets = y;
			row->q.red_packets    = r;
			row->q.red_drops      = drops;
		}
		n++;
	}

	/* 2. Per-port QMan CEETM + per-port punt policer summary */
	rcu_read_lock();
	for_each_netdev_rcu(&init_net, dev) {
		struct fdo_qos_row *row;
		u8 pid = 0;

		if (n >= max_rows)
			break;
		if (fdo_hw_dev_port(dev, &pid))
			continue;

		row = &rows[n];
		memset(row, 0, sizeof(*row));
		row->q.kind            = FDO_QOS_KIND_CEETM;
		row->q.port_id         = pid;
		row->q.ifindex         = (u32)dev->ifindex;
		row->q.active          = dpaa_ceetm_is_active(dev) ? 1U : 0U;
		row->q.dscp_map_active = dpaa_ceetm_dscp_map_active(dev) ? 1U : 0U;
		row->q.red_offloaded   = dpaa_ceetm_red_qdisc_offloaded(dev, 0) ? 1U : 0U;
		strscpy(row->ifname, dev->name, sizeof(row->ifname));
		n++;
	}
	rcu_read_unlock();

	return n;
}

int fdo_telemetry_get_qos_dumpit(struct sk_buff *skb,
				 struct netlink_callback *cb,
				 struct genl_family *fam)
{
	struct fdo_qos_row *rows;
	size_t i, n;
	long start = cb->args[0];

	rows = kcalloc(FDO_TELEMETRY_MAX_QOS, sizeof(*rows), GFP_KERNEL);
	if (!rows)
		return -ENOMEM;

	n = fdo_collect_qos(rows, FDO_TELEMETRY_MAX_QOS);
	for (i = (size_t)start; i < n; i++) {
		const struct fdo_qos_telemetry *q = &rows[i].q;
		void *hdr = genlmsg_put(skb, NETLINK_CB(cb->skb).portid,
					cb->nlh->nlmsg_seq, fam, NLM_F_MULTI,
					FDO_CMD_GET_QOS_STATS);

		if (!hdr)
			break;
		if (nla_put_u8(skb,  FDO_QOS_ATTR_KIND, q->kind) ||
		    nla_put_u8(skb,  FDO_QOS_ATTR_PORT_ID, q->port_id) ||
		    nla_put_u32(skb, FDO_QOS_ATTR_IFINDEX, q->ifindex) ||
		    nla_put_string(skb, FDO_QOS_ATTR_IFNAME, rows[i].ifname) ||
		    nla_put_u32(skb, FDO_QOS_ATTR_PROFILE_ID, q->profile_id) ||
		    nla_put_u8(skb,  FDO_QOS_ATTR_ACTIVE, q->active) ||
		    nla_put_u8(skb,  FDO_QOS_ATTR_DSCP_MAP_ACTIVE, q->dscp_map_active) ||
		    nla_put_u8(skb,  FDO_QOS_ATTR_RED_OFFLOADED, q->red_offloaded) ||
		    nla_put_u64_64bit(skb, FDO_QOS_ATTR_GREEN_PACKETS, q->green_packets, FDO_QOS_ATTR_UNSPEC) ||
		    nla_put_u64_64bit(skb, FDO_QOS_ATTR_YELLOW_PACKETS, q->yellow_packets, FDO_QOS_ATTR_UNSPEC) ||
		    nla_put_u64_64bit(skb, FDO_QOS_ATTR_RED_PACKETS, q->red_packets, FDO_QOS_ATTR_UNSPEC) ||
		    nla_put_u64_64bit(skb, FDO_QOS_ATTR_RED_DROPS, q->red_drops, FDO_QOS_ATTR_UNSPEC) ||
		    nla_put_u64_64bit(skb, FDO_QOS_ATTR_CEETM_DEQ_FRAMES, q->ceetm_deq_frames, FDO_QOS_ATTR_UNSPEC) ||
		    nla_put_u64_64bit(skb, FDO_QOS_ATTR_CEETM_DEQ_BYTES, q->ceetm_deq_bytes, FDO_QOS_ATTR_UNSPEC) ||
		    nla_put_u64_64bit(skb, FDO_QOS_ATTR_CEETM_REJ_FRAMES, q->ceetm_rej_frames, FDO_QOS_ATTR_UNSPEC) ||
		    nla_put_u64_64bit(skb, FDO_QOS_ATTR_CEETM_REJ_BYTES, q->ceetm_rej_bytes, FDO_QOS_ATTR_UNSPEC)) {
			genlmsg_cancel(skb, hdr);
			break;
		}
		genlmsg_end(skb, hdr);
	}

	cb->args[0] = (long)i;
	kfree(rows);
	return skb->len;
}

/* ------------------------------------------------------------------------- */
/* FDO_CMD_GET_QBMAN_STATS (BMan pools, congested CGRs, FDO LFQ_HW/HC FQs)   */
/* ------------------------------------------------------------------------- */
static size_t fdo_collect_qbman(struct fdo_qbman_telemetry *rows, size_t max_rows)
{
	struct fman *fm = fdo_hw_get_fman();
	struct fman_pcd *pcd = fm ? fman_get_pcd(fm) : NULL;
	struct fdo_pcd_health_counters pc;
	struct fdo_xfrm_telemetry xt;
	struct net_device *dev;
	u32 cgrid;
	size_t n = 0;

	fman_pcd_get_health_counters(pcd, &pc);
	fdo_xfrm_get_telemetry(&xt);

	/* 1. BMan steer.pool & frag_pool */
	if (xt.steer_bpid && n < max_rows) {
		struct fdo_qbman_telemetry *r = &rows[n++];

		memset(r, 0, sizeof(*r));
		r->kind   = FDO_QBMAN_KIND_BMAN_POOL;
		r->id     = xt.steer_bpid;
		r->count  = xt.steer_seeded;
		r->errors = xt.bman_release_timeouts;
		strscpy(r->label, "ipsec-steer-pool", sizeof(r->label));
	}
	if (pc.frag_pool_bpid && n < max_rows) {
		struct fdo_qbman_telemetry *r = &rows[n++];

		memset(r, 0, sizeof(*r));
		r->kind  = FDO_QBMAN_KIND_BMAN_POOL;
		r->id    = pc.frag_pool_bpid;
		r->count = 2048U;
		strscpy(r->label, "fman-frag-pool", sizeof(r->label));
	}

	/* 2. Congested QMan CGRs across 0..255 */
	for (cgrid = 0; cgrid < FDO_TELEMETRY_MAX_CGRS && n < max_rows; cgrid++) {
		struct qman_cgr cgr = { .cgrid = cgrid };
		bool congested = false;

		if (qman_query_cgr_congested(&cgr, &congested) == 0 && congested) {
			struct fdo_qbman_telemetry *r = &rows[n++];

			memset(r, 0, sizeof(*r));
			r->kind      = FDO_QBMAN_KIND_QMAN_CGR;
			r->id        = cgrid;
			r->congested = 1U;
			strscpy(r->label, "congested-cgr", sizeof(r->label));
		}
	}

	/* 3. FDO HC SYNC TX FQ (if active) */
	if (pc.hc.active && pc.hc.tx_fqid && n < max_rows) {
		struct fdo_qbman_telemetry *r = &rows[n++];

		memset(r, 0, sizeof(*r));
		r->kind   = FDO_QBMAN_KIND_QMAN_FQ;
		r->id     = pc.hc.tx_fqid;
		r->errors = pc.hc.ern;
		fdo_query_fq_depth(r->id, &r->count, &r->bytes, &r->state);
		strscpy(r->label, "fman-hc-tx", sizeof(r->label));
	}

	/* 4. Per-port no-confirm LFQ_HW & CEETM FQs */
	{
		int ifindices[FDO_TELEMETRY_MAX_PORTS];
		char names[FDO_TELEMETRY_MAX_PORTS][IFNAMSIZ];
		size_t pcnt = 0, p;

		rcu_read_lock();
		for_each_netdev_rcu(&init_net, dev) {
			u8 pid = 0;

			if (pcnt >= FDO_TELEMETRY_MAX_PORTS)
				break;
			if (fdo_hw_dev_port(dev, &pid))
				continue;
			ifindices[pcnt] = dev->ifindex;
			strscpy(names[pcnt], dev->name, sizeof(names[pcnt]));
			pcnt++;
		}
		rcu_read_unlock();

		for (p = 0; p < pcnt && n < max_rows; p++) {
			u32 fqid = fdo_hw_get_noconf_fqid(ifindices[p]);
			u32 cfqid = fdo_hw_get_ceetm_fqid(ifindices[p]);

			if (fqid && n < max_rows) {
				struct fdo_qbman_telemetry *r = &rows[n++];

				memset(r, 0, sizeof(*r));
				r->kind = FDO_QBMAN_KIND_QMAN_FQ;
				r->id   = fqid;
				fdo_query_fq_depth(r->id, &r->count, &r->bytes, &r->state);
				scnprintf(r->label, sizeof(r->label), "lfq-hw-%s", names[p]);
			}
			if (cfqid && n < max_rows) {
				struct fdo_qbman_telemetry *r = &rows[n++];

				memset(r, 0, sizeof(*r));
				r->kind = FDO_QBMAN_KIND_QMAN_FQ;
				r->id   = cfqid;
				fdo_query_fq_depth(r->id, &r->count, &r->bytes, &r->state);
				scnprintf(r->label, sizeof(r->label), "ceetm-%s", names[p]);
			}
		}
	}

	return n;
}

int fdo_telemetry_get_qbman_dumpit(struct sk_buff *skb,
				   struct netlink_callback *cb,
				   struct genl_family *fam)
{
	struct fdo_qbman_telemetry *rows;
	size_t i, n;
	long start = cb->args[0];

	rows = kcalloc(FDO_TELEMETRY_MAX_QBMAN, sizeof(*rows), GFP_KERNEL);
	if (!rows)
		return -ENOMEM;

	n = fdo_collect_qbman(rows, FDO_TELEMETRY_MAX_QBMAN);
	for (i = (size_t)start; i < n; i++) {
		const struct fdo_qbman_telemetry *r = &rows[i];
		void *hdr = genlmsg_put(skb, NETLINK_CB(cb->skb).portid,
					cb->nlh->nlmsg_seq, fam, NLM_F_MULTI,
					FDO_CMD_GET_QBMAN_STATS);

		if (!hdr)
			break;
		if (nla_put_u8(skb,  FDO_QBMAN_ATTR_KIND, r->kind) ||
		    nla_put_u32(skb, FDO_QBMAN_ATTR_ID, r->id) ||
		    nla_put_u8(skb,  FDO_QBMAN_ATTR_CONGESTED, r->congested) ||
		    nla_put_u8(skb,  FDO_QBMAN_ATTR_STATE, r->state) ||
		    nla_put_u32(skb, FDO_QBMAN_ATTR_COUNT, r->count) ||
		    nla_put_u32(skb, FDO_QBMAN_ATTR_BYTES, r->bytes) ||
		    nla_put_u64_64bit(skb, FDO_QBMAN_ATTR_ERRORS, r->errors, FDO_QBMAN_ATTR_UNSPEC) ||
		    nla_put_string(skb, FDO_QBMAN_ATTR_LABEL, r->label)) {
			genlmsg_cancel(skb, hdr);
			break;
		}
		genlmsg_end(skb, hdr);
	}

	cb->args[0] = (long)i;
	kfree(rows);
	return skb->len;
}

/* ------------------------------------------------------------------------- */
/* FDO_CMD_DUMP_SAS / FDO_CMD_FLUSH_SAS                                      */
/* ------------------------------------------------------------------------- */
int fdo_telemetry_dump_sas_dumpit(struct sk_buff *skb,
				  struct netlink_callback *cb,
				  struct genl_family *fam)
{
	struct fdo_sa_snapshot *sas;
	size_t i, n;
	long start = cb->args[0];

	sas = kcalloc(FDO_TELEMETRY_MAX_SAS, sizeof(*sas), GFP_KERNEL);
	if (!sas)
		return -ENOMEM;

	n = fdo_xfrm_dump_sas(sas, FDO_TELEMETRY_MAX_SAS);
	for (i = (size_t)start; i < n; i++) {
		const struct fdo_sa_snapshot *s = &sas[i];
		void *hdr = genlmsg_put(skb, NETLINK_CB(cb->skb).portid,
					cb->nlh->nlmsg_seq, fam, NLM_F_MULTI,
					FDO_CMD_DUMP_SAS);

		if (!hdr)
			break;
		if (nla_put_u32(skb, FDO_SA_ATTR_HW_SA_ID, s->hw_sa_id) ||
		    nla_put_u32(skb, FDO_SA_ATTR_SPI, (__force u32)s->spi) ||
		    nla_put_u16(skb, FDO_SA_ATTR_FAMILY, s->family) ||
		    nla_put(skb, FDO_SA_ATTR_DST, s->dst_len, s->dst) ||
		    nla_put_u32(skb, FDO_SA_ATTR_REQID, s->reqid) ||
		    nla_put_u8(skb,  FDO_SA_ATTR_DIR, s->dir) ||
		    nla_put_u64_64bit(skb, FDO_SA_ATTR_PACKETS, s->packets, FDO_SA_ATTR_UNSPEC) ||
		    nla_put_u64_64bit(skb, FDO_SA_ATTR_BYTES, s->bytes, FDO_SA_ATTR_UNSPEC)) {
			genlmsg_cancel(skb, hdr);
			break;
		}
		genlmsg_end(skb, hdr);
	}

	cb->args[0] = (long)i;
	kfree(sas);
	return skb->len;
}

int fdo_telemetry_flush_sas_doit(struct sk_buff *skb, struct genl_info *info)
{
	return fdo_flow_xfrm_flush_all(false);
}
