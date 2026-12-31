/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * QEF 210.10.1 FE-VM opcode chain & wire parameter emitter.
 * Byte-exact match to reference-pcd-snapshot/fman_pcd.c:3635-3910:
 *   - 0x05 PREEMPTIVE_CHECKS (8B) when egress_mtu != 0 (F-262)
 *   - 0x04 UPDATE_ETH_RX_STATS (4B: stats_off) + 0x11 STRIP_ETH_HDR (0B) +
 *     0x12 STRIP_ALL_VLAN_HDRS (12B) for any VLAN/PPPoE/tunnel edit (0x11 NEVER leads)
 *   - 0x14 STRIP_PPPoE_HDR (4B: stats_off)
 *   - NAT ports FIRST (0x31|0x32, 4B: {dport, sport}), then fused L3
 *     (TTL/HOPLIMIT | SIP | DIP, 4B DSCP/TC + [SIP] + [DIP])
 *   - 0x44 INSERT_L3_HDR (8B + hdr_len aligned to 4, updates l2_eth_type)
 *   - 0x43 INSERT_PPPoE_HDR (8B: {stats_off, 1<<28|1<<24|sid}, l2_eth_type=0x8864)
 *   - 0x42 INSERT_VLAN_HDR (8B single-tag or 16B QinQ, updates l2_eth_type)
 *   - 0x41 INSERT_L2_HDR (20B: {0x4000000e, dst(6), src(6), l2_eth_type(2), 0(2)})
 *   - 0x01 ENQUEUE_PKT (16B: {mtu, xpnd, bpid, fqid, w2, 0})
 *   - F-343 NAT-T inbound: 0x06 (136B) + 0x17 (8B) + 0x03 (0B)
 */
#include "fdo_core/fdo_210_ehash.h"
#include "fdo_core/fdo_types.h"

/* §17 compile-time invariants matching fman-pcd-fe-static-asserts.h */
FDO_STATIC_ASSERT(FDO_FE_TYPE_HM == 0x01000000U, fe_type_hm);
FDO_STATIC_ASSERT(FDO_FE_TYPE_ENQ == 0x02000000U, fe_type_enq);
FDO_STATIC_ASSERT(FDO_FE_TYPE_EXIT == 0x03000000U, fe_type_exit);
FDO_STATIC_ASSERT(FDO_FE_TYPE_MUX == 0x04000000U, fe_type_mux);
FDO_STATIC_ASSERT(FDO_FE_TYPE_TRANSITION == 0x05000000U, fe_type_transition);
FDO_STATIC_ASSERT(FDO_FE_TYPE_EXT_HASH == 0x06000000U, fe_type_ext_hash);
FDO_STATIC_ASSERT(FDO_FE_ENQ_SIZE == 16U, fe_enq_size);
FDO_STATIC_ASSERT(FDO_FE_HASH_SIZE == 28U, fe_hash_size);
FDO_STATIC_ASSERT((FDO_OPC_UPDATE_SPORT | FDO_OPC_UPDATE_DPORT) == 0x33U, fe_fused_l4);
FDO_STATIC_ASSERT((FDO_OPC_UPDATE_TTL | FDO_OPC_UPDATE_V4_SIP | FDO_OPC_UPDATE_V4_DIP) == 0x27U, fe_fused_v4);
FDO_STATIC_ASSERT((FDO_OPC_UPDATE_HOPLIMIT | FDO_OPC_UPDATE_V6_SIP | FDO_OPC_UPDATE_V6_DIP) == 0x2fU, fe_fused_v6);
FDO_STATIC_ASSERT((FDO_OPC_INSERT_L2_HDR | 0x01U) == 0x41U, fe_l2_ins);
FDO_STATIC_ASSERT((FDO_OPC_INSERT_VLAN_HDR & FDO_OPC_INSERT_L2_HDR) == 0x40U, fe_vlan_ins);
FDO_STATIC_ASSERT(FDO_OPC_STRIP_PPPOE_HDR == 0x14U, fe_strip_pppoe);

static int push_op(struct fdo_fe_program *p, uint8_t opc)
{
	if (p->opcode_count >= FDO_FE_MAX_OPCODES)
		return FDO_ENOSPC;
	p->opcodes[p->opcode_count++] = opc;
	return FDO_OK;
}

static int reserve_params(struct fdo_fe_program *p, size_t n, uint16_t *off_out)
{
	if ((size_t)p->param_len + n > FDO_FE_MAX_PARAM_BYTES)
		return FDO_ENOSPC;
	if (off_out)
		*off_out = p->param_len;
	fdo_memzero(&p->params[p->param_len], n);
	p->param_len += (uint16_t)n;
	return FDO_OK;
}

int fdo_210_emit_fe_program(const struct fdo_flow_spec *spec,
			    const struct fdo_fe_emit_ctx *ctx,
			    struct fdo_fe_program *out)
{
	const struct fdo_flow_actions *act;
	uint32_t m, stats_off, frag_off;
	uint16_t l2_eth_type, off, pre_off = 0U, enq_off = 0U;
	bool has_preempt = false, has_l2_edit, is_bridge, has_nat;
	int rc;

	if (!spec || !out)
		return FDO_EINVAL;

	fdo_memzero(out, sizeof(*out));
	act = &spec->actions;
	m = act->action_mask;
	out->target_fqid = act->target_tx_fqid;
	stats_off = ctx ? (ctx->fe_stats_off & 0x00ffffffU) : 0U;
	frag_off  = ctx ? (ctx->fe_frag_off & 0x00ffffffU) : 0U;

	/* F-343 NAT-T inbound: 0x06 (136B) + 0x17 (8B) + 0x03 (0B) */
	if (spec->flow_class == FDO_FLOW_IPSEC_NATT_IN) {
		if ((rc = push_op(out, FDO_OPC_PREEMPT_IPSEC)) != FDO_OK) return rc;
		if ((rc = push_op(out, FDO_OPC_STRIP_L2_HDR)) != FDO_OK) return rc;
		if ((rc = push_op(out, FDO_OPC_ENQUEUE_ONLY)) != FDO_OK) return rc;
		if ((rc = reserve_params(out, 136U + 8U, &off)) != FDO_OK) return rc;
		out->params[off + 0U] = 0x01U; /* FMAN_EHASH_IPSEC_VALIDATE_SPI */
		fdo_put_be16(&out->params[off + 2U], 1U); /* natt_arr_mask slot 0 */
		if (ctx)
			fdo_memcpy(&out->params[off + 8U], &ctx->natt_spi_be, 4U);
		fdo_put_be32(&out->params[off + 12U], act->target_tx_fqid & 0x00ffffffU);
		out->enqueue_param_off = off;
		return FDO_OK;
	}

	is_bridge = (spec->flow_class == FDO_FLOW_L2_BRIDGED);
	if (spec->match.addr_family == 4U)
		l2_eth_type = 0x0800U;
	else if (spec->match.addr_family == 6U)
		l2_eth_type = 0x86ddU;
	else
		l2_eth_type = fdo_get_be16((const uint8_t *)&spec->match.eth_type);

	/* Plain L2 B7a same-tag bridge: bare ENQUEUE_PKT (16B) */
	if (is_bridge &&
	    (m & (FDO_ACT_STRIP_ALL_VLAN | FDO_ACT_PUSH_VLAN | FDO_ACT_REWRITE_L2_MAC)) == 0U) {
		if ((rc = push_op(out, FDO_OPC_ENQUEUE_PKT)) != FDO_OK) return rc;
		if ((rc = reserve_params(out, 16U, &enq_off)) != FDO_OK) return rc;
		fdo_put_be16(&out->params[enq_off + 0U], 0xffffU);
		fdo_put_be32(&out->params[enq_off + 4U], act->target_tx_fqid & 0x00ffffffU);
		out->enqueue_param_off = enq_off;
		return FDO_OK;
	}

	/* F-262 / F-344: validate MTU and SEC policer prerequisites fail-closed */
	if ((m & FDO_ACT_SEC_POLICER) != 0U && act->egress_mtu == 0U)
		return FDO_EINVAL;
	if (act->egress_mtu == 0xffffU)
		return FDO_EINVAL;
	if ((m & (FDO_ACT_PREEMPT_MTU_FRAG | FDO_ACT_SEC_POLICER)) != 0U &&
	    act->egress_mtu != 0U) {
		if ((rc = push_op(out, FDO_OPC_PREEMPTIVE_CHECKS)) != FDO_OK) return rc;
		if ((rc = reserve_params(out, 8U, &pre_off)) != FDO_OK) return rc;
		has_preempt = true;
	}

	/*
	 * Vendor fill_actions() / fman_pcd.c:3671-3702:
	 * Any VLAN/PPPoE/tunnel edit emits 0x04 UPDATE_ETH_RX_STATS (4B) ->
	 * 0x11 STRIP_ETH_HDR (0B) -> 0x12 STRIP_ALL_VLAN_HDRS (12B, with
	 * real ingress_vid on POP or 0 on untagged push-only). 0x11 NEVER leads.
	 * Must always be paired with 0x41 INSERT_L2_HDR so Ethernet is rebuilt.
	 */
	has_l2_edit = ((m & (FDO_ACT_STRIP_ALL_VLAN | FDO_ACT_PUSH_VLAN |
			     FDO_ACT_STRIP_PPPOE | FDO_ACT_PUSH_PPPOE |
			     FDO_ACT_INSERT_L3_TNL)) != 0U);
	if (has_l2_edit) {
		if ((m & FDO_ACT_REWRITE_L2_MAC) == 0U)
			return FDO_EINVAL;
		if ((m & FDO_ACT_STRIP_ALL_VLAN) && !is_bridge &&
		    spec->match.ingress_vlan_vid == 0U)
			return FDO_EINVAL;

		if ((rc = push_op(out, FDO_OPC_UPDATE_ETH_RX_STATS)) != FDO_OK) return rc;
		if ((rc = reserve_params(out, 4U, &off)) != FDO_OK) return rc;
		fdo_put_be32(&out->params[off], stats_off);

		if ((rc = push_op(out, FDO_OPC_STRIP_ETH_HDR)) != FDO_OK) return rc;

		if ((rc = push_op(out, FDO_OPC_STRIP_ALL_VLAN_HDRS)) != FDO_OK) return rc;
		if ((rc = reserve_params(out, 12U, &off)) != FDO_OK) return rc;
		fdo_put_be16(&out->params[off + 0U],
			     (m & FDO_ACT_STRIP_ALL_VLAN) ? spec->match.ingress_vlan_vid : 0U);
		fdo_put_be16(&out->params[off + 2U], 0U);
		fdo_put_be32(&out->params[off + 4U], stats_off);
		out->params[off + 8U] = 0U; /* op_flags = VALIDATE */
	}

	/* F-260: 0x14 STRIP_PPPoE_HDR (4B: stats_off) */
	if (m & FDO_ACT_STRIP_PPPOE) {
		if ((rc = push_op(out, FDO_OPC_STRIP_PPPOE_HDR)) != FDO_OK) return rc;
		if ((rc = reserve_params(out, 4U, &off)) != FDO_OK) return rc;
		fdo_put_be32(&out->params[off], stats_off);
	}

	/*
	 * F-230 NAT + TTL/HOPLIMIT order (fman_pcd.c:3737-3790):
	 *   1) L4 ports FIRST: 0x31|0x32 -> 4B {nat_dst_port, nat_src_port}
	 *   2) Fused L3: (TTL/HLIM | SIP | DIP) -> 4B DSCP/TC(0) + [SIP] + [DIP]
	 */
	has_nat = ((m & (FDO_ACT_SNAT | FDO_ACT_DNAT | FDO_ACT_SPAT | FDO_ACT_DPAT)) != 0U);
	if (!is_bridge) {
		if (has_nat) {
			uint8_t port_opc = 0U;
			if (m & FDO_ACT_SPAT) port_opc |= FDO_OPC_UPDATE_SPORT;
			if (m & FDO_ACT_DPAT) port_opc |= FDO_OPC_UPDATE_DPORT;
			if (port_opc != 0U) {
				if ((rc = push_op(out, port_opc)) != FDO_OK) return rc;
				if ((rc = reserve_params(out, 4U, &off)) != FDO_OK) return rc;
				fdo_memcpy(&out->params[off + 0U], &act->nat_dst_port, 2U);
				fdo_memcpy(&out->params[off + 2U], &act->nat_src_port, 2U);
			}
		}

		if (spec->match.addr_family == 4U) {
			uint8_t l3_opc = FDO_OPC_UPDATE_TTL;
			if (m & FDO_ACT_SNAT) l3_opc |= FDO_OPC_UPDATE_V4_SIP;
			if (m & FDO_ACT_DNAT) l3_opc |= FDO_OPC_UPDATE_V4_DIP;
			if ((rc = push_op(out, l3_opc)) != FDO_OK) return rc;
			if ((rc = reserve_params(out, 4U, &off)) != FDO_OK) return rc;
			fdo_put_be32(&out->params[off], 0U); /* DSCP */
			if (m & FDO_ACT_SNAT) {
				if ((rc = reserve_params(out, 4U, &off)) != FDO_OK) return rc;
				fdo_memcpy(&out->params[off], &act->nat_src_ip.v4, 4U);
			}
			if (m & FDO_ACT_DNAT) {
				if ((rc = reserve_params(out, 4U, &off)) != FDO_OK) return rc;
				fdo_memcpy(&out->params[off], &act->nat_dst_ip.v4, 4U);
			}
		} else if (spec->match.addr_family == 6U) {
			uint8_t l3_opc = FDO_OPC_UPDATE_HOPLIMIT;
			if (m & FDO_ACT_SNAT) l3_opc |= FDO_OPC_UPDATE_V6_SIP;
			if (m & FDO_ACT_DNAT) l3_opc |= FDO_OPC_UPDATE_V6_DIP;
			if ((rc = push_op(out, l3_opc)) != FDO_OK) return rc;
			if ((rc = reserve_params(out, 4U, &off)) != FDO_OK) return rc;
			fdo_put_be32(&out->params[off], 0U); /* Traffic class */
			if (m & FDO_ACT_SNAT) {
				if ((rc = reserve_params(out, 16U, &off)) != FDO_OK) return rc;
				fdo_memcpy(&out->params[off], act->nat_src_ip.v6, 16U);
			}
			if (m & FDO_ACT_DNAT) {
				if ((rc = reserve_params(out, 16U, &off)) != FDO_OK) return rc;
				fdo_memcpy(&out->params[off], act->nat_dst_ip.v6, 16U);
			}
		}
	}

	/* F-358 (W3-3): 0x44 INSERT_L3_HDR (8B + aligned hdr_len) */
	if (m & FDO_ACT_INSERT_L3_TNL) {
		size_t aligned;
		if ((act->tnl_type == 1U && (act->tnl_hdr_len != 40U || spec->match.addr_family != 4U)) ||
		    (act->tnl_type == 2U && (act->tnl_hdr_len != 20U || spec->match.addr_family != 6U)) ||
		    act->tnl_type == 0U || act->tnl_type > 2U)
			return FDO_EINVAL;
		aligned = ((8U + (size_t)act->tnl_hdr_len) + 3U) & ~3U;
		if ((rc = push_op(out, FDO_OPC_INSERT_L3_HDR)) != FDO_OK) return rc;
		if ((rc = reserve_params(out, aligned, &off)) != FDO_OK) return rc;
		fdo_put_be32(&out->params[off + 0U],
			     ((uint32_t)act->tnl_type << 24) |
			     ((uint32_t)act->tnl_hdr_len << 16) | 1U);
		fdo_put_be32(&out->params[off + 4U], 0U);
		fdo_memcpy(&out->params[off + 8U], act->tnl_hdr, act->tnl_hdr_len);
		l2_eth_type = (act->tnl_type == 1U) ? 0x86ddU : 0x0800U;
	}

	/* F-261: 0x43 INSERT_PPPoE_HDR (8B) */
	if (m & FDO_ACT_PUSH_PPPOE) {
		if (act->push_pppoe_session_id == 0U)
			return FDO_EINVAL;
		if ((rc = push_op(out, FDO_OPC_INSERT_PPPOE_HDR)) != FDO_OK) return rc;
		if ((rc = reserve_params(out, 8U, &off)) != FDO_OK) return rc;
		fdo_put_be32(&out->params[off + 0U], stats_off);
		fdo_put_be32(&out->params[off + 4U],
			     (1U << 28) | (1U << 24) | (uint32_t)act->push_pppoe_session_id);
		l2_eth_type = 0x8864U; /* ETH_P_PPP_SES */
	}

	/* F-350 (W3-1/W3-2): 0x42 INSERT_VLAN_HDR (8B single-tag or 16B QinQ) */
	if (m & FDO_ACT_PUSH_VLAN) {
		bool qinq = ((m & FDO_ACT_PUSH_VLAN_OUTER) != 0U && act->push_vlan_tpid2 != 0U);
		uint32_t ctrl = ((qinq ? 2U : 1U) << 24) | stats_off;
		uint16_t tci1 = fdo_get_be16((const uint8_t *)&act->push_vlan_tci);
		uint16_t tpid1 = fdo_get_be16((const uint8_t *)&act->push_vlan_tpid);

		/* F-354: DSCP->PCP bit 30 is forbidden on 2-tag QinQ push */
		if (qinq && ctx && ctx->dscp_pcp_map)
			return FDO_EINVAL;
		if (ctx && ctx->dscp_pcp_map)
			ctrl |= (1U << 30);
		if ((rc = push_op(out, FDO_OPC_INSERT_VLAN_HDR)) != FDO_OK) return rc;
		if (qinq) {
			uint16_t tci2 = fdo_get_be16((const uint8_t *)&act->push_vlan_tci2);
			uint16_t tpid2 = fdo_get_be16((const uint8_t *)&act->push_vlan_tpid2);
			if ((rc = reserve_params(out, 16U, &off)) != FDO_OK) return rc;
			fdo_put_be32(&out->params[off + 0U], ctrl);
			fdo_put_be32(&out->params[off + 4U], ((uint32_t)tci2 << 16) | tpid1);
			fdo_put_be32(&out->params[off + 8U], ((uint32_t)tci1 << 16) | l2_eth_type);
			fdo_put_be32(&out->params[off + 12U], 0U);
			l2_eth_type = tpid2;
		} else {
			if ((rc = reserve_params(out, 8U, &off)) != FDO_OK) return rc;
			fdo_put_be32(&out->params[off + 0U], ctrl);
			fdo_put_be32(&out->params[off + 4U], ((uint32_t)tci1 << 16) | l2_eth_type);
			l2_eth_type = tpid1;
		}
	}

	/* 0x41 INSERT_L2_HDR (20B: {0x4000000e, dst(6), src(6), l2_eth_type(2), 0(2)}) */
	if (m & FDO_ACT_REWRITE_L2_MAC) {
		if ((rc = push_op(out, FDO_OPC_INSERT_L2_HDR)) != FDO_OK) return rc;
		if ((rc = reserve_params(out, 20U, &off)) != FDO_OK) return rc;
		fdo_put_be32(&out->params[off + 0U], 0x4000000eU);
		fdo_memcpy(&out->params[off + 4U], act->new_dst_mac, 6U);
		fdo_memcpy(&out->params[off + 10U], act->new_src_mac, 6U);
		fdo_put_be16(&out->params[off + 16U], l2_eth_type);
	}

	/* 0x01 ENQUEUE_PKT (16B: {mtu, xpnd, bpid, fqid, frag_w2, 0}) */
	if ((rc = push_op(out, FDO_OPC_ENQUEUE_PKT)) != FDO_OK) return rc;
	if ((rc = reserve_params(out, 16U, &enq_off)) != FDO_OK) return rc;
	out->enqueue_param_off = enq_off;

	fdo_put_be16(&out->params[enq_off + 0U], has_preempt ? act->egress_mtu : 0xffffU);
	out->params[enq_off + 2U] = (m & FDO_ACT_INSERT_L3_TNL) ? act->tnl_hdr_len : 0U;
	out->params[enq_off + 3U] = (has_preempt && ctx) ? ctx->frag_bpid : 0U;
	fdo_put_be32(&out->params[enq_off + 4U], act->target_tx_fqid & 0x00ffffffU);

	if (has_preempt) {
		uint32_t w2 = frag_off;
		uint8_t op_mask = (uint8_t)(0x01U | (spec->match.addr_family == 4U ? 0x02U : 0U));
		if (ctx && ctx->frag_disable)
			w2 |= (0x08U << 24);
		if ((m & FDO_ACT_SEC_POLICER) != 0U) {
			op_mask |= 0x04U; /* F-344 PREEMPT_POLICE_PKT */
			out->params[pre_off + 3U] = (uint8_t)(act->policer_profile_id & 0xffU);
		}
		/* F-262 / fman_pcd.c:3912-3924: word2 lives at enq_off + 12 */
		fdo_put_be32(&out->params[enq_off + 12U], w2);
		/* Seal 8B en_ehash_preempt_op at pre_off */
		out->params[pre_off + 0U] = (uint8_t)(enq_off - pre_off);
		out->params[pre_off + 1U] = op_mask;
	} else if (ctx && ctx->oh_frag && act->egress_mtu != 0U) {
		/* F-342: bare ENQUEUE_PKT post-SEC frag on O/H 0x05 */
		fdo_put_be16(&out->params[enq_off + 0U], act->egress_mtu);
		out->params[enq_off + 3U] = ctx->frag_bpid;
		fdo_put_be32(&out->params[enq_off + 12U], frag_off);
	}

	/* F-328: DSCP->FQID lookup on ENQUEUE_PKT word3 */
	if (ctx && ctx->dscp_fq_map) {
		if (frag_off == 0U)
			return FDO_EOPNOTSUPP;
		fdo_put_be32(&out->params[enq_off + 12U], (0x01U << 24) | frag_off);
	}

	return FDO_OK;
}
