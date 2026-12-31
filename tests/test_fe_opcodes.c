/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fdo_core/fdo_210_ehash.h"
#include "fdo_core/fdo_types.h"

struct mock_dma_ctx {
	uint64_t next_dma;
	size_t   last_alloc_size;
	int sync_calls;
	int wmb_calls;
};

static int mock_dma32_alloc(void *os_ctx, size_t size, size_t align,
			    struct fdo_dma_buf *out)
{
	struct mock_dma_ctx *ctx = os_ctx;
	(void)align;
	ctx->last_alloc_size = size;
	out->cpu_addr = calloc(1U, size);
	if (!out->cpu_addr)
		return FDO_ENOMEM;
	/* Deliberately poison byte 0 to prove table_create zeroes bucket 0 (F-263) */
	((uint8_t *)out->cpu_addr)[0] = 0xAAU;
	out->dma_addr = ctx->next_dma;
	out->size = size;
	return FDO_OK;
}

static void mock_dma32_free(void *os_ctx, struct fdo_dma_buf *buf)
{
	(void)os_ctx;
	free(buf->cpu_addr);
	buf->cpu_addr = NULL;
}

static void mock_dma_sync(void *os_ctx, const struct fdo_dma_buf *buf,
			  size_t off, size_t len)
{
	struct mock_dma_ctx *ctx = os_ctx;
	(void)buf; (void)off; (void)len;
	ctx->sync_calls++;
}

static void mock_dma_wmb(void *os_ctx)
{
	struct mock_dma_ctx *ctx = os_ctx;
	ctx->wmb_calls++;
}

int main(void)
{
	struct fdo_flow_spec spec;
	struct fdo_fe_emit_ctx ctx;
	struct fdo_fe_program prog;

	memset(&ctx, 0, sizeof(ctx));
	ctx.fe_stats_off = 0x00023400U;
	ctx.fe_frag_off  = 0x00023500U;
	ctx.frag_bpid    = 9U;

	/* 1. Simultaneous IPv4 SNAT+DNAT+SPAT+DPAT: ports FIRST (0x33), then fused L3 (0x27) */
	memset(&spec, 0, sizeof(spec));
	spec.flow_class = FDO_FLOW_IPV4_ROUTED;
	spec.match.addr_family = 4U;
	spec.actions.action_mask = FDO_ACT_DEC_TTL_HLIM | FDO_ACT_SNAT | FDO_ACT_DNAT |
				   FDO_ACT_SPAT | FDO_ACT_DPAT | FDO_ACT_REWRITE_L2_MAC;
	spec.actions.target_tx_fqid = 0x2baU;
	assert(fdo_210_emit_fe_program(&spec, &ctx, &prog) == FDO_OK);
	assert(prog.opcode_count == 4U);
	assert(prog.opcodes[0] == 0x33U); /* SPORT|DPORT first (fman_pcd.c:3741) */
	assert(prog.opcodes[1] == 0x27U); /* TTL|SIP|DIP */
	assert(prog.opcodes[2] == FDO_OPC_INSERT_L2_HDR);
	assert(prog.opcodes[3] == FDO_OPC_ENQUEUE_PKT);
	/* 4B ports + 4B DSCP + 4B SIP + 4B DIP + 20B L2 + 16B ENQ = 52B */
	assert(prog.param_len == 52U);
	assert(fdo_get_be32(&prog.params[16U]) == 0x4000000eU); /* L2 header word */
	assert(fdo_get_be16(&prog.params[32U]) == 0x0800U);     /* IPv4 EtherType */
	assert(fdo_get_be16(&prog.params[36U]) == 0xffffU);     /* ENQ disable frag */
	assert(fdo_get_be32(&prog.params[40U]) == 0x2baU);      /* ENQ target FQID */

	/* 2. Routed VLAN POP without ingress VID must fail; with VID emits 04 11 12 21 41 01 */
	memset(&spec, 0, sizeof(spec));
	spec.flow_class = FDO_FLOW_IPV4_ROUTED;
	spec.match.addr_family = 4U;
	spec.actions.action_mask = FDO_ACT_STRIP_ALL_VLAN | FDO_ACT_DEC_TTL_HLIM | FDO_ACT_REWRITE_L2_MAC;
	assert(fdo_210_emit_fe_program(&spec, &ctx, &prog) == FDO_EINVAL);
	spec.match.ingress_vlan_vid = 100U;
	assert(fdo_210_emit_fe_program(&spec, &ctx, &prog) == FDO_OK);
	assert(prog.opcodes[0] == FDO_OPC_UPDATE_ETH_RX_STATS);
	assert(prog.opcodes[1] == FDO_OPC_STRIP_ETH_HDR);
	assert(prog.opcodes[2] == FDO_OPC_STRIP_ALL_VLAN_HDRS);
	assert(prog.opcodes[3] == FDO_OPC_UPDATE_TTL);
	assert(prog.opcodes[4] == FDO_OPC_INSERT_L2_HDR);
	assert(prog.opcodes[5] == FDO_OPC_ENQUEUE_PKT);
	/* 4B(04) + 12B(12) + 4B(21) + 20B(41) + 16B(01) = 56B */
	assert(prog.param_len == 56U);
	assert(fdo_get_be32(&prog.params[0U]) == 0x00023400U); /* 0x04 stats_off */
	assert(fdo_get_be16(&prog.params[4U]) == 100U);        /* 0x12 real ingress VID */
	assert(fdo_get_be32(&prog.params[8U]) == 0x00023400U); /* 0x12 stats_off */

	/* 3. IPv6 QinQ 2-tag push updates outer EtherType to S-tag TPID 0x88A8 */
	memset(&spec, 0, sizeof(spec));
	spec.flow_class = FDO_FLOW_IPV6_ROUTED;
	spec.match.addr_family = 6U;
	spec.actions.action_mask = FDO_ACT_DEC_TTL_HLIM | FDO_ACT_PUSH_VLAN |
				   FDO_ACT_PUSH_VLAN_OUTER | FDO_ACT_REWRITE_L2_MAC;
	fdo_put_be16((uint8_t *)&spec.actions.push_vlan_tpid, 0x8100U);
	fdo_put_be16((uint8_t *)&spec.actions.push_vlan_tci, 0x0014U);
	fdo_put_be16((uint8_t *)&spec.actions.push_vlan_tpid2, 0x88a8U);
	fdo_put_be16((uint8_t *)&spec.actions.push_vlan_tci2, 0x000aU);
	assert(fdo_210_emit_fe_program(&spec, &ctx, &prog) == FDO_OK);
	assert(prog.opcodes[0] == FDO_OPC_UPDATE_ETH_RX_STATS);
	assert(prog.opcodes[1] == FDO_OPC_STRIP_ETH_HDR);
	assert(prog.opcodes[2] == FDO_OPC_STRIP_ALL_VLAN_HDRS);
	assert(prog.opcodes[3] == FDO_OPC_UPDATE_HOPLIMIT);
	assert(prog.opcodes[4] == FDO_OPC_INSERT_VLAN_HDR);
	assert(prog.opcodes[5] == FDO_OPC_INSERT_L2_HDR);
	assert(prog.opcodes[6] == FDO_OPC_ENQUEUE_PKT);
	/* 4(04) + 12(12) + 4(29) + 16(42 QinQ) + 20(41) + 16(01) = 72B */
	assert(prog.param_len == 72U);
	assert(fdo_get_be32(&prog.params[20U]) == ((2U << 24) | 0x00023400U));
	assert(fdo_get_be16(&prog.params[52U]) == 0x88a8U); /* L2 outer EtherType = S-tag */

	/* 4. PPPoE + F-262 MTU-shrink frag + W3-3 0x44 INSERT_L3_HDR + 0x14 STRIP_PPPoE */
	memset(&spec, 0, sizeof(spec));
	spec.flow_class = FDO_FLOW_IPV4_ROUTED;
	spec.match.addr_family = 4U;
	spec.actions.action_mask = FDO_ACT_PREEMPT_MTU_FRAG | FDO_ACT_STRIP_PPPOE |
				   FDO_ACT_DEC_TTL_HLIM | FDO_ACT_INSERT_L3_TNL |
				   FDO_ACT_PUSH_PPPOE | FDO_ACT_REWRITE_L2_MAC;
	spec.actions.egress_mtu = 1492U;
	spec.actions.tnl_type = 1U;
	spec.actions.tnl_hdr_len = 40U;
	spec.actions.push_pppoe_session_id = 0x0042U;
	assert(fdo_210_emit_fe_program(&spec, &ctx, &prog) == FDO_OK);
	assert(prog.opcodes[0] == FDO_OPC_PREEMPTIVE_CHECKS);
	assert(prog.opcodes[1] == FDO_OPC_UPDATE_ETH_RX_STATS);
	assert(prog.opcodes[2] == FDO_OPC_STRIP_ETH_HDR);
	assert(prog.opcodes[3] == FDO_OPC_STRIP_ALL_VLAN_HDRS);
	assert(prog.opcodes[4] == FDO_OPC_STRIP_PPPOE_HDR); /* 0x14 */
	assert(prog.opcodes[5] == FDO_OPC_UPDATE_TTL);
	assert(prog.opcodes[6] == FDO_OPC_INSERT_L3_HDR);
	assert(prog.opcodes[7] == FDO_OPC_INSERT_PPPOE_HDR);
	assert(prog.opcodes[8] == FDO_OPC_INSERT_L2_HDR);
	assert(prog.opcodes[9] == FDO_OPC_ENQUEUE_PKT);
	assert(fdo_get_be16(&prog.params[prog.enqueue_param_off]) == 1492U);
	assert(prog.params[prog.enqueue_param_off + 2U] == 40U); /* F-358 hdr_xpnd_sz */
	assert(prog.params[prog.enqueue_param_off + 3U] == 9U);  /* frag_bpid */
	assert(fdo_get_be32(&prog.params[prog.enqueue_param_off + 12U]) == 0x00023500U);
	assert(prog.params[0U] == (uint8_t)prog.enqueue_param_off); /* pre_off mtu_offset */
	assert(prog.params[1U] == 0x03U); /* TX_VALIDATE | DFBIT_HONOR (IPv4) */

	/* 5. F-343 IPsec NAT-T inbound: 0x06 (136B) + 0x17 (8B) + 0x03 (0B) = 144B */
	memset(&spec, 0, sizeof(spec));
	spec.flow_class = FDO_FLOW_IPSEC_NATT_IN;
	spec.actions.target_tx_fqid = 0x444U;
	assert(fdo_210_emit_fe_program(&spec, &ctx, &prog) == FDO_OK);
	assert(prog.opcode_count == 3U && prog.param_len == 144U);
	assert(prog.opcodes[0] == FDO_OPC_PREEMPT_IPSEC);
	assert(prog.opcodes[1] == FDO_OPC_STRIP_L2_HDR);
	assert(prog.opcodes[2] == FDO_OPC_ENQUEUE_ONLY);

	/* 6. DDR ehash table: 16B bucket stride + Bucket 0 clean (F-263) + >4 GiB reject */
	struct mock_dma_ctx dctx = { .next_dma = 0x80000000ULL };
	struct fdo_hal_ops hal;
	struct fdo_ehash_table tbl;
	memset(&hal, 0, sizeof(hal));
	hal.os_ctx = &dctx;
	hal.dma32_alloc = mock_dma32_alloc;
	hal.dma32_free = mock_dma32_free;
	hal.dma_sync_for_device = mock_dma_sync;
	hal.dma_wmb = mock_dma_wmb;

	assert(fdo_210_ehash_table_create(&hal, 1024U, 50U, 0U, &tbl) == FDO_OK);
	assert(dctx.last_alloc_size == 1024U * 16U); /* 16B stride, NOT 8B */
	assert(fdo_get_be64((const uint8_t *)tbl.buckets_dma.cpu_addr) == 0ULL);
	assert(fdo_210_ehash_bucket_head_write(&hal, &tbl, 1U, 0x81000040ULL) == FDO_OK);
	/* Bucket 1 lands at byte offset 16, NOT 8 */
	assert(fdo_get_be64((const uint8_t *)tbl.buckets_dma.cpu_addr + 16U) == 0x81000040ULL);
	assert(fdo_get_be64((const uint8_t *)tbl.buckets_dma.cpu_addr + 8U) == 0ULL);
	assert(fdo_210_ehash_bucket_head_write(&hal, &tbl, 0U, 0x100000000ULL) == FDO_ERANGE);
	fdo_210_ehash_table_destroy(&hal, &tbl);

	dctx.next_dma = 0xFFFFF000ULL;
	assert(fdo_210_ehash_table_create(&hal, 1024U, 50U, 0U, &tbl) == FDO_ERANGE);

	printf("PASS: test_fe_opcodes (exact 210 wire structs, 0x14 PPPoE, 16B ehash stride, Bucket 0, DMA32)\n");
	return 0;
}
