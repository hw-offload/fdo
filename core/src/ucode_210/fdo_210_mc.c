/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * F-355 (W3-5): freestanding routed multicast replication record encoders for
 * QEF 210.10.1 FE-VM external hash. Byte-identical to fman_pcd_mc.h.
 */
#include "fdo_core/fdo_210_mc.h"
#include "fdo_core/fdo_210_ehash.h"
#include "fdo_core/fdo_types.h"

static uint16_t mc_pack_flags(uint32_t opc_off, uint32_t param_off)
{
	return (uint16_t)((((opc_off >> 2) & 0x1FU) << 6) |
			  ((param_off >> 2) & 0x3FU));
}

bool fdo_210_mc_addr_ok(uint64_t addr)
{
	return addr != 0ULL && (addr & 7ULL) == 0ULL &&
	       (addr & ~FDO_MC_ADDR_MASK) == 0ULL;
}

int fdo_210_mc_members_check(const struct fdo_210_mc_member *m, uint32_t count)
{
	uint32_t i, j;

	if (!m || count == 0U || count > FDO_MC_MAX_MEMBERS)
		return FDO_EINVAL;
	if (m[0].eth_type != 0x0800U && m[0].eth_type != 0x86DDU)
		return FDO_EINVAL;

	for (i = 0U; i < count; i++) {
		if (m[i].tx_fqid == 0U || m[i].tx_fqid > 0x00FFFFFFU ||
		    m[i].eth_type != m[0].eth_type)
			return FDO_EINVAL;
		for (j = 0U; j < i; j++) {
			if (m[j].tx_fqid == m[i].tx_fqid)
				return FDO_EEXIST;
		}
	}
	return FDO_OK;
}

int fdo_210_mc_encode_member(uint8_t *rec,
			     const struct fdo_210_mc_member *m,
			     uint64_t next_dma, uint64_t ctx_dma)
{
	uint8_t *p;
	uint8_t *e;

	if (!rec || !m)
		return FDO_EINVAL;
	if ((next_dma != 0ULL && !fdo_210_mc_addr_ok(next_dma)) ||
	    m->tx_fqid == 0U || m->tx_fqid > 0x00FFFFFFU ||
	    (m->eth_type != 0x0800U && m->eth_type != 0x86DDU))
		return FDO_EINVAL;

	p = rec + FDO_MC_MEMBER_PARAM_OFF;
	e = rec + FDO_MC_MEMBER_ENQ_OFF;

	fdo_put_be16(rec + 0U,
		     mc_pack_flags(FDO_MC_MEMBER_OPC_OFF, FDO_MC_MEMBER_PARAM_OFF));
	fdo_put_be16(rec + 2U, (uint16_t)(next_dma >> 32));
	fdo_put_be32(rec + 4U, (uint32_t)next_dma);

	rec[FDO_MC_MEMBER_OPC_OFF + 0U] = FDO_OPC_INSERT_L2_HDR;
	rec[FDO_MC_MEMBER_OPC_OFF + 1U] = FDO_OPC_ENQUEUE_PKT;

	/* Vendor create_ethernet_hm(): hdrlen 14, two pad bytes */
	fdo_put_be32(p + 0U, 0x4000000EU);
	fdo_memcpy(p + 4U, m->dst, 6U);
	fdo_memcpy(p + 10U, m->src, 6U);
	fdo_put_be16(p + 16U, m->eth_type);

	/* en_ehash_enqueue_param: fragmentation disabled (0xffff), bpid 0 */
	fdo_put_be16(e + 0U, 0xFFFFU);
	fdo_put_be32(e + 4U, m->tx_fqid & 0x00FFFFFFU);

	fdo_put_be64(rec + FDO_MC_MEMBER_CTX_PTR_OFF, ctx_dma);
	return FDO_OK;
}

int fdo_210_mc_encode_root(uint8_t *rec, const uint8_t *key,
			   uint16_t eth_type, uint32_t stats_off,
			   uint64_t first_member_dma, uint64_t ctx_dma)
{
	uint8_t *o;
	uint8_t *p;
	uint8_t l3_opc;

	if (!rec || !key || !fdo_210_mc_addr_ok(first_member_dma) || stats_off == 0U)
		return FDO_EINVAL;
	if (eth_type == 0x0800U)
		l3_opc = FDO_OPC_UPDATE_TTL;
	else if (eth_type == 0x86DDU)
		l3_opc = FDO_OPC_UPDATE_HOPLIMIT;
	else
		return FDO_EINVAL;

	o = rec + FDO_MC_ROOT_OPC_OFF;
	p = rec + FDO_MC_ROOT_PARAM_OFF;

	/* Production records never set 0x3000 stats view (F-189) */
	fdo_put_be16(rec + 0U,
		     mc_pack_flags(FDO_MC_ROOT_OPC_OFF, FDO_MC_ROOT_PARAM_OFF));
	fdo_memcpy(rec + FDO_MC_KEY_OFF, key, FDO_MC_ROOT_KEY_SIZE);

	/* Opcode 0 is UPDATE_ETH_RX_STATS (0x11 must NEVER be opcode 0 on 210.10.1) */
	o[0] = FDO_OPC_UPDATE_ETH_RX_STATS;
	o[1] = FDO_OPC_STRIP_ETH_HDR;
	o[2] = FDO_OPC_STRIP_ALL_VLAN_HDRS;
	o[3] = l3_opc;
	o[4] = FDO_OPC_REPLICATE_PKT;

	fdo_put_be32(p + 0U, stats_off & 0x00FFFFFFU);
	/* en_ehash_strip_all_vlan_hdrs: vid 0, stats word at +8, op_flags 0 */
	fdo_put_be32(p + 8U, stats_off & 0x00FFFFFFU);
	/* p + 16..19: zero DSCP/traffic-class word for 0x21 / 0x29 */
	fdo_put_be64(rec + FDO_MC_ROOT_REPL_OFF, first_member_dma);
	fdo_put_be64(rec + FDO_MC_ROOT_CTX_PTR_OFF, ctx_dma);
	return FDO_OK;
}

int fdo_210_mc_root_swap_first(const struct fdo_hal_ops *hal,
			       uint8_t *root_rec,
			       uint64_t new_first_dma)
{
	if (!hal || !root_rec || !fdo_210_mc_addr_ok(new_first_dma))
		return FDO_EINVAL;

	/* Single aligned 64-bit store at +96 publishes the new member chain atomically */
	if (hal->dma_wmb)
		hal->dma_wmb(hal->os_ctx);
	fdo_write_be64_atomic(root_rec + FDO_MC_ROOT_REPL_OFF, new_first_dma);
	if (hal->dma_wmb)
		hal->dma_wmb(hal->os_ctx);
	return FDO_OK;
}
