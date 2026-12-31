/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fdo_core/fdo_210_ehash.h"
#include "fdo_core/fdo_210_ipsec_oh.h"
#include "fdo_core/fdo_210_mc.h"
#include "fdo_core/fdo_hc.h"
#include "fdo_core/fdo_keygen.h"
#include "fdo_core/fdo_soft_parser.h"
#include "fdo_core/fdo_ucode.h"
#include "fdo_core/fdo_types.h"

extern bool fdo_cc_key_size_valid(uint8_t key_size);
extern uint32_t fdo_cc_node_muram_bytes(uint8_t key_size, uint16_t max_keys, bool masked);

struct full_mock {
	struct fdo_substrate_info sub;
	uint8_t  muram[65536];
	uint32_t muram_bump;
	int      muram_live_allocs;
	int      dma_live_allocs;
	int      host_live_allocs;
	uint64_t next_dma;
	uint32_t bmi_regs[64];
	uint32_t kg_ar;
	uint32_t kg_awr[23];
	uint32_t kg_schemes[32][23];
	uint32_t kg_cpp[8];
	uint32_t kg_sp[64];
	int      hc_sync_rc;
	int      hc_sync_calls;
};

static int fm_get_sub(void *ctx, struct fdo_substrate_info *out)
{
	*out = ((struct full_mock *)ctx)->sub;
	return FDO_OK;
}

static uint32_t fm_rd32(void *ctx, uint32_t off)
{
	struct full_mock *m = ctx;
	if (off == FDO_FMKG_AR_OFF)
		return m->kg_ar & ~FDO_FMKG_AR_GO;
	if (off >= FDO_FMKG_AWR_OFF && off < FDO_FMKG_AWR_OFF + (23U * 4U))
		return m->kg_awr[(off - FDO_FMKG_AWR_OFF) / 4U];
	if (off >= 0x80000U && off < 0xA0000U) {
		uint32_t rel = (off & 0xFFFU) / 4U;
		if (rel < 64U)
			return m->bmi_regs[rel];
	}
	return 0U;
}

static void fm_wr32(void *ctx, uint32_t off, uint32_t val)
{
	struct full_mock *m = ctx;
	if (off >= FDO_FMKG_AWR_OFF && off < FDO_FMKG_AWR_OFF + (23U * 4U)) {
		m->kg_awr[(off - FDO_FMKG_AWR_OFF) / 4U] = val;
		return;
	}
	if (off == FDO_FMKG_AR_OFF) {
		uint32_t sel = val & 0x03000000U;
		uint32_t sch = (val >> FDO_FMKG_AR_NUM_SHIFT) & 0x3FU;
		uint32_t pid = val & 0x3FU;
		bool is_read = (val & FDO_FMKG_AR_READ) != 0U;
		m->kg_ar = val & ~FDO_FMKG_AR_GO;
		if (sel == FDO_FMKG_AR_SEL_SCHEME && sch < 32U) {
			if (!is_read)
				memcpy(m->kg_schemes[sch], m->kg_awr, sizeof(m->kg_awr));
			else
				memcpy(m->kg_awr, m->kg_schemes[sch], sizeof(m->kg_awr));
		} else if (sel == FDO_FMKG_AR_SEL_CLS_PLAN && pid < 64U) {
			if (!is_read)
				m->kg_cpp[pid & 7U] = m->kg_awr[0];
			else
				m->kg_awr[0] = m->kg_cpp[pid & 7U];
		} else if (sel == FDO_FMKG_AR_SEL_PORT_ENTRY && pid < 64U) {
			if (!is_read)
				m->kg_sp[pid] = m->kg_awr[0];
			else
				m->kg_awr[0] = m->kg_sp[pid];
		}
		return;
	}
	if (off >= 0x80000U && off < 0xA0000U) {
		uint32_t rel = (off & 0xFFFU) / 4U;
		if (rel < 64U)
			m->bmi_regs[rel] = val;
	}
}

static void fm_muram_to(void *ctx, uint32_t off, const void *src, size_t len)
{
	struct full_mock *m = ctx;
	assert(off + len <= sizeof(m->muram));
	memcpy(m->muram + off, src, len);
}

static void fm_muram_from(void *ctx, void *dst, uint32_t off, size_t len)
{
	struct full_mock *m = ctx;
	assert(off + len <= sizeof(m->muram));
	memcpy(dst, m->muram + off, len);
}

static void fm_muram_set(void *ctx, uint32_t off, uint8_t val, size_t len)
{
	struct full_mock *m = ctx;
	assert(off + len <= sizeof(m->muram));
	memset(m->muram + off, val, len);
}

static int32_t fm_muram_alloc(void *ctx, size_t size, size_t align)
{
	struct full_mock *m = ctx;
	uint32_t a = (align > 1U) ? (uint32_t)align : 16U;
	uint32_t off = (m->muram_bump + (a - 1U)) & ~(a - 1U);
	if (off + size > sizeof(m->muram))
		return FDO_ENOMEM;
	m->muram_bump = off + (uint32_t)size;
	m->muram_live_allocs++;
	return (int32_t)off;
}

static void fm_muram_free(void *ctx, int32_t off, size_t size)
{
	struct full_mock *m = ctx;
	(void)off; (void)size;
	assert(m->muram_live_allocs > 0);
	m->muram_live_allocs--;
}

static int fm_dma_alloc(void *ctx, size_t size, size_t align, struct fdo_dma_buf *out)
{
	struct full_mock *m = ctx;
	void *p;
	uint64_t a = (align > 64U) ? (uint64_t)align : 64ULL;
	uint64_t d = (m->next_dma + (a - 1ULL)) & ~(a - 1ULL);
	if (d + size > FDO_FMAN_DMA32_LIMIT)
		return FDO_ENOMEM;
	p = calloc(1U, size);
	if (!p)
		return FDO_ENOMEM;
	m->next_dma = d + (uint64_t)size;
	m->dma_live_allocs++;
	out->cpu_addr = p;
	out->dma_addr = d;
	out->size = size;
	out->os_priv = NULL;
	return FDO_OK;
}

static void fm_dma_free(void *ctx, struct fdo_dma_buf *buf)
{
	struct full_mock *m = ctx;
	assert(m->dma_live_allocs > 0);
	free(buf->cpu_addr);
	buf->cpu_addr = NULL;
	buf->dma_addr = 0ULL;
	m->dma_live_allocs--;
}

static void *fm_host_alloc(void *ctx, size_t size)
{
	struct full_mock *m = ctx;
	void *p = calloc(1U, size);
	if (p)
		m->host_live_allocs++;
	return p;
}

static void fm_host_free(void *ctx, void *ptr, size_t size)
{
	struct full_mock *m = ctx;
	(void)size;
	if (ptr) {
		assert(m->host_live_allocs > 0);
		m->host_live_allocs--;
		free(ptr);
	}
}

static int fm_port_info(void *ctx, uint8_t pid, struct fdo_port_hw_info *out)
{
	(void)ctx;
	memset(out, 0, sizeof(*out));
	out->hw_port_id = pid;
	out->default_rx_fqid = 0x100U;
	out->port_ccsr_offset = 0x80000U + ((uint32_t)pid << 12);
	return FDO_OK;
}

static int fm_hc_sync(void *ctx)
{
	struct full_mock *m = ctx;
	m->hc_sync_calls++;
	return m->hc_sync_rc;
}

static void fm_nop(void *ctx) { (void)ctx; }

static void init_full_mock(struct full_mock *m, struct fdo_hal_ops *hal)
{
	memset(m, 0, sizeof(*m));
	m->sub.magic = FDO_DPAA1_SUBSTRATE_MAGIC;
	m->sub.version = FDO_DPAA1_SUBSTRATE_VERSION;
	m->sub.ucode_family = 210U;
	m->sub.ucode_major = 10U;
	m->sub.ucode_minor = 1U;
	m->sub.ucode_source = FDO_UCODE_SRC_OVERRIDE;
	m->sub.muram_total_bytes = FDO_LS1046A_MURAM_TOTAL_BYTES;
	m->sub.muram_pcd_reserved = FDO_PCD_MURAM_RESERVED_BYTES;
	m->sub.flags = FDO_SUB_CAP_HC_INV0_SYNC | FDO_SUB_CAP_OFFLOAD_TX_WQ6_CGR;
	m->muram_bump = 0x100U;
	m->next_dma = 0x20000000ULL;
	m->bmi_regs[0x00U / 4U] = 0x80000001U; /* RCFG */
	m->bmi_regs[0x20U / 4U] = 0x80500002U; /* RFNE */
	m->bmi_regs[0x2CU / 4U] = 0xDEADBEEFU; /* RPSO sentinel */
	m->bmi_regs[0x34U / 4U] = 0x00000000U; /* RCCB */

	memset(hal, 0, sizeof(*hal));
	hal->os_ctx = m;
	hal->get_substrate_info = fm_get_sub;
	hal->ccsr_read32 = fm_rd32;
	hal->ccsr_write32 = fm_wr32;
	hal->muram_memcpy_to = fm_muram_to;
	hal->muram_memcpy_from = fm_muram_from;
	hal->muram_memset = fm_muram_set;
	hal->muram_alloc = fm_muram_alloc;
	hal->muram_free = fm_muram_free;
	hal->dma32_alloc = fm_dma_alloc;
	hal->dma32_free = fm_dma_free;
	hal->dma_wmb = fm_nop;
	hal->dma_rmb = fm_nop;
	hal->host_alloc = fm_host_alloc;
	hal->host_free = fm_host_free;
	hal->port_get_info = fm_port_info;
	hal->hc_inv0_sync = fm_hc_sync;
}

static void test_hc_frame_and_f293_latch(void)
{
	uint8_t frame[FDO_HC_FRAME_LEN];
	uint32_t st = 99U;
	struct full_mock m;
	struct fdo_hal_ops hal;
	struct fdo_instance fdo;

	assert(fdo_hc_encode_sync_frame(frame, 0x12345678U) == FDO_OK);
	assert(fdo_get_be32(frame + 0U) == 0x20000002U);
	assert(fdo_get_be32(frame + 12U) == 0x12345678U);
	assert(fdo_hc_check_conf_frame(frame, 0x12345678U, &st) == FDO_OK);
	assert(st == 0U);
	assert(fdo_hc_check_conf_frame(frame, 0x12345679U, &st) == FDO_EIO);
	fdo_put_be32(frame + 4U, 0x00000001U);
	assert(fdo_hc_check_conf_frame(frame, 0x12345678U, &st) == FDO_EIO);
	assert(st == 1U);

	/* F-293: permanent inv0_faulted latch on timeout */
	init_full_mock(&m, &hal);
	assert(fdo_core_init(&fdo, &hal) == FDO_OK);
	assert(!fdo_hc_is_faulted(&fdo));
	assert(fdo_hc_sync_barrier(&fdo) == FDO_OK);
	assert(fdo.hc.sync_ok == 1ULL);

	m.hc_sync_rc = FDO_ETIMEDOUT;
	assert(fdo_hc_sync_barrier(&fdo) == FDO_ETIMEDOUT);
	assert(fdo_hc_is_faulted(&fdo));
	assert(fdo.hc.sync_timeouts == 1ULL);
	m.hc_sync_rc = FDO_OK;
	/* Subsequent barrier MUST fail closed without calling HAL again */
	int prev_calls = m.hc_sync_calls;
	assert(fdo_hc_sync_barrier(&fdo) == FDO_EIO);
	assert(m.hc_sync_calls == prev_calls);
	fdo_core_teardown(&fdo);
}

static void test_ipsec_natt_and_oh_frag(void)
{
	struct full_mock m;
	struct fdo_hal_ops hal;
	struct fdo_instance fdo;
	struct fdo_fe_emit_ctx frag_ctx;
	uint8_t rec[FDO_EHASH_FLOW_REC_SIZE];
	uint8_t slot = 0xFFU;
	bool empty = false;
	size_t opc_off = 8U + 52U;
	size_t param_off = opc_off + 16U;

	assert(fdo_210_ipsec_oh_port_valid(0x05U));
	assert(!fdo_210_ipsec_oh_port_valid(0x08U));
	assert(fdo_210_ipsec_oh_frag_ctx(0x8100U, 0x8200U, 9U, &frag_ctx) == FDO_OK);
	assert(frag_ctx.oh_frag && !frag_ctx.frag_disable && frag_ctx.frag_bpid == 9U);
	assert(fdo_210_ipsec_oh_frag_ctx(0U, 0x8200U, 9U, &frag_ctx) == FDO_EINVAL);

	/* fdo_210_ipsec_validate_spec across all 3 IPsec flow classes */
	{
		struct fdo_flow_spec s;

		assert(fdo_210_ipsec_validate_spec(NULL) == FDO_EINVAL);
		memset(&s, 0, sizeof(s));
		s.flow_class = FDO_FLOW_IPSEC_OUTBOUND;
		assert(fdo_210_ipsec_validate_spec(&s) == FDO_EINVAL);
		s.actions.target_tx_fqid = 0x1234U;
		assert(fdo_210_ipsec_validate_spec(&s) == FDO_OK);

		memset(&s, 0, sizeof(s));
		s.flow_class = FDO_FLOW_IPSEC_INBOUND;
		assert(fdo_210_ipsec_validate_spec(&s) == FDO_EINVAL);
		s.match.in_xfrm_tag = 7U;
		assert(fdo_210_ipsec_validate_spec(&s) == FDO_OK);

		memset(&s, 0, sizeof(s));
		s.flow_class = FDO_FLOW_IPSEC_NATT_IN;
		assert(fdo_210_ipsec_validate_spec(&s) == FDO_EINVAL);
		s.match.ip_proto = 17U;
		assert(fdo_210_ipsec_validate_spec(&s) == FDO_EINVAL);
		s.actions.target_tx_fqid = 0x5678U;
		assert(fdo_210_ipsec_validate_spec(&s) == FDO_OK);

		s.flow_class = FDO_FLOW_IPV4_ROUTED;
		assert(fdo_210_ipsec_validate_spec(&s) == FDO_EINVAL);
	}

	init_full_mock(&m, &hal);
	assert(fdo_core_init(&fdo, &hal) == FDO_OK);

	memset(rec, 0, sizeof(rec));
	rec[opc_off] = FDO_OPC_PREEMPT_IPSEC;
	assert(fdo_210_natt_slot_add(&fdo, rec, 50U, 0x11223344U, 0x001234U, &slot) == FDO_OK);
	assert(slot == 0U);
	assert(fdo_get_be16(rec + param_off) == 0x0001U);
	assert(fdo_get_be32(rec + param_off + 8U) == 0x11223344U);
	assert(fdo_get_be32(rec + param_off + 12U) == 0x001234U);
	/* Duplicate SPI rejected */
	assert(fdo_210_natt_slot_add(&fdo, rec, 50U, 0x11223344U, 0x001234U, &slot) == FDO_EEXIST);

	/* Second SPI takes slot 1 */
	assert(fdo_210_natt_slot_add(&fdo, rec, 50U, 0x55667788U, 0x005678U, &slot) == FDO_OK);
	assert(slot == 1U);
	assert(fdo_get_be16(rec + param_off) == 0x0003U);

	/* Delete slot 0 cleanly -> SPI cleared after barrier */
	assert(fdo_210_natt_slot_del(&fdo, rec, 50U, 0U, &empty) == FDO_OK);
	assert(!empty);
	assert(fdo_get_be16(rec + param_off) == 0x0002U);
	assert(fdo_get_be32(rec + param_off + 8U) == 0U);

	/* Failed delete barrier keeps SPI word intact (F-343 / F-293) */
	m.hc_sync_rc = FDO_ETIMEDOUT;
	assert(fdo_210_natt_slot_del(&fdo, rec, 50U, 1U, &empty) == FDO_ETIMEDOUT);
	assert(fdo_get_be16(rec + param_off) == 0x0000U);
	assert(fdo_get_be32(rec + param_off + 16U) == 0x55667788U);
	fdo_core_teardown(&fdo);
}

static void test_multicast_f355_encoders(void)
{
	struct fdo_210_mc_member mems[2];
	uint8_t mrec[FDO_EHASH_FLOW_REC_SIZE];
	uint8_t rrec[FDO_EHASH_FLOW_REC_SIZE];
	uint8_t key[50];
	struct full_mock m;
	struct fdo_hal_ops hal;

	init_full_mock(&m, &hal);
	memset(mems, 0, sizeof(mems));
	mems[0].tx_fqid = 0x201U;
	mems[0].eth_type = 0x0800U;
	mems[0].dst[0] = 0x01U; mems[0].dst[5] = 0x05U;
	mems[0].src[0] = 0x02U; mems[0].src[5] = 0x10U;
	mems[1] = mems[0];
	mems[1].tx_fqid = 0x202U;

	assert(fdo_210_mc_members_check(mems, 2U) == FDO_OK);
	mems[1].tx_fqid = 0x201U;
	assert(fdo_210_mc_members_check(mems, 2U) == FDO_EEXIST);
	mems[1].tx_fqid = 0x202U;

	memset(mrec, 0, sizeof(mrec));
	assert(fdo_210_mc_encode_member(mrec, &mems[0], 0x20001000ULL, 0x20000200ULL) == FDO_OK);
	assert(mrec[FDO_MC_MEMBER_OPC_OFF + 0U] == FDO_OPC_INSERT_L2_HDR);
	assert(mrec[FDO_MC_MEMBER_OPC_OFF + 1U] == FDO_OPC_ENQUEUE_PKT);
	assert(fdo_get_be32(mrec + FDO_MC_MEMBER_PARAM_OFF) == 0x4000000EU);
	assert(fdo_get_be16(mrec + FDO_MC_MEMBER_ENQ_OFF) == 0xFFFFU);
	assert(fdo_get_be32(mrec + FDO_MC_MEMBER_ENQ_OFF + 4U) == 0x201U);
	assert(fdo_get_be64(mrec + FDO_MC_MEMBER_CTX_PTR_OFF) == 0x20000200ULL);

	memset(key, 0xAB, sizeof(key));
	memset(rrec, 0, sizeof(rrec));
	assert(fdo_210_mc_encode_root(rrec, key, 0x0800U, 0x8100U,
				      0x20001000ULL, 0x20000400ULL) == FDO_OK);
	assert(rrec[FDO_MC_ROOT_OPC_OFF + 0U] == FDO_OPC_UPDATE_ETH_RX_STATS);
	assert(rrec[FDO_MC_ROOT_OPC_OFF + 1U] == FDO_OPC_STRIP_ETH_HDR);
	assert(rrec[FDO_MC_ROOT_OPC_OFF + 2U] == FDO_OPC_STRIP_ALL_VLAN_HDRS);
	assert(rrec[FDO_MC_ROOT_OPC_OFF + 3U] == FDO_OPC_UPDATE_TTL);
	assert(rrec[FDO_MC_ROOT_OPC_OFF + 4U] == FDO_OPC_REPLICATE_PKT);
	assert(fdo_get_be64(rrec + FDO_MC_ROOT_REPL_OFF) == 0x20001000ULL);
	assert(fdo_get_be64(rrec + FDO_MC_ROOT_CTX_PTR_OFF) == 0x20000400ULL);

	/* Atomic 64-bit swap of first member pointer */
	assert(fdo_210_mc_root_swap_first(&hal, rrec, 0x20002000ULL) == FDO_OK);
	assert(fdo_get_be64(rrec + FDO_MC_ROOT_REPL_OFF) == 0x20002000ULL);
}

static void test_full_210_backend_lifecycle(void)
{
	struct full_mock m;
	struct fdo_hal_ops hal;
	struct fdo_instance fdo;
	struct fdo_flow_spec spec;
	struct fdo_flow_handle *h = NULL;
	struct fdo_flow_stats stats;

	init_full_mock(&m, &hal);
	assert(fdo_core_init(&fdo, &hal) == FDO_OK);
	assert(m.muram_live_allocs == 1); /* per-PCD int_buf acquired */

	assert(fdo_core_port_engage(&fdo, 0x10U, (1U << FDO_FLOW_IPV4_ROUTED)) == FDO_OK);
	assert(m.bmi_regs[0x20U / 4U] == 0x80500002U); /* RFNE untouched */
	assert(m.bmi_regs[0x2CU / 4U] == 0xDEADBEEFU); /* RPSO untouched */
	assert(m.bmi_regs[0x34U / 4U] != 0U);          /* RCCB points to MURAM root AD */
	assert(m.kg_sp[0x10U] != 0U);                  /* KeyGen scheme bound */

	memset(&spec, 0, sizeof(spec));
	spec.flow_class = FDO_FLOW_IPV4_ROUTED;
	spec.os_cookie = 0xCAFEULL;
	spec.match.ingress_hw_port_id = 0x10U;
	spec.match.addr_family = 4U;
	spec.match.ip_proto = 6U;
	spec.match.src_ip.v4 = 0x0A000001U;
	spec.match.dst_ip.v4 = 0x0A000002U;
	spec.match.src_port = 12345U;
	spec.match.dst_port = 443U;
	spec.actions.action_mask = FDO_ACT_DEC_TTL_HLIM | FDO_ACT_REWRITE_L2_MAC;
	spec.actions.target_tx_fqid = 0x333U;

	assert(fdo_core_flow_add(&fdo, &spec, &h) == FDO_OK && h != NULL);
	assert(fdo_core_flow_stats(&fdo, h, &stats) == FDO_OK);
	assert(fdo_core_flow_del(&fdo, h) == FDO_OK);

	/* IPv6 routed flow add/del on same port */
	memset(&spec, 0, sizeof(spec));
	spec.flow_class = FDO_FLOW_IPV6_ROUTED;
	spec.match.ingress_hw_port_id = 0x10U;
	spec.match.addr_family = 6U;
	spec.match.ip_proto = 17U;
	spec.match.src_ip.v6[0] = 0x20U;
	spec.match.dst_ip.v6[0] = 0x20U;
	spec.match.dst_ip.v6[15] = 2U;
	spec.match.src_port = 5000U;
	spec.match.dst_port = 5001U;
	spec.actions.action_mask = FDO_ACT_DEC_TTL_HLIM | FDO_ACT_REWRITE_L2_MAC;
	spec.actions.target_tx_fqid = 0x334U;
	h = NULL;
	assert(fdo_core_flow_add(&fdo, &spec, &h) == FDO_OK && h != NULL);
	assert(fdo_core_flow_del(&fdo, h) == FDO_OK);

	/* Duplicate engage rejected; L2 bridge port engage/flow/disengage */
	assert(fdo_core_port_engage(&fdo, 0x10U, (1U << FDO_FLOW_IPV4_ROUTED)) == FDO_EEXIST);
	assert(fdo_core_port_engage(&fdo, 0x11U, (1U << FDO_FLOW_L2_BRIDGED)) == FDO_OK);
	memset(&spec, 0, sizeof(spec));
	spec.flow_class = FDO_FLOW_L2_BRIDGED;
	spec.match.ingress_hw_port_id = 0x11U;
	spec.match.dst_mac[0] = 0x02U;
	spec.match.dst_mac[5] = 0x01U;
	spec.actions.target_tx_fqid = 0x335U;
	h = NULL;
	assert(fdo_core_flow_add(&fdo, &spec, &h) == FDO_OK && h != NULL);
	assert(fdo_core_flow_del(&fdo, h) == FDO_OK);
	assert(fdo_core_port_disengage_s0(&fdo, 0x11U) == FDO_OK);
	assert(fdo_core_port_disengage_s0(&fdo, 0x11U) == FDO_ENOENT);

	/* W4-2/W4-3 recovery & S0 disengage */
	assert(fdo_core_port_recover(&fdo, 0x10U) == FDO_OK);
	assert(m.bmi_regs[0x34U / 4U] == 0U);          /* RCCB restored */
	assert(m.bmi_regs[0x2CU / 4U] == 0xDEADBEEFU); /* RPSO intact */
	assert(m.kg_sp[0x10U] == 0U);                  /* KG scheme unbound */
	assert(m.dma_live_allocs == 0);                /* 0 DDR slab leaks */

	fdo_core_teardown(&fdo);
	assert(m.muram_live_allocs == 0);              /* 0 MURAM leaks */
	assert(m.host_live_allocs == 0);               /* 0 host leaks */
}

static void test_cc_and_soft_parser(void)
{
	struct full_mock m;
	struct fdo_hal_ops hal;
	const uint8_t sp_code[8] = { 0x00U, 0x01U, 0x02U, 0x03U, 0xAAU, 0xBBU, 0xCCU, 0xDDU };
	struct fdo_sp_image img = {
		.code = sp_code,
		.code_len = sizeof(sp_code),
		.load_offset = 0x20U,
		.lcv_mask = 0x01U,
	};
	struct fdo_sp_image bad = img;

	/* RM §5.12 valid CC key sizes (13 is explicitly forbidden — F-150) */
	assert(fdo_cc_key_size_valid(1U));
	assert(fdo_cc_key_size_valid(16U));
	assert(fdo_cc_key_size_valid(56U));
	assert(!fdo_cc_key_size_valid(0U));
	assert(!fdo_cc_key_size_valid(13U));
	assert(fdo_cc_node_muram_bytes(16U, 16U, false) > 0U);
	assert(fdo_cc_node_muram_bytes(16U, 16U, true) > fdo_cc_node_muram_bytes(16U, 16U, false));
	assert(fdo_cc_node_muram_bytes(13U, 16U, false) == 0U);
	assert(fdo_cc_node_muram_bytes(16U, 0U, false) == 0U);

	/* Soft Parser validation + SRAM load */
	assert(fdo_soft_parser_validate(&img) == FDO_OK);
	bad.code_len = 3U;
	assert(fdo_soft_parser_validate(&bad) == FDO_EINVAL);
	bad = img;
	bad.load_offset = FDO_SOFT_PARSER_SRAM_BYTES;
	assert(fdo_soft_parser_validate(&bad) == FDO_ERANGE);
	assert(fdo_soft_parser_validate(NULL) == FDO_EINVAL);

	init_full_mock(&m, &hal);
	assert(fdo_soft_parser_load(&hal, &img) == FDO_OK);
	assert(fdo_soft_parser_load(NULL, &img) == FDO_EINVAL);
}

int main(void)
{
	test_hc_frame_and_f293_latch();
	test_ipsec_natt_and_oh_frag();
	test_multicast_f355_encoders();
	test_full_210_backend_lifecycle();
	test_cc_and_soft_parser();
	printf("PASS: test_ipsec_mc_hc (F-285 HC, F-293 latch, F-343 NAT-T, F-342 frag, F-355 MC, CC/SP, full 210 S0/S1/S0)\n");
	return 0;
}
