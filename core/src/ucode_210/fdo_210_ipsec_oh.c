/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * QEF 210.10.1 inline IPsec O/H port 0x05 validation, F-343 16-SPI NAT-T
 * live preempt table mutation, and F-342 post-SEC fragmentation helpers.
 */
#include "fdo_core/fdo_210_ipsec_oh.h"
#include "fdo_core/fdo_hc.h"
#include "fdo_core/fdo_ucode.h"
#include "fdo_core/fdo_types.h"

static size_t natt_align4(size_t v)
{
	return (v + 3U) & ~(size_t)3U;
}

bool fdo_210_ipsec_oh_port_valid(uint8_t hw_port_id)
{
	return hw_port_id >= FDO_IPSEC_OH_PORT_MIN &&
	       hw_port_id <= FDO_IPSEC_OH_PORT_MAX;
}

int fdo_210_ipsec_validate_spec(const struct fdo_flow_spec *spec)
{
	if (!spec)
		return FDO_EINVAL;

	if (spec->flow_class == FDO_FLOW_IPSEC_OUTBOUND) {
		/* Outbound IPsec MUST target CAAM SEC SA FQID, never 0 */
		if (spec->actions.target_tx_fqid == 0U ||
		    spec->actions.target_tx_fqid > 0x00FFFFFFU)
			return FDO_EINVAL;
		return FDO_OK;
	}
	if (spec->flow_class == FDO_FLOW_IPSEC_INBOUND) {
		/* Inbound post-SEC flow must carry O/H disambiguation tag */
		if (spec->match.in_xfrm_tag == 0U)
			return FDO_EINVAL;
		return FDO_OK;
	}
	if (spec->flow_class == FDO_FLOW_IPSEC_NATT_IN) {
		if (spec->match.ip_proto != 17U) /* UDP */
			return FDO_EINVAL;
		if (spec->actions.target_tx_fqid == 0U ||
		    spec->actions.target_tx_fqid > 0x00FFFFFFU)
			return FDO_EINVAL;
		return FDO_OK;
	}
	return FDO_EINVAL;
}

int fdo_210_natt_slot_add(struct fdo_instance *fdo,
			  uint8_t *record, uint8_t rec_key_size,
			  uint32_t spi_be, uint32_t sec_fqid,
			  uint8_t *slot_out)
{
	size_t opc_off, param_off, entry_off;
	uint16_t mask;
	uint8_t slot;

	if (!fdo || !record || rec_key_size == 0U ||
	    rec_key_size > FDO_EHASH_FLOW_KEY_MAX ||
	    spi_be == 0U || sec_fqid == 0U || sec_fqid > 0x00FFFFFFU ||
	    !slot_out)
		return FDO_EINVAL;
	if (fdo_hc_is_faulted(fdo))
		return FDO_EIO;

	opc_off = (size_t)FDO_EHASH_FLOW_KEY_OFF + natt_align4((size_t)rec_key_size);
	param_off = opc_off + FDO_FE_MAX_OPCODES;
	if (param_off + FDO_NATT_PREEMPT_SIZE > FDO_EHASH_FLOW_REC_SIZE)
		return FDO_EINVAL;
	if (record[opc_off] != FDO_OPC_PREEMPT_IPSEC)
		return FDO_EEXIST;

	mask = fdo_get_be16(record + param_off + FDO_NATT_ARR_MASK_OFF);
	for (slot = 0U; slot < FDO_NATT_MAX_SPI; slot++) {
		entry_off = param_off + FDO_NATT_SPI_ARRAY_OFF +
			    ((size_t)slot * FDO_NATT_SPI_ENTRY_SIZE);
		if (fdo_get_be32(record + entry_off) == spi_be)
			return FDO_EEXIST;
	}
	/*
	 * F-343: only a completed delete clears the SPI word; a slot whose
	 * prior delete barrier failed still holds its SPI and is skipped here.
	 */
	for (slot = 0U; slot < FDO_NATT_MAX_SPI; slot++) {
		entry_off = param_off + FDO_NATT_SPI_ARRAY_OFF +
			    ((size_t)slot * FDO_NATT_SPI_ENTRY_SIZE);
		if ((mask & (uint16_t)(1U << slot)) == 0U &&
		    fdo_get_be32(record + entry_off) == 0U)
			break;
	}
	if (slot >= FDO_NATT_MAX_SPI)
		return FDO_ENOSPC;

	entry_off = param_off + FDO_NATT_SPI_ARRAY_OFF +
		    ((size_t)slot * FDO_NATT_SPI_ENTRY_SIZE);
	fdo_put_be32(record + entry_off + 0U, spi_be);
	fdo_put_be32(record + entry_off + 4U, sec_fqid & 0x00FFFFFFU);
	if (fdo->hal.dma_wmb)
		fdo->hal.dma_wmb(fdo->hal.os_ctx);

	mask = (uint16_t)(mask | (uint16_t)(1U << slot));
	fdo_put_be16(record + param_off + FDO_NATT_ARR_MASK_OFF, mask);
	if (fdo->hal.dma_wmb)
		fdo->hal.dma_wmb(fdo->hal.os_ctx);

	*slot_out = slot;
	return FDO_OK;
}

int fdo_210_natt_slot_del(struct fdo_instance *fdo,
			  uint8_t *record, uint8_t rec_key_size,
			  uint8_t slot, bool *out_empty)
{
	size_t opc_off, param_off, entry_off;
	uint16_t mask;
	int rc;

	if (!fdo || !record || rec_key_size == 0U ||
	    rec_key_size > FDO_EHASH_FLOW_KEY_MAX ||
	    slot >= FDO_NATT_MAX_SPI)
		return FDO_EINVAL;

	opc_off = (size_t)FDO_EHASH_FLOW_KEY_OFF + natt_align4((size_t)rec_key_size);
	param_off = opc_off + FDO_FE_MAX_OPCODES;
	if (param_off + FDO_NATT_PREEMPT_SIZE > FDO_EHASH_FLOW_REC_SIZE)
		return FDO_EINVAL;
	if (record[opc_off] != FDO_OPC_PREEMPT_IPSEC)
		return FDO_EINVAL;

	/* Clear mask bit first so new packets stop matching this SPI slot */
	mask = fdo_get_be16(record + param_off + FDO_NATT_ARR_MASK_OFF);
	mask = (uint16_t)(mask & (uint16_t)~(1U << slot));
	fdo_put_be16(record + param_off + FDO_NATT_ARR_MASK_OFF, mask);
	if (fdo->hal.dma_wmb)
		fdo->hal.dma_wmb(fdo->hal.os_ctx);

	/*
	 * F-343 / F-293: wait for in-flight FMan RISC tasks via HC/INV0 barrier
	 * BEFORE zeroing the SPI/FQID words so no slot is reused while in flight.
	 */
	rc = fdo_hc_sync_barrier(fdo);
	if (rc != FDO_OK)
		return rc;

	entry_off = param_off + FDO_NATT_SPI_ARRAY_OFF +
		    ((size_t)slot * FDO_NATT_SPI_ENTRY_SIZE);
	fdo_put_be32(record + entry_off + 0U, 0U);
	fdo_put_be32(record + entry_off + 4U, 0U);
	if (fdo->hal.dma_wmb)
		fdo->hal.dma_wmb(fdo->hal.os_ctx);

	if (out_empty)
		*out_empty = (mask == 0U);
	return FDO_OK;
}

int fdo_210_ipsec_oh_frag_ctx(uint32_t fe_stats_off, uint32_t fe_frag_off,
			      uint8_t frag_bpid, struct fdo_fe_emit_ctx *out)
{
	if (!out || fe_stats_off == 0U || fe_frag_off == 0U || frag_bpid == 0U)
		return FDO_EINVAL;

	fdo_memzero(out, sizeof(*out));
	out->fe_stats_off = fe_stats_off;
	out->fe_frag_off  = fe_frag_off;
	out->frag_bpid    = frag_bpid;
	out->frag_disable = false;
	out->oh_frag      = true;
	return FDO_OK;
}
