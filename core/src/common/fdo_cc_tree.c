/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Standard FMan RM §5.12 Coarse Classification (CC) key-size validation and
 * row-sizing helpers shared across 106/108 (masked CC ACLs) and 210.
 */
#include "fdo_core/fdo_types.h"
#include "fdo_core/fdo_muram.h"

/* Allowed CC key sizes per LS1046A DPAA RM §5.12 */
bool fdo_cc_key_size_valid(uint8_t key_size);
uint32_t fdo_cc_node_muram_bytes(uint8_t key_size, uint16_t max_keys, bool masked);

bool fdo_cc_key_size_valid(uint8_t key_size)
{
	switch (key_size) {
	case 1U: case 2U: case 4U: case 8U: case 16U:
	case 24U: case 32U: case 40U: case 48U: case 56U:
		return true;
	default:
		return false;
	}
}

uint32_t fdo_cc_node_muram_bytes(uint8_t key_size, uint16_t max_keys, bool masked)
{
	uint32_t row_bytes, table_bytes, ad_bytes;

	if (!fdo_cc_key_size_valid(key_size) || max_keys == 0U || max_keys > 255U)
		return 0U;

	row_bytes = masked ? ((uint32_t)key_size * 2U) : (uint32_t)key_size;
	table_bytes = row_bytes * (uint32_t)max_keys;
	ad_bytes = ((uint32_t)max_keys + 1U) * 16U; /* match ADs + miss AD */
	return ((table_bytes + ad_bytes + 255U) & ~255U);
}
