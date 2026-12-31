/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "fdo_core/fdo_crc64.h"
#include "fdo_core/fdo_keygen.h"
#include "fdo_core/fdo_types.h"

static uint64_t ref_crc64(const uint8_t *buf, size_t len)
{
	uint64_t c = 0xFFFFFFFFFFFFFFFFULL;
	size_t i;
	int b;

	for (i = 0; i < len; i++) {
		c ^= (uint64_t)buf[i];
		for (b = 0; b < 8; b++)
			c = (c & 1ULL) ? ((c >> 1) ^ FDO_CRC64_ECMA182_POLY) : (c >> 1);
	}
	return c;
}

static uint32_t xorshift32(uint32_t *state)
{
	uint32_t x = *state;
	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	*state = x;
	return x;
}

int main(void)
{
	/* 1. RM self-test vector */
	const uint8_t rm_vec[] = "123456789";
	uint64_t rm_crc = fdo_crc64_ecma182(rm_vec, 9U);
	assert(rm_crc == 0x66A2364420E6C605ULL);
	assert(rm_crc == ref_crc64(rm_vec, 9U));

	/* 2. F-307 silicon datum: four routed 50B UDP flows -> bucket 0x507f */
	static const uint16_t f307_sports[4] = { 40001U, 44516U, 52296U, 65005U };
	for (size_t i = 0; i < 4U; i++) {
		struct fdo_flow_tuple t;
		uint8_t key[FDO_KEY_LEN_ROUTED_DUAL];
		uint8_t sip[4] = { 10, 99, 1, 112 };
		uint8_t dip[4] = { 10, 99, 1, 185 };
		uint8_t sp_be[2], dp_be[2];

		memset(&t, 0, sizeof(t));
		t.addr_family = 4U;
		t.ip_proto = 17U;
		memcpy(&t.src_ip.v4, sip, 4U);
		memcpy(&t.dst_ip.v4, dip, 4U);
		fdo_put_be16(sp_be, f307_sports[i]);
		fdo_put_be16(dp_be, 51999U);
		memcpy(&t.src_port, sp_be, 2U);
		memcpy(&t.dst_port, dp_be, 2U);

		assert(fdo_key_serialize_routed_50b(&t, key) == FDO_OK);
		assert(key[0] == 0x40U);
		assert(key[41] == 17U);
		uint16_t bucket = fdo_ehash_bucket_index(key, sizeof(key), 0U, 0x7FFFU);
		assert(bucket == 0x507FU);
	}

	/* 3. 50B IPv6 + VLAN VID + PPPoE SID golden layout */
	{
		struct fdo_flow_tuple t;
		uint8_t key[FDO_KEY_LEN_ROUTED_DUAL];
		memset(&t, 0, sizeof(t));
		t.addr_family = 6U;
		t.ip_proto = 6U;
		t.src_ip.v6[0] = 0x20U; t.src_ip.v6[15] = 0x01U;
		t.dst_ip.v6[0] = 0x20U; t.dst_ip.v6[15] = 0x02U;
		t.ingress_vlan_vid = 0x1234U; /* masked to 0x0234 */
		t.pppoe_session_id = 0xABCDU;
		assert(fdo_key_serialize_routed_50b(&t, key) == FDO_OK);
		assert(key[0] == 0x60U);
		assert(key[1] == 0x00U && key[8] == 0x00U); /* v4 lane zeroed */
		assert(key[9] == 0x20U && key[24] == 0x01U);
		assert(key[25] == 0x20U && key[40] == 0x02U);
		assert(key[41] == 6U);
		assert(key[46] == 0x02U && key[47] == 0x34U);
		assert(key[48] == 0xABU && key[49] == 0xCDU);
	}

	/* 4. 16B B7a L2 bridge key golden layout */
	{
		struct fdo_flow_tuple t;
		uint8_t key[FDO_KEY_LEN_L2_BRIDGE];
		uint8_t da[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
		uint8_t sa[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x02 };
		uint8_t et[2] = { 0x08, 0x00 };
		memset(&t, 0, sizeof(t));
		memcpy(t.dst_mac, da, 6U);
		memcpy(t.src_mac, sa, 6U);
		t.outer_vlan_tci = 0x0064U;
		memcpy(&t.eth_type, et, 2U);
		assert(fdo_key_serialize_l2_16b(&t, key) == FDO_OK);
		assert(memcmp(&key[0], da, 6U) == 0);
		assert(memcmp(&key[6], sa, 6U) == 0);
		assert(key[12] == 0x00U && key[13] == 0x64U);
		assert(key[14] == 0x08U && key[15] == 0x00U);
	}

	/* 5. Randomized cross-check vs bit-serial reference (9,000 keys across 16/38/50B) */
	uint32_t rng = 0x12345678U;
	static const size_t sizes[3] = { 16U, 38U, 50U };
	for (size_t s = 0; s < 3U; s++) {
		uint8_t buf[64];
		for (int n = 0; n < 3000; n++) {
			for (size_t j = 0; j < sizes[s]; j++)
				buf[j] = (uint8_t)(xorshift32(&rng) & 0xffU);
			uint64_t got = fdo_crc64_ecma182(buf, sizes[s]);
			uint64_t want = ref_crc64(buf, sizes[s]);
			assert(got == want);
			assert(fdo_ehash_bucket_from_crc(got, 0U, 0x7FFFU) ==
			       (uint16_t)((want >> 48) & 0x7FFFU));
		}
	}

	/* 6. 32-scheme allocator preserves S0 RSS schemes */
	{
		struct fdo_kg_allocator a;
		uint8_t sid = 0;
		fdo_kg_alloc_init(&a, 0x0000001FU); /* schemes 0..4 owned by S0 RSS */
		assert(fdo_kg_free_scheme(&a, 0U) == FDO_EPERM);
		assert(fdo_kg_alloc_scheme(&a, &sid) == FDO_OK && sid == 5U);
		assert(fdo_kg_free_scheme(&a, 5U) == FDO_OK);
	}

	printf("PASS: test_keygen_crc64 (RM self-test, F-307 bucket 0x507f, 50B/16B keys, 9000 random CRC64)\n");
	return 0;
}
