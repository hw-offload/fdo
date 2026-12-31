/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FDO_CORE_TYPES_H
#define FDO_CORE_TYPES_H

#ifndef FDO_NO_STDINC_TYPES
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#endif

/* Portable negative error codes (OS-independent, no <errno.h> dependency) */
#define FDO_OK          0
#define FDO_EPERM      (-1)
#define FDO_ENOENT     (-2)
#define FDO_EIO        (-5)
#define FDO_EAGAIN     (-11)
#define FDO_ENOMEM     (-12)
#define FDO_EBUSY      (-16)
#define FDO_EEXIST     (-17)
#define FDO_ENODEV     (-19)
#define FDO_EINVAL     (-22)
#define FDO_ENOSPC     (-28)
#define FDO_ERANGE     (-34)
#define FDO_EOPNOTSUPP (-95)
#define FDO_ETIMEDOUT  (-110)
#define FDO_EUCLEAN    (-117)

#define FDO_LOG_ERR   3
#define FDO_LOG_WARN  4
#define FDO_LOG_INFO  6
#define FDO_LOG_DEBUG 7

/* C99-compatible compile-time assertion */
#define FDO_STATIC_ASSERT_CONCAT_(a, b) a##b
#define FDO_STATIC_ASSERT_CONCAT(a, b)  FDO_STATIC_ASSERT_CONCAT_(a, b)
#define FDO_STATIC_ASSERT(cond, name) \
	typedef char FDO_STATIC_ASSERT_CONCAT(fdo_static_assert_##name##_, __LINE__)[(cond) ? 1 : -1]

/* Unaligned big-endian load/store helpers */
static inline void fdo_put_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)(v & 0xffU);
}

static inline uint16_t fdo_get_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline void fdo_put_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)((v >> 16) & 0xffU);
	p[2] = (uint8_t)((v >> 8) & 0xffU);
	p[3] = (uint8_t)(v & 0xffU);
}

static inline uint32_t fdo_get_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) |
	       ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8)  |
	       (uint32_t)p[3];
}

static inline void fdo_put_be64(uint8_t *p, uint64_t v)
{
	fdo_put_be32(p, (uint32_t)(v >> 32));
	fdo_put_be32(p + 4, (uint32_t)(v & 0xffffffffULL));
}

static inline uint64_t fdo_get_be64(const uint8_t *p)
{
	return ((uint64_t)fdo_get_be32(p) << 32) | (uint64_t)fdo_get_be32(p + 4);
}

static inline uint64_t fdo_cpu_to_be64_val(uint64_t v)
{
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
	return v;
#elif defined(__GNUC__) || defined(__clang__)
	return __builtin_bswap64(v);
#else
	return ((v & 0x00000000000000ffULL) << 56) |
	       ((v & 0x000000000000ff00ULL) << 40) |
	       ((v & 0x0000000000ff0000ULL) << 24) |
	       ((v & 0x00000000ff000000ULL) << 8)  |
	       ((v & 0x000000ff00000000ULL) >> 8)  |
	       ((v & 0x0000ff0000000000ULL) >> 24) |
	       ((v & 0x00ff000000000000ULL) >> 40) |
	       ((v & 0xff00000000000000ULL) >> 56);
#endif
}

/*
 * Single-instruction 64-bit aligned big-endian atomic store/load for live DDR
 * bucket heads and hardware-written stats counters (prevents pointer/counter
 * tearing against concurrent FMan FM_CTL DMA walkers).
 */
static inline void fdo_write_be64_atomic(void *aligned_p, uint64_t v)
{
	*(volatile uint64_t *)aligned_p = fdo_cpu_to_be64_val(v);
}

static inline uint64_t fdo_read_be64_atomic(const void *aligned_p)
{
	return fdo_cpu_to_be64_val(*(const volatile uint64_t *)aligned_p);
}

/* Freestanding byte operations (64-bit word fast path, no libc <string.h>) */
static inline void fdo_memzero(void *dst, size_t n)
{
	uint8_t *p = (uint8_t *)dst;

	while (n >= 8U && (((uintptr_t)p & 7U) == 0U)) {
		*(uint64_t *)p = 0ULL;
		p += 8U;
		n -= 8U;
	}
	while (n > 0U) {
		*p++ = 0U;
		n--;
	}
}

static inline void fdo_memcpy(void *dst, const void *src, size_t n)
{
	uint8_t *d = (uint8_t *)dst;
	const uint8_t *s = (const uint8_t *)src;

	if ((((uintptr_t)d | (uintptr_t)s) & 7U) == 0U) {
		while (n >= 8U) {
			*(uint64_t *)d = *(const uint64_t *)s;
			d += 8U;
			s += 8U;
			n -= 8U;
		}
	}
	while (n > 0U) {
		*d++ = *s++;
		n--;
	}
}

static inline int fdo_memcmp(const void *a, const void *b, size_t n)
{
	const uint8_t *pa = (const uint8_t *)a;
	const uint8_t *pb = (const uint8_t *)b;
	size_t i;

	for (i = 0; i < n; i++) {
		if (pa[i] != pb[i])
			return (int)pa[i] - (int)pb[i];
	}
	return 0;
}

#endif /* FDO_CORE_TYPES_H */
