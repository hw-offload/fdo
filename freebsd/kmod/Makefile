# SPDX-License-Identifier: BSD-2-Clause
# FreeBSD out-of-tree kmod.mk build for fdo.ko
# Builds against /usr/src/sys (FreeBSD 16 non-NCSW Path A or FreeBSD 15.1 / OPNsense 26.7 Path B).

KMOD=	fdo
.PATH:	${.CURDIR}/../../core/src/common \
	${.CURDIR}/../../core/src/ucode_210 \
	${.CURDIR}/../../core/src/ucode_106

CFLAGS+= -I${.CURDIR}/../../core/include -I${.CURDIR}/../../uapi -DFDO_NO_STDINC_TYPES -include sys/types.h -include sys/stdint.h -include sys/stddef.h

SRCS=	fdo_freebsd_hal.c \
	fdo_crc64.c fdo_qef.c fdo_ucode_detect.c fdo_muram_budget.c \
	fdo_keygen.c fdo_hc_sync.c fdo_plcr.c fdo_cc_tree.c \
	fdo_soft_parser.c fdo_core_init.c \
	fdo_210_fe_emit.c fdo_210_ehash_tbl.c fdo_210_ipsec_oh.c fdo_210_backend.c \
	fdo_106_rx_assist.c fdo_106_cc_acl.c fdo_106_hm_cache.c fdo_106_backend.c \
	bus_if.h device_if.h

.include <bsd.kmod.mk>
