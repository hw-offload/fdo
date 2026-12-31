# SPDX-License-Identifier: BSD-2-Clause
# OPNsense opnsense-deps integration stub for hw-offload/fdo (replaces fastpath/{cdx,fci,cmm,dpa_app,fmc,fmlib})

SYSDIR?=	/usr/src/sys
FDO_ROOT?=	${.CURDIR}/../..

all:
	${MAKE} -C ${FDO_ROOT}/freebsd/kmod SYSDIR=${SYSDIR}

clean:
	${MAKE} -C ${FDO_ROOT}/freebsd/kmod SYSDIR=${SYSDIR} clean
