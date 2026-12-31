// SPDX-License-Identifier: GPL-2.0-only
// Enforce MURAM / CCSR __iomem discipline on ARM64: never pass __iomem
// pointers to raw memcpy/memset/memcmp (must use memcpy_toio/fromio/memset_io).

virtual report

@bad_iomem_op@
void __iomem *io;
expression a, b, off;
position p;
@@
(
memcpy@p(io, a, b)
|
memcpy@p(io + off, a, b)
|
memcpy@p(a, io, b)
|
memcpy@p(a, io + off, b)
|
memset@p(io, a, b)
|
memset@p(io + off, a, b)
|
memcmp@p(io, a, b)
|
memcmp@p(a, io, b)
)

@script:python depends on report@
p << bad_iomem_op.p;
@@
coccilib.report.print_report(
    p[0],
    "ERROR: raw memcpy/memset/memcmp on __iomem pointer (use memcpy_toio/memcpy_fromio/memset_io)",
)
