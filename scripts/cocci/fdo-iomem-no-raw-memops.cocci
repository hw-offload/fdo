// SPDX-License-Identifier: GPL-2.0-only
// Enforce MURAM / CCSR __iomem discipline on ARM64: never pass MMIO pointers
// (from ioremap / fdo_substrate_get_*_base / ->muram_base / ->ccsr_base) to
// raw memcpy/memset/memcmp (must use memcpy_toio/memcpy_fromio/memset_io).

virtual report

@bad_iomem_field@
expression base, a, b, off;
position p;
@@
(
memcpy@p(base->muram_base, a, b)
|
memcpy@p(base->muram_base + off, a, b)
|
memcpy@p(a, base->muram_base, b)
|
memcpy@p(a, base->muram_base + off, b)
|
memset@p(base->muram_base, a, b)
|
memset@p(base->muram_base + off, a, b)
|
memcmp@p(base->muram_base, a, b)
|
memcmp@p(a, base->muram_base, b)
|
memcpy@p(base->ccsr_base, a, b)
|
memcpy@p(base->ccsr_base + off, a, b)
|
memcpy@p(a, base->ccsr_base, b)
|
memcpy@p(a, base->ccsr_base + off, b)
|
memset@p(base->ccsr_base, a, b)
|
memset@p(base->ccsr_base + off, a, b)
|
memcmp@p(base->ccsr_base, a, b)
|
memcmp@p(a, base->ccsr_base, b)
)

@script:python depends on report@
p << bad_iomem_field.p;
@@
coccilib.report.print_report(
    p[0],
    "ERROR: raw memcpy/memset/memcmp on MMIO base pointer (use memcpy_toio/memcpy_fromio/memset_io)",
)

@bad_iomem_var exists@
identifier io;
expression a, b, off;
position p;
@@
(
io = ioremap(...)
|
io = devm_ioremap(...)
|
io = devm_ioremap_resource(...)
|
io = fdo_substrate_get_muram_base(...)
|
io = fdo_substrate_get_ccsr_base(...)
)
...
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
p << bad_iomem_var.p;
@@
coccilib.report.print_report(
    p[0],
    "ERROR: raw memcpy/memset/memcmp on ioremap/substrate MMIO pointer (use memcpy_toio/memcpy_fromio/memset_io)",
)
