// SPDX-License-Identifier: GPL-2.0-only
// Enforce MURAM / CCSR __iomem discipline on ARM64: never pass MMIO pointers
// (from ioremap / fdo_substrate_get_*_base / ->muram_base / ->ccsr_base) to
// raw memcpy/memset/memcmp (must use memcpy_toio/memcpy_fromio/memset_io).

virtual report

@bad_iomem_field@
expression base, a, b, off;
identifier fld =~ "^(muram_base|ccsr_base)$";
position p;
@@
(
memcpy@p(base->fld, a, b)
|
memcpy@p(base->fld + off, a, b)
|
memcpy@p(a, base->fld, b)
|
memcpy@p(a, base->fld + off, b)
|
memset@p(base->fld, a, b)
|
memset@p(base->fld + off, a, b)
|
memcmp@p(base->fld, a, b)
|
memcmp@p(a, base->fld, b)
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
