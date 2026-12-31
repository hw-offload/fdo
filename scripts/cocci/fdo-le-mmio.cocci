// SPDX-License-Identifier: GPL-2.0-only
// Enforce big-endian FMan CCSR access on LS1046A (arm64 little-endian):
// forbid little-endian ioread32/iowrite32/readl/writel in linux/kmod/.

virtual report

@le_mmio@
expression a, v;
position p;
@@
(
ioread32@p(a)
|
iowrite32@p(v, a)
|
ioread16@p(a)
|
iowrite16@p(v, a)
|
readl@p(a)
|
writel@p(v, a)
|
readl_relaxed@p(a)
|
writel_relaxed@p(v, a)
)

@script:python depends on report@
p << le_mmio.p;
@@
coccilib.report.print_report(
    p[0],
    "ERROR: little-endian MMIO accessor forbidden on big-endian LS1046A FMan CCSR (use ioread32be/iowrite32be)",
)
