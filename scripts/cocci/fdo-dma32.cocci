// SPDX-License-Identifier: GPL-2.0-only
// Enforce LS1046A < 4 GiB FMan DMA32 ceiling on every dma_alloc_coherent()
// call in linux/kmod/. Any allocation without GFP_DMA32 is a hardware fault.

virtual report

@bad_dma32 exists@
expression dev, sz, dma, gfp;
position p;
@@
dma_alloc_coherent@p(dev, sz, dma, gfp)

@has_dma32@
expression bad_dma32.dev, bad_dma32.sz, bad_dma32.dma, E;
position bad_dma32.p;
@@
(
dma_alloc_coherent@p(dev, sz, dma, GFP_DMA32)
|
dma_alloc_coherent@p(dev, sz, dma, E | GFP_DMA32)
|
dma_alloc_coherent@p(dev, sz, dma, GFP_DMA32 | E)
)

@script:python depends on report && !has_dma32@
p << bad_dma32.p;
@@
coccilib.report.print_report(
    p[0],
    "ERROR: dma_alloc_coherent() without GFP_DMA32 violates LS1046A 4 GiB FMan DMA ceiling",
)
