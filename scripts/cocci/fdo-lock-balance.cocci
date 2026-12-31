// SPDX-License-Identifier: GPL-2.0-only
// Detect unbalanced spin_lock_irqsave() or freestanding core HAL locks that
// return early without releasing the lock.

virtual report

@unbalanced_spin exists@
identifier fn;
expression lock, flags;
position p1, p2;
@@
fn(...) {
...
spin_lock_irqsave@p1(lock, flags);
... when != spin_unlock_irqrestore(lock, flags)
return@p2 ...;
...
}

@script:python depends on report@
fn << unbalanced_spin.fn;
p1 << unbalanced_spin.p1;
p2 << unbalanced_spin.p2;
@@
if not str(fn).endswith("_lock_irqsave"):
    coccilib.report.print_report(
        p2[0],
        f"ERROR: return without spin_unlock_irqrestore() in {fn}() (locked at line {p1[0].line})",
    )

@unbalanced_core_lock exists@
expression hal, flags;
position p1, p2;
@@
(
plcr_lock@p1(hal, &flags);
... when != plcr_unlock(hal, flags)
return@p2 ...;
|
kg_lock@p1(hal, &flags);
... when != kg_unlock(hal, flags)
return@p2 ...;
|
fe_lock@p1(hal, &flags);
... when != fe_unlock(hal, flags)
return@p2 ...;
)

@script:python depends on report@
p1 << unbalanced_core_lock.p1;
p2 << unbalanced_core_lock.p2;
@@
coccilib.report.print_report(
    p2[0],
    f"ERROR: return without matching core unlock (locked at line {p1[0].line})",
)
