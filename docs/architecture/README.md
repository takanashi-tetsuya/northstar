# Architecture assets

Structural work (file placement, module boundaries, line budgets, gate source
lookup and the structural work-package ledger) is governed by the
[engineering structure blueprint](engineering-structure.zh-TW.md).

The [target architecture](target-architecture.zh-TW.md) defines the workspace
structure that the restructure from S16 on moves toward. The current structure
is described by `catalog/crates.yaml`: every workspace crate with its tier
(from its directory), owner and stability, generated from Cargo metadata. The
[crate policy](crate-policy.md) lists the dependencies each tier may have.

The [restructure roadmap](next-steps-roadmap.zh-TW.md) is the plan from S46
on: the backlog in priority order (the second C1 batch, the C2 product
decisions, files near the line budget, the semantic audits of the remaining
contexts, the `northstar-workflows` scope review, service capabilities,
database roles, cluster evidence and release qualification), the suggested
work-package split, and the workflow, verification and lessons every stage
follows.

Run the checks from the repository root:

```text
node scripts/generate-crate-catalog.mjs
cargo run --locked -p architecture-validator -- validate --write
```

The second command regenerates the compile-time crate graph in
`docs/architecture/generated/` in DOT, Mermaid and JSON formats, derived from
Cargo metadata. These artifacts are committed and CI rejects drift. A graph is
evidence of a boundary; it is not a substitute for an integration test.

For the supported runtime's diagnostic ownership and reproducible experiments,
start with [Runtime experiment map](runtime-experiments.md) and the separate
`catalog/runtime-experiments.json`. It consumes the production identity inventory
already checked by the architecture gate; declared experiments are never
reported as executed results. The [execution plan](experimental-clarity-plan.zh-TW.md)
records this phase's original acceptance criteria.

The [authentication authority design](auth-authority.zh-TW.md) describes the
separate `northstar_auth` database login, the one-time issuance grants the runtime
must consume to create API sessions, FAST tokens and SCRAM upgrades, and the stream
credential that binds XEP-0133 actors.

The [cluster reliability design](cluster-reliability.zh-TW.md) inventories every
cross-node event in Redis cluster mode (transport, what PostgreSQL already holds, what
a lost event looks like and what makes it converge) and records the decided classes:
durable content and state changes are delivered reliably or repaired, transient state
stays best-effort with a documented convergence path.

The [cluster fault evidence](cluster-fault-evidence.zh-TW.md) lists every claim of
`ARCH-CLU` and `ARCH-CLU-DEGRADE` with the code that implements it, the tests that
reproduce it on one machine (two process instances over one PostgreSQL, faults from
injection points, backend cancellation and a proxy that cuts `COMMIT`) and what still
needs isolated VMs.

The [resource ownership and bounds review](resource-bounds.zh-TW.md) summarizes
admission limits, backpressure, release paths, verified test scope and remaining
gaps across connections, input, outbound queues, stream management and workers.
It distinguishes the 16 selected local BOSH checks from full actor, SQL and
wire-protocol acceptance, and tracks the new checkpoint's publication separately.
