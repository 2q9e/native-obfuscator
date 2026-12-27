# LLVM backend audit

The default Java presets still select the existing single-router dispatcher.
Settings on this page are for explicit LLVM pipelines. Selecting them by
default would require a separate change to the CLI.

| Pass | Default sites per function | Eligibility and semantic boundary |
| --- | ---: | --- |
| `native-encode` | 8 | Unflagged add, subtract, and multiply on 4- to 64-bit scalar integers or fixed vectors of up to 16 lanes. Odd scales are invertible modulo 2ⁿ. Each original operand has one use. |
| `native-diversify` | 2 | Routes scalar add, subtract, and multiply on 4- to 64-bit integers using four bits of an explicit `noundef` argument. It preserves entry frame setup and poison propagation from the other operand. |
| `native-mix` | 4 | Covers add, subtract, multiply, AND, OR, XOR, and shifts on 4- to 64-bit scalars and fixed vectors of up to 16 lanes. XOR uses a seeded key with either of two modular arithmetic forms. Reused operands need a definedness proof. Scalar and vector literal multiplication can use the other input once. Right shifts with `exact` and left shifts with `nuw` or `nsw` retain the flags for in-range literal counts when at least one lane has a nonzero count and a maskable bit. Other sites with poison-generating flags are skipped. |
| `native-route` | 1 | Routes scalar add, subtract, and multiply on 4- to 64-bit integers using a bit of a proved-defined nonconstant operand. Offset multiplication repeats only that operand. |
| `native-compare` | 1 | Splits a scalar equality or ordered comparison of 2- to 64-bit integers that feeds only a branch with distinct destinations. One operand can be an integer literal. It selects capped sites by seed, skips `samesign`, freezes potentially undefined operands, and uses unsigned order for the low portions of ordered comparisons. |
| `native-select` | 4 | Uses a shared XOR key or distinct modular offsets in a masked choice for 1- to 64-bit integers, `float`, and `double`, as scalars or fixed vectors of up to 16 lanes. The condition and both arms must be proved defined and non-poison. Floating-point selects with fast-math flags are skipped. |
| `native-switch` | 1 | Applies the same four-operation bijection to a 4- to 64-bit selector and up to 64 case values. The original selector has one use. Successor order, PHIs, and profile weights stay in place. Generated dispatch tables are skipped. |
| `native-intrinsic` | 4 | Covers integer min/max, absolute value, funnel shifts, and population, leading-zero, and trailing-zero counts on 4- to 64-bit scalar integers or fixed vectors of up to 16 lanes. Requires canonical calls and proved-defined, non-poison arguments. Absolute value preserves the signed minimum policy. Population counts sum two calls over complementary seeded masks, both nonzero in every lane. Leading and trailing zero counts use one helper and at most five additional instructions per site. Seeded in-range shifts and a correction preserve each lane's count and the original zero-is-poison flag. Later runs skip all marked count helpers. |
| `native-dispatch` | 16 | Counts one site per branch and one per switch case, with a minimum of one per switch. Normalizes duplicate edges and demotes PHIs and cross-block values with RegToMem. CFG sizes and spill costs have separate limits. |

The [LLVM language reference](https://llvm.org/docs/LangRef.html) and
[undefined behavior manual](https://llvm.org/docs/UndefinedBehavior.html)
define the branch, PHI, and integer rules. Modular arithmetic identities hold
for signed and unsigned bit patterns when the original operation lacks
overflow promises. For multiplication by a variable, partitioning the second
operand with an even mask means the added high bit contributes a multiple of
2ⁿ. In the constant multiplier form, toggling bit `n - 1 - ctz(k)` of the
input flips just the product's high bit modulo 2ⁿ. Toggling that output bit
restores the product. The rule applies independently to each nonzero vector
lane. A zero multiplier lane uses zero masks. The width, extended, and
randomized suites compare linked results against independent computations. They are differential
checks rather than a formal verification of all LLVM rewrites.

Use the LLVM string attribute `"native-no-control-flow"` to keep a function
out of diversify, route, compare, and dispatch. Encode and mix still follow
their own eligibility rules. Exclude the function from the full pipeline if
it needs audited machine timing. LLVM and the target can simplify arithmetic
or turn branches into conditional instructions.

## Partitioned routing

`native-dispatch<seed=42;max=16;routers=2>` uses two routers. Values of three
and four also work. The default `routers=1` keeps the original switch and
private state word. Partitioned routing assigns the seeded block order to
balanced partitions. A PHI in each router receives the token for its next
block. Each switch has cases only for its own partition. The token needs no
private stack slot. Original cross-block values can still need spill slots.

Unconditional edges contribute a constant token. A conditional with
destinations in different partitions branches to the two routers directly.
When it stays within one partition its condition selects the token. A switch
spanning partitions keeps its original cases and uses a shared relay for each
distinct destination as needed. Every relay supplies exactly one incoming
value to a router PHI. Critical-edge stores still execute along the original
edge's demoted path. Returns and unreachable terminators remain terminal.

The existing cap is 32 original blocks, 384 original instructions, and 32
original switch cases. Partitioned routing requires at least twice as many
original blocks as routers. The number of relays is bounded by the number of
blocks after demotion. The spill estimate admits up to 16 KiB of additional
private storage and 1,024 accesses. It accounts for alignment, PHI inputs,
and the potential second slot for a cross-block PHI result. Scalable sizes
use a declared upper bound or the AArch64 vector-length limit. Unsupported
spill types and functions exceeding either budget stay unchanged. The final
machine frame can also include original allocations and backend spills.

The shared-dispatch designs in [O-MVLL](https://obfuscator.re/omvll/passes/control-flow-flattening/)
and [Hikari Core](https://github.com/HikariObfuscator/Core) provide research
context. This implementation uses the existing backend's labels and LLVM's
demotion API. It uses edge splitting where needed to preserve PHI inputs.
General block duplication would need rules for side effects, `noduplicate`,
and convergence. Outlining would introduce ABI, live-value, and exception
handling decisions. Natural loop regions would need a partition policy for
irreducible graphs. Those transformations are outside the implemented mode.

## Computed-jump dispatch

`native-dispatch<jumps=indirect>` replaces the single router's `switch` on a
state word with one `indirectbr` over block addresses, so the flattened control
flow carries no jump table a recovery tool can read back into a switch. Each
block's token is `ptrtoint(blockaddress(block))`; the transition stores that
token XOR a per-function key, and the router loads it, XORs the key back, and
`inttoptr`s it into the `indirectbr`. The key XOR is a run-time instruction, so
the live addresses never appear as a constant in the stored state. The block
labels, layout shuffle, PHI and cross-block demotion, and the eligibility and
size limits are the same as the switch dispatcher; only the routing mechanism
changes, and the `indirectbr` lists every flattened block as a destination so
the verifier sees a well-formed computed jump. This mode is opt-in and
single-router: combined with `routers=2..4` the partitioned switch is kept.

## Composition and evidence

Use `once=true` from the first invocation of a pass to limit successive
opted-in invocations to one successful rewrite per function for that pass.
A run with no changes does not record a successful rewrite. The dispatcher
also records completion independently of `once=true`. The record is LLVM
metadata, so cloning or an optimization that removes metadata can affect
what a later pass sees. Ordinary invocations of the other passes retain
their existing behavior and site caps.

Run arithmetic and local branch passes before dispatch. The dispatcher
applies its limits to the graph it receives. Changes invalidate analyses
through the new pass manager. Duplicate-edge normalization explicitly
invalidates cached analyses before invoking RegToMem. See the
[LLVM new pass manager guide](https://llvm.org/docs/NewPassManager.html) and
[optimizer command guide](https://llvm.org/docs/CommandGuide/opt.html).

The partitioned fixture covers nested loops, irreducible control flow,
critical edges, PHIs, shared switch destinations, multiple returns and
volatile memory effects. It executes both plain and optimized native
variants, compares linked host instructions, and checks emitted objects
for x86-64 and AArch64 on Linux, Windows, and macOS. Those checks establish
behavior on the fixture and machine-code differences. They do not measure
reconstruction difficulty or runtime overhead.

## Independent linked-code review

A separate review rebuilt the pass from commit `67f6ee8` with LLVM 22.1.8
and 23.1.4 on Linux AArch64. All nine LLVM tests passed with each toolchain.
The reviewer compared linked instructions with matched baselines and
checked selected operations against the fixture's expected behavior.

| Fixture and settings | Linked-code observation |
| --- | --- |
| `comparison-workload.c`, `native-mix`, seeds 42 and 43, eight-site cap | Both LLVM versions changed the step and per-call kernels. The batch kernel stayed byte-identical under both `-O0` and production-style lowering. The step and per-call recurrence could be recovered from the seed-42 disassembly. Recomputed results matched all 12 probe digests in each tested linked benchmark artifact. |
| `dispatch-partitioned.ll`, seed 42, 32-site cap | The switch routing remained recoverable from the one- and two-router builds. On LLVM 23 the selected switch grew from 22 to 88 and 96 instructions respectively. On both LLVM versions the three-router build left the irreducible function unchanged, and four routers also left the partitioned switch unchanged. The minimum block-count guard accounts for these cases. |
| `methods.ll` and ordered comparison fixture | The constants in the encoded addition multiply to one modulo 2³², and the split comparison exposes the original predicate. An additional `default<O2>` stress pass simplified three tested add variants to the baseline instruction sequence on both toolchains. The production pipeline disables that additional IR optimization. |

This was a fixture-assisted review with known function boundaries. The results
show concrete recovery and coverage limitations. They do not estimate blind
analyst effort on stripped production libraries. Use linked coverage of each
required function and matched recovery checks when evaluating stronger or
faster LLVM settings.

## Loop-carried arithmetic follow-up

On Linux AArch64 with Clang and LLVM 23.1.4, the single-use constant
multiply rewrite changed the linked `workload_batch` body at seed 42.
The previous pass left it byte-identical to baseline. Folding the correction
into an existing immediate kept the function at 14 machine instructions.
The two builds matched both probe seeds and all timed checksums. With nine
alternating forks pinned to CPU 4, batch medians were 1.3423 and 1.3430 ns
per update. These figures describe the arithmetic fixture and host.
[Raw samples and batch instruction words](../benchmarks/results/llvm-mix-loop-linux-arm64-2026-12-10.json)
