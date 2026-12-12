# Native Obfuscator

Native Obfuscator protects Java and Kotlin JARs with seeded JVM transformations and optional JNI conversion. It bundles native libraries in the output JAR and can apply LLVM passes for arithmetic and control flow. The [native numeric VM](docs/usage.md#native-numeric-vm) can virtualize selected methods with arithmetic, arrays, member calls, exceptions, and supported dynamic linkage. The tool reads Minecraft loader metadata to keep entry points and Mixin targets compatible.

The [usage guide](docs/usage.md) covers JAR inspection, JVM and native protection, Minecraft loader compatibility, release audits, and signed attestations.
For executable JARs, [verified launch](docs/usage.md#launch-an-authenticated-release) authenticates a private snapshot against a separately trusted publisher key and checks its integrity throughout execution. A signed release inventory can bind the complete manifest classpath.

[Install from a release](docs/releases.md) · [Fabric example](examples/fabric/README.md) · [JNI coverage](docs/native-coverage.md) · [GitHub Actions](https://github.com/2q9e/native-obfuscator/actions/workflows/verify.yml) · [Proprietary license](LICENSE)

## Supported targets

The CLI packages native libraries for Linux, Windows, and macOS on x64 and ARM64. CI runs differential tests on Java 21 and 25, builds the LLVM plugin against LLVM 22 and 23, and executes protected JARs across the target matrix. See the [verification report](docs/verification.md) for test scope and results.

## Benchmarks

### Integer VM benchmark

The optional VM runs static `int` and `long` kernels with branches, loops, and
switches. The benchmark uses separate fixtures for a branch-heavy loop, switch
dispatch, and mixed-width arithmetic. The branch loop is the common workload
for the previous and expanded VM. The two newer fixtures show the additional
coverage and its cost compared with Java and ordinary JNI.

The December 10 run compared `5ba60fcd6` with `95ea8fed` on Linux ARM64
using Temurin 21.0.13.1 and GCC 16.2.1, pinned to CPUs 4–7. Each mode used
12 fresh JVM forks, five warmups, and seven measured trials of 262,144
calls per fork. Every probe, warmup, and measured checksum matched Java.

| Workload | JVM ns/call | Direct JNI ns/call | Previous VM ns/call | Expanded VM ns/call |
| --- | ---: | ---: | ---: | ---: |
| Integer branch and loop | 45.35 | 56.26 | 597.67 | 563.08 |
| Dense and sparse switches | 14.23 | 20.93 | — | 110.40 |
| Mixed `int` and `long` | 8.22 | 14.96 | — | 120.98 |

The table reports medians of per-fork medians. On the shared branch loop,
the median paired ratio was **0.94×** the previous VM's time. The expanded
VM took **5.1–9.6×** as long as direct JNI in the three fixtures by the
same paired measure. These timings describe the benchmark kernels and
their harness. They do not measure Minecraft performance or the difficulty
of reconstructing virtualized code.
[Raw samples, checksums, and build hashes](benchmarks/results/integer-vm-linux-arm64-2026-12-10.json) ·
[Reproduce the comparison](benchmarks/README.md#integer-vm-comparison)

### December 9 tool comparison

The December 9 Linux ARM64 comparison used Native Obfuscator at commit `8c6f8055`, Temurin 25.0.5, GCC 16.2.1, and Clang/LLVM 22.1.8. Each case used five builds, 31 startup samples, seven steady-state forks, five warmups, and nine trials of 524,288 updates. Processes were pinned to performance cores 4–7. The [recorded samples and hashes](benchmarks/results/current-competitive-linux-arm64-2026-12-09.json) include the fixture settings and artifact digests.

#### Java-to-native comparison

Native Obfuscator converted all seven selected methods, matched every probe checksum, and reproduced its JAR across five builds. Radioegor146 also built reproducibly and converted seven methods, but failed the updated fixture's private-field probe, so the runner withheld its timings.

| Case | Build ms | Startup ms | Peak build RSS KiB | Peak runtime RSS KiB | JAR bytes | Native payload bytes | Native methods | Per-call ns/update | Batch-32 ns/update |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Native Obfuscator, `8c6f8055` | 248.01 | 41.28 | 68,448 | 46,064 | 13,885 | 67,952 | 7/7 | 3.31 | 1.39 |
| Radioegor146 3.5.4r | 1,125.19 | — | 121,792 | — | 21,312 | 68,848 | 7/7 | — | — |

Radioegor146's artifact failed the updated private-field probe with `IllegalAccessError` when `AnalysisWorkload` accessed `AnalysisWorkload$Kernel.state`. [Radioegor compatibility run](benchmarks/results/radioegor-compatibility-linux-arm64-2026-12-09.json)

#### LLVM pass comparison

Clang 22 compiled the matched C workload to LLVM IR at `-O2` and lowered it at `-O0`. Hikari used its substitution pass. Native Obfuscator used `native-mix` with seed 42, an eight-site cap, and the `workload_` function prefix. All three cases matched checksums and produced identical bytes across five builds.

| Case | Build ms | Startup ms | Peak build RSS KiB | Peak runtime RSS KiB | Executable bytes | Step ns/update | Per-call ns/update | Batch-32 ns/update | Linked kernels changed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Hikari LLVM 22 port | 90.85 | 0.474 | 84,992 | 1,040 | 72,136 | 2.080 | 3.488 | 2.972 | 2/3 |
| Native Obfuscator, `native-mix` | 91.12 | 0.473 | 84,992 | 1,040 | 72,136 | 2.836 | 4.685 | 2.970 | 2/3 |

Hikari changed the linked per-call and batch kernels while the step kernel matched Clang. Native Obfuscator changed the step and per-call kernels while the batch kernel matched Clang. These measurements describe the arithmetic fixture and host. [Run samples and hashes](benchmarks/results/current-competitive-linux-arm64-2026-12-09.json)

### O-MVLL 1.11.1

These are the separate November 27 measurements. The NDK and QEMU toolchain was unavailable for the December 9 rerun, so O-MVLL was not remeasured alongside the current Native Obfuscator build.

O-MVLL used Android NDK r29 under QEMU; the resulting static Android ARM64 executable ran directly on the Linux ARM64 host. The measurements apply to this toolchain and host pair.

| Tool | Build ms | Startup ms | Runtime peak RSS KiB | Executable bytes | Step ns/update | Per-call ns/update | Batch-32 ns/update |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| O-MVLL 1.11.1 | 2,249.98 | 1.145 | 528 | 2,140,456 | 3.054 | 1.449 | 2.062 |

The executable matched workload checksums and reproduced across three builds. [Run samples and hashes](benchmarks/results/c-competitors-linux-arm64-2026-11-27.json)

See the [comparative evaluation](docs/competitive-evaluation.md) for setup, limitations, and pending competitors, or the [benchmark runner](benchmarks/README.md) to reproduce the measurements. The benchmarks measure conversion, correctness, performance, size, and linked instruction changes. Independent reconstruction difficulty remains unmeasured.
