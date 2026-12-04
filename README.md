# Native Obfuscator

Native Obfuscator protects Java and Kotlin JARs with seeded JVM transformations and optional JNI conversion. It bundles native libraries in the output JAR and can apply LLVM passes for arithmetic and control flow. It reads Minecraft loader metadata to keep entry points and Mixin targets compatible.

The [usage guide](docs/usage.md) covers JAR inspection, JVM and native protection, Minecraft loader compatibility, release audits, and signed attestations.

[Install from a release](docs/releases.md) · [Fabric example](examples/fabric/README.md) · [JNI coverage](docs/native-coverage.md) · [GitHub Actions](https://github.com/2q9e/native-obfuscator/actions/workflows/verify.yml) · [MIT license](LICENSE)

## Supported targets

The CLI packages native libraries for Linux, Windows, and macOS on x64 and ARM64. CI runs differential tests on Java 21 and 25, builds the LLVM plugin against LLVM 22 and 23, and executes protected JARs across the target matrix. See the [verification report](docs/verification.md) for test scope and results.

## Benchmarks

### JNI call frequency on Linux x64

The December 4 run used an AMD EPYC 9V74, Temurin 25, GCC 14.2, and Clang 22.1.8. All seven requested methods converted in each protected build. Both runs matched the original checksums and reproduced their JARs byte for byte. The LLVM control uses the same Clang frontend, code generation, and link settings as the three presets and runs only the verifier. Padding and the analysis-resistance profile were off.

These are steady-state medians in ns/update from seven JVM forks. Each fork ran nine warmups and nine timed trials with 2,097,152 updates per trial.

| Workload | Original Java | GCC JNI | LLVM control | Balanced | Aggressive | Maximum |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Direct call per update | 1.45 | 4.58 | 4.62 | 4.76 | 7.06 | 6.89 |
| 4 updates per batch call | 1.45 | 1.50 | 1.48 | 1.72 | 1.88 | 7.00 |
| 8 updates per batch call | 1.44 | 1.47 | 1.45 | 1.72 | 1.94 | 5.30 |
| 32 updates per batch call | 1.42 | 1.53 | 1.47 | 1.64 | 1.90 | 3.88 |
| 128 updates per batch call | 1.44 | 1.46 | 1.43 | 1.66 | 1.95 | 3.74 |

At 32 updates per call, Maximum took 2.64× as long as the LLVM control in the first run and 3.02× in the five-fork repeat. Maximum increased the linked library's executable code from 3,973 to 5,621 bytes. The results describe the arithmetic fixture and host. [Both runs, raw samples, and hashes](benchmarks/results/jni-batch-sweep-linux-x64-2026-12-04.json) · [Reproduction steps](benchmarks/README.md#java-batch-sweep)

The comparative measurements below are from the November 27 Linux ARM64 run. **Bold marks a clear measured advantage for Native Obfuscator over the competitor.** Conversion coverage and binary sizes are exact for the tested artifacts. Timings and memory are medians for the fixture and run settings.

### Java-to-native comparison with Radioegor146

Both project revisions and Radioegor146 converted all seven requested methods, matched the original Java checksums, and reproduced their JARs byte for byte across five builds. Startup uses 31 fresh JVMs per case and measures wall time from process launch through exit, including the first protected call. Steady-state timings use seven JVM forks.

| Metric | Native Obfuscator before | Native Obfuscator after | Radioegor146 3.5.4r |
| --- | ---: | ---: | ---: |
| Requested methods converted | 7/7 | 7/7 | 7/7 |
| Full build time | 241.4 ms | **241.1 ms** | 1,091.5 ms |
| Startup process wall time | 47.88 ms | 42.70 ms | 36.86 ms |
| Per-call arithmetic | 3.31 ns/update | **3.31 ns/update** | 82.43 ns/update |
| Batch-32 arithmetic | 1.39 ns/update | **1.39 ns/update** | 35.96 ns/update |
| Peak build RSS | 66,928 KiB | **66,416 KiB** | 121,760 KiB |
| Peak runtime RSS | 51,120 KiB | 45,936 KiB | 45,520 KiB |
| Protected JAR size | 12,698 B | **12,739 B** | 20,455 B |
| Uncompressed native payload | 67,952 B | **67,952 B** | 68,848 B |

The new loader cut process startup time by 10.8% and peak runtime RSS by 10.1%. Radioegor146 still started 5.84 ms sooner. The protected JAR grew by 41 B. The original Java fixture measured 1.34 ns/update per call and 1.35 ns/update in batches. [Run samples and hashes](benchmarks/results/performance-followup-linux-arm64-2026-11-27.json)

### LLVM pass comparison with Hikari

All four cases used Clang 22.1.8 to compile the same C workload to LLVM IR at `-O2` and lower the resulting bitcode at `-O0`. The Hikari case used its substitution pass. Both project revisions used `native-mix` with identical settings.

| Metric | Clang 22 baseline | Native Obfuscator before | Native Obfuscator after | Hikari |
| --- | ---: | ---: | ---: | ---: |
| Build time | 74.01 ms | 80.96 ms | 80.42 ms | 77.56 ms |
| Startup process wall time | 0.450 ms | 0.445 ms | 0.445 ms | 0.450 ms |
| Single-step arithmetic | 1.778 ns/update | 2.499 ns/update | 2.473 ns/update | 1.295 ns/update |
| Per-call arithmetic | 2.950 ns/update | 5.069 ns/update | 4.687 ns/update | 3.396 ns/update |
| Batch-32 arithmetic | 2.973 ns/update | 2.972 ns/update | 2.972 ns/update | 2.973 ns/update |
| Peak build RSS | 84,848 KiB | 84,864 KiB | 84,864 KiB | 84,864 KiB |
| Peak runtime RSS | 1,040 KiB | 1,040 KiB | 1,040 KiB | 1,072 KiB |
| Executable size | 72,136 B | 72,136 B | 72,136 B | 72,136 B |

Both project revisions rewrote the same five sites in the single-step and per-call kernels. The linked per-call kernel shrank from 23 to 19 instructions, and its median time per update fell 7.5%. Hikari changed the linked per-call and batch kernels and recorded lower single-step and per-call medians than both project revisions. The project's batch kernel and Hikari's single-step kernel had identical linked instruction bytes to the matched Clang baseline. [Run samples and hashes](benchmarks/results/performance-followup-linux-arm64-2026-11-27.json)

### O-MVLL against its Android NDK baseline

Both builds used Android NDK r29. QEMU ran the x64 compiler and plugin. The resulting static Android ARM64 executables ran directly on the Linux ARM64 host. The measurements apply to this NDK pair.

| Metric | NDK baseline | O-MVLL 1.11.1 |
| --- | ---: | ---: |
| Build time | 1,911 ms | 2,294 ms |
| Startup process wall time | 0.913 ms | 1.012 ms |
| Per-call arithmetic | 1.468 ns/update | 1.443 ns/update |
| Batch-32 arithmetic | 1.443 ns/update | 1.989 ns/update |
| Peak runtime RSS | 528 KiB | 528 KiB |
| Executable size | 2,140,392 B | 2,140,456 B |

All C configurations matched workload checksums and reproduced their own executables across three builds. The O-MVLL per-call kernel had identical linked instruction bytes in both builds. Its timing difference is within the scope of the observed samples. [Run samples and hashes](benchmarks/results/c-competitors-linux-arm64-2026-11-27.json)

See the [comparative evaluation](docs/competitive-evaluation.md) for setup, limitations, and pending competitors, or the [benchmark runner](benchmarks/README.md) to reproduce the measurements. The benchmarks measure conversion, correctness, performance, size, and linked instruction changes. Independent reconstruction difficulty remains unmeasured.
