# Comparative evaluation

## Current Linux ARM64 run

The December 9 run measured Native Obfuscator at commit `8c6f8055b623bf494dfe40a076e71b3f7a95ea53` against Radioegor146 and Hikari. It used Temurin 25.0.5, GCC 16.2.1, Clang/LLVM 22.1.8, and a Fedora Asahi Linux ARM64 host. `taskset -c 4-7` pinned processes to the four performance cores.

Each successful case used five builds, 31 startup samples, seven steady-state forks, five warmups, and nine trials of 524,288 updates. Build and startup times are wall-clock medians. RSS is the median command peak. The [recorded samples and hashes](../benchmarks/results/current-competitive-linux-arm64-2026-12-09.json) include fixture settings, checksums, timings, artifact sizes, and hashes.

### Java-to-native conversion

The current project converted all seven selected methods, matched every fixture probe, and reproduced the same JAR bytes across all five builds.

| JVM case | Build ms | Startup ms | Peak build RSS KiB | Peak runtime RSS KiB | JAR bytes | Native payload bytes | Native methods | Per-call ns/update | Batch-32 ns/update |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Native Obfuscator, `8c6f8055` | 248.01 | 41.28 | 68,448 | 46,064 | 13,885 | 67,952 | 7/7 | 3.31 | 1.39 |
| Radioegor146 3.5.4r | 1,125.19 | — | 121,792 | — | 21,312 | 68,848 | 7/7 | — | — |

Radioegor146 3.5.4r at revision `b3b3a40` built five identical artifacts and converted 7/7 selected methods. The updated probe failed with `IllegalAccessError` when `AnalysisWorkload` accessed private `AnalysisWorkload$Kernel.state`. The runner withheld its startup and steady-state timings. [Radioegor compatibility run](../benchmarks/results/radioegor-compatibility-linux-arm64-2026-12-09.json)

### Matched LLVM pass comparison

The matched C cases used Clang 22 to compile the same workload to LLVM IR at `-O2` and lower it at `-O0`. Hikari used its substitution pass. Native Obfuscator used `native-mix` with seed 42, an eight-site cap, and the `workload_` function prefix. All three cases passed their checksum probes and reproduced identical outputs across five builds.

| C case | Build ms | Startup ms | Peak build RSS KiB | Peak runtime RSS KiB | Executable bytes | Step ns/update | Per-call ns/update | Batch-32 ns/update | Linked kernels changed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Hikari LLVM 22 port | 90.85 | 0.474 | 84,992 | 1,040 | 72,136 | 2.080 | 3.488 | 2.972 | 2/3 |
| Native Obfuscator, `native-mix` | 91.12 | 0.473 | 84,992 | 1,040 | 72,136 | 2.836 | 4.685 | 2.970 | 2/3 |

Hikari changed the per-call and batch kernels while its step kernel retained the Clang encoding. Native Obfuscator changed the step and per-call kernels while its batch kernel retained the Clang encoding. These measurements describe the selected arithmetic fixture and host. They do not measure independent reconstruction difficulty.

## Other obfuscator measurements

### O-MVLL 1.11.1

O-MVLL's separate November 27 run used Android NDK r29. The NDK and QEMU toolchain was unavailable for the December 9 rerun, so these values are not part of the current Native Obfuscator comparison.

The official x64 compiler and plugin ran under QEMU 11.1.3 with an Ubuntu 24.04 x64 userspace. Both produced static Android API 24 ARM64 executables, which ran on the Linux ARM64 host. Build measurements include emulation. Runtime measurements describe the host and these static Android binaries.

| Tool | Build ms | Build peak RSS KiB | Startup ms | Runtime peak RSS KiB | Executable bytes | Step ns/update | Per-call ns/update | Batch-32 ns/update |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| O-MVLL 1.11.1, two rounds | 2,249.98 | 268,992 | 1.145 | 528 | 2,140,456 | 3.054 | 1.449 | 2.062 |

The linked step and batch kernels grew from 16 to 36 and from 56 to 100 instruction bytes. The per-call kernel kept its 40-byte encoding. The timings apply to this NDK pair. [Samples and artifact hashes](../benchmarks/results/omvll-android-arm64-2026-11-27.json)

The [official O-MVLL Linux 1.11.1 release](https://github.com/open-obfuscator/o-mvll/releases/tag/1.11.1) used SHA-256 `841e6fb4a1b114da0f72db66b269657c66adf73838e091534cec65e359812886` with [Android NDK r29](https://github.com/android/ndk/releases/tag/r29).

### Radioegor146 and Hikari revisions

The Java lane used [Radioegor146 revision b3b3a40](https://github.com/Radioegor146/native-obfuscator/commit/b3b3a40ac27c78e343631b078fa62f932edd09ff). Its `obfuscator` and `annotations` sources were compiled with `javac --release 8` and their Maven Central dependencies. The adapter includes the generated class initializer in the whitelist, then builds and packages the host JNI library. The current fixture exposes a private-field access failure that prevents timing.

The C lane used the [Hikari LLVM 22 port at edb82a2](https://github.com/ioctl-codex/Hikari/commit/edb82a24f15be27ec7573b12bef931e7d0ba7f4a). The out-of-tree build used C++17, `-O2 -DNDEBUG -fPIC`, LLVM 22 headers, and `libLLVM.so.22.1`. Its substitution pass used the `sub` kernel annotation and AES seed 42.

### Unmeasured configurations

The Obfuscator-LLVM 4.0 branch at `42f732c` did not produce a runnable compiler in prior compatibility builds. The current machine did not have a local Tigress installation. Neither tool has a completed result in this comparison.

## Interpreting these results

The runner reports startup and steady-state timings when artifacts match fixture outputs. LLVM pass diagnostics establish that IR changed. Linked-kernel hashes show whether the measured instruction encodings changed. Runtime, size, and memory describe costs for these fixtures.

A protection-effectiveness study would require blinded artifacts, a held-out ground truth, controlled analyst access, and a repeatable scoring procedure. No independent recovery scores were measured here. The existing [Ghidra helper recovery exercise](analysis-resistance.md#headless-decompiler-recovery) measures a narrower call-recovery task.
