<div align="center">

# Native Obfuscator

**Protect Java and Kotlin applications with seeded JVM transformations and optional JNI conversion to native code.**

[![Verify](https://github.com/2q9e/native-obfuscator/actions/workflows/verify.yml/badge.svg)](https://github.com/2q9e/native-obfuscator/actions/workflows/verify.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Java](https://img.shields.io/badge/Java-21%20%7C%2025-orange.svg)](docs/usage.md#quick-start)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%C2%B7%20Windows%20%C2%B7%20macOS-lightgrey.svg)](#supported-targets)
[![Arch](https://img.shields.io/badge/arch-x64%20%7C%20ARM64-lightgrey.svg)](#supported-targets)

[Install](docs/releases.md) ·
[Quick start](#quick-start) ·
[Features](#features) ·
[Benchmarks](#benchmarks) ·
[Docs](docs/usage.md)

</div>

---

Native Obfuscator rewrites selected methods into bundled native libraries inside the output archive and can apply LLVM passes for arithmetic and control flow. The [native numeric VM](docs/usage.md#native-numeric-vm) virtualizes selected methods with arithmetic, arrays, member calls, exceptions, and supported dynamic linkage. For executable JARs, [verified launch](docs/usage.md#launch-an-authenticated-release) authenticates a private snapshot against a separately trusted publisher key and checks its integrity throughout execution.

## Features

- 🔒 **Seeded JVM transformations** — reproducible protection for ordinary Java and Kotlin bytecode.
- ⚙️ **JNI conversion** — selected methods become native code, compiled and bundled per target in the output archive.
- 🧮 **Native numeric VM** — virtualizes methods using arithmetic, arrays, member calls, exceptions, and supported dynamic linkage.
- 🛠️ **LLVM passes** — extra arithmetic and control-flow transformations when an LLVM plugin is available.
- 🎮 **Minecraft profile** — reads mod-loader metadata and preserves entry points and Mixin targets (Fabric, Quilt, Forge).
- 📦 **Packaging aware** — [Spring Boot JARs and WARs](docs/usage.md#spring-boot-jars-and-wars) and [modular and multi-release JARs](docs/usage.md#modular-and-multi-release-jars).
- 🔑 **Authenticated releases** — payload encryption, Ed25519 attestation, and a signed release inventory that can bind the complete manifest classpath.
- 🖥️ **Cross-platform** — Linux, Windows, and macOS on x64 and ARM64.

## How it works

```mermaid
flowchart LR
    A[Input JAR / WAR<br/>Java or Kotlin] --> B[Seeded JVM<br/>transformations]
    B --> C{Selected<br/>methods}
    C -->|virtualize / compile| D[Native numeric VM<br/>+ optional LLVM passes]
    C -->|keep on JVM| E[Protected bytecode]
    D --> F[Per-target native libraries<br/>Linux · Windows · macOS · x64 · ARM64]
    E --> G[Protected archive]
    F --> G
    G -->|optional| H[Encrypted payload ·<br/>attestation · verified launch]
```

## Quick start

JDK 21 or 25, an installed Gradle 9.3.1, and a C11 compiler on `PATH`.

```sh
git clone https://github.com/2q9e/native-obfuscator.git
cd native-obfuscator
./gradlew installDist
```

Build the bundled arithmetic fixture, check one method, and run the protected JAR:

```sh
tool=build/install/native-obfuscator/bin/native-obfuscator
mkdir -p build/quickstart
javac --release 21 -d build/quickstart src/test/fixtures/Arithmetic.java
jar --create --file build/quickstart.jar --main-class Arithmetic -C build/quickstart .

"$tool" analyze --input build/quickstart.jar --include 'Arithmetic#calcInt(III)I'
"$tool" protect --input build/quickstart.jar --output build/quickstart-protected.jar \
  --include 'Arithmetic#calcInt(III)I'

java --enable-native-access=ALL-UNNAMED -jar build/quickstart-protected.jar
```

The protected fixture prints `55cfd63f18498e67`, the same checksum as the original. See the [quick start guide](docs/usage.md#quick-start) for protecting your own JAR.

## Supported targets

The CLI packages native libraries for the following matrix:

| Platform | x64 | ARM64 |
| --- | :---: | :---: |
| Linux | ✓ | ✓ |
| Windows | ✓ | ✓ |
| macOS | ✓ | ✓ |

CI runs differential tests on Java 21 and 25, builds the LLVM plugin against LLVM 22 and 23, and executes protected JARs across the target matrix. See the [verification report](docs/verification.md) for test scope and results.

## Documentation

| Guide | What it covers |
| --- | --- |
| [Usage guide](docs/usage.md) | JAR inspection, JVM and native protection, release audits, signed attestations |
| [Install from a release](docs/releases.md) | Downloading and running a published build |
| [Spring Boot JARs and WARs](docs/usage.md#spring-boot-jars-and-wars) | Protecting packaged application archives |
| [Modular and multi-release JARs](docs/usage.md#modular-and-multi-release-jars) | Module path and versioned classes |
| [JNI coverage](docs/native-coverage.md) | Which bytecode the native converter supports |
| [Comparative evaluation](docs/competitive-evaluation.md) | Setup, limitations, and pending competitors |

## Minecraft profile

Set `--application-profile minecraft` for mod builds. The default `java` profile handles ordinary Java applications.

- [Native Frame Meter](examples/fabric-frame-meter/README.md) is a client mod for Minecraft 1.21.11. Build a protected JAR whose native method computes average FPS and 1% low FPS, then run it alongside Sodium.
- [Fabric server fixture](examples/fabric/README.md) covers Minecraft method and field access, Mixins, access widening, and native conversion after Java obfuscation.

## Benchmarks

In the comparison tables below, bold numbers mark wins against the specified tool or previous build. Times, memory, and size are lower-is-better; coverage is higher-is-better. JVM and C compiler controls show baseline cost, and a dash means the metric was unavailable or did not apply. Every run records checksums, build hashes, and raw samples — the links under each table reproduce the measurement.

**A few results:**

- A sparse-mask `long` bit-permutation update took **95.9% less time** than ordinary JNI after optimization.
- The large C-emission fixture (2,304 methods, 12.3 MB source) reproduced **byte-identical** output, with paired median wall time down **4.6%**.
- Against Radioegor146 3.5.4r: **323.55 ms** build vs 1,706.64 ms, and a **16,159-byte** JAR vs 21,313 bytes.

<details>
<summary><b>Build throughput with dependency JARs</b></summary>

Compared with `0105714`, a staged build with 96 MiB of dependency resources
took **12.1% less wall time** by paired median and used **78.0% less peak RSS**.
Hierarchy indexing still checks the size and CRC of every archive entry.
Both builds published byte-identical protected JARs and passed the JNI runtime
check.

| Dependency fixture | Previous wall time, ms | Updated wall time, ms | Previous peak RSS, KiB | Updated peak RSS, KiB |
| --- | ---: | ---: | ---: | ---: |
| Classfiles only | 697.4 | **623.9** | 70,608 | 71,440 |
| Classfiles plus 96 MiB of resources | 1,047.0 | **877.7** | 324,768 | **71,440** |

[Paired samples](benchmarks/results/hierarchy-throughput-linux-arm64-2026-12-12.json) · [Reproduce the benchmark](benchmarks/README.md#dependency-jar-throughput)

</details>

<details>
<summary><b>Optimization comparison against <code>ffa2add</code></b></summary>

The large C emission fixture selected 2,304 methods and generated byte-identical
12.3 MB source files. The paired median wall time fell **4.6%**, and median
peak RSS dropped from 212,944 to **209,504 KiB**.
[Emission samples](benchmarks/results/c-emission-paired-linux-arm64-2026-12-12.json)

#### JNI bit operations and reference comparisons

Linux ARM64, Java 25, GCC 16.2.1. Nine interleaved JVM forks ran the same
workload on the JVM and both protected builds. Values are ns/update, with a
compress and expand in each bit-permutation update. All checksums matched.

| Workload | JVM | JNI before | JNI after | Less time, paired median |
| --- | ---: | ---: | ---: | ---: |
| `int`, sparse mask | 13.03 | 129.40 | **5.95** | **95.4%** |
| `int`, dense mask | 13.03 | 129.68 | **39.69** | **69.4%** |
| `long`, sparse mask | 15.46 | 145.55 | **5.93** | **95.9%** |
| `long`, dense mask | 15.45 | 145.60 | **93.56** | **35.7%** |
| Same handle mixed with another object | 2.35 | 9.95 | **4.17** | **58.1%** |
| Null mixed with another object | 3.43 | 10.89 | **8.10** | **25.8%** |
| Distinct handles | 3.25 | 11.12 | **10.87** | **4.2%** |

[JNI samples and verified method list](benchmarks/results/jni-api-optimization-linux-arm64-2026-12-12.json)

#### Register and dual VM throughput

Linux ARM64, Java 21, GCC 16.2.1. The same fixture ran with both builds in all
three VM modes over 12 interleaved JVM forks. All checksums matched and the
stack VM artifacts were byte-identical. The percentage columns use the
median of paired fork ratios.

| Fixture | Register before → after, ns/call | Less time | Dual before → after, ns/call | Less time |
| --- | ---: | ---: | ---: | ---: |
| Branch and loop | 245.41 → **207.27** | **15.6%** | 231.13 → **214.20** | **7.3%** |
| Dense and sparse switches | 61.65 → **52.29** | **15.2%** | 55.68 → **51.09** | **8.4%** |
| Mixed `int` and `long` | 47.92 → **45.41** | **5.2%** | 41.81 → **40.48** | **3.2%** |

[Matched VM samples and build hashes](benchmarks/results/vm-operand-folding-linux-arm64-2026-12-12.json)

#### LLVM shift coverage

On both LLVM 22 and 23, `native-mix` transformed **6/6** eligible left shifts
with no-wrap flags, up from 0/6 in the previous build. All ARM64 executables
passed 600,000 defined-result checks per build. Across those six functions,
machine code grew from 64 to 156 bytes on ARM64 and from 53 to 106 bytes on x64.
[Shift fixture and linked-size data](benchmarks/results/llvm-nowrap-shifts-2026-12-12.json)

#### General arithmetic and LLVM comparison

In the broader Java arithmetic sweep both versions converted 7/7 methods
and produced byte-identical protected JARs. Both measured 3.314 ns/update
per call and 1.386 ns/update at batch size 32. The original JVM measured
1.343 ns/update at batch size 32.

The C lane used Clang and LLVM 22.1.8 with the IR optimizer disabled during
machine-code lowering. All cases matched checksums. Linked coverage counts
kernels that changed relative to the Clang control.

| C case | Build ms | Step ns/update | Per-call ns/update | Batch-32 ns/update | Linked kernels changed |
| --- | ---: | ---: | ---: | ---: | ---: |
| Clang control | 80.82 | 1.151 | 1.343 | 1.342 | — |
| Hikari | 86.55 | 1.153 | 1.680 | 1.344 | 2/3 |
| Native Obfuscator before, `native-mix` | 89.50 | 2.129 | 4.127 | 1.342 | 3/3 |
| Native Obfuscator after, `native-mix` | 90.33 | 2.147 | 4.128 | 1.343 | **3/3** |

[Broad comparison samples and settings](benchmarks/results/optimization-comparison-linux-arm64-2026-12-12.json)

</details>

<details>
<summary><b>Compiler throughput</b></summary>

Compared with `9364646`, the exception-handler fixture took **8.0% less wall
time** by paired median. The arithmetic fixture used **12.1% less peak RSS**
with similar wall time. Both generated byte-identical C.
[Compiler benchmark setup and samples](benchmarks/README.md#bytecode-analysis-and-c-emission)

</details>

<details>
<summary><b>JNI call and batch throughput</b></summary>

The same arithmetic recurrence ran in the JVM and through ordinary JNI on Linux ARM64 with Java 25. Each row is the median of seven JVM fork medians, in ns/update. Every checksum matched and all seven selected methods were native. At 32 updates per JNI call, the native path measured 1.397 ns/update against 1.363 on the JVM, roughly 2.5% overhead in this fixture.

| Updates per call | JVM ns/update | JNI ns/update |
| --- | ---: | ---: |
| 1, direct `mix` | 1.508 | 4.827 |
| 1, `batch` | 1.412 | 5.820 |
| 2 | 1.403 | 2.961 |
| 4 | 1.402 | 1.825 |
| 8 | 1.383 | 1.583 |
| 16 | 1.393 | 1.438 |
| 32 | 1.363 | 1.397 |
| 64 | 1.368 | 1.382 |
| 128 | 1.389 | 1.476 |

[Fork samples and dispersion](benchmarks/results/jni-batch-sweep-linux-arm64-2026-12-12.json) · [Reproduce the sweep](benchmarks/README.md#java-batch-sweep)

</details>

<details>
<summary><b>Integer VM benchmark</b></summary>

The December 12 run measured all three VM modes on Linux ARM64 using
Temurin 21.0.13.1 and GCC 16.2.1, pinned to CPUs 4–7. Each mode used
12 fresh JVM forks, five warmups, and seven measured trials of 262,144
calls per fork. Every probe, warmup, and measured checksum matched Java.

| Workload | JVM ns/call | Direct JNI ns/call | Stack VM ns/call | Register VM ns/call | Dual VM ns/call |
| --- | ---: | ---: | ---: | ---: | ---: |
| Integer branch and loop | 32.95 | 41.60 | 299.73 | 337.14 | 319.81 |
| Dense and sparse switches | 8.66 | 18.74 | 69.25 | 78.45 | 79.19 |
| Mixed `int` and `long` | 4.91 | 14.95 | 46.40 | 52.94 | 55.30 |

The table reports medians of per-fork medians. Across these fixtures, paired
median runtimes were **3.42–6.84×** direct JNI for stack, **4.04–7.62×**
for register, and **4.14–7.62×** for dual. The run used the default VM
encryption and dispatch settings. [Raw samples, checksums, and build hashes](benchmarks/results/integer-vm-linux-arm64-2026-12-12.json) ·
[Reproduce the comparison](benchmarks/README.md#integer-vm-comparison)

</details>

<details>
<summary><b>December 12 tool comparison</b></summary>

The Linux ARM64 comparison used Native Obfuscator with the compiler changes
through `f432db5`, Temurin 25.0.5.1, GCC 16.2.1, and Clang/LLVM 22.1.8.
Processes were pinned to CPUs 4–7. Each runnable case used 31 startup
samples and seven steady-state forks with five warmups and nine trials of
524,288 updates each. The workflow ran five builds per tool.
[Recorded samples, settings, and hashes](benchmarks/results/current-competitive-linux-arm64-2026-12-12.json)

#### Java-to-native comparison

Native Obfuscator converted all seven selected methods, matched every
checksum, and reproduced its JAR across five builds. Radioegor146 reproduced
its JAR and converted seven methods. Its private-field probe raised
`IllegalAccessError`, so the runner withheld its startup and runtime timings.

| Build and packaging metric | Native Obfuscator | Radioegor146 3.5.4r |
| --- | ---: | ---: |
| Build time, ms | **323.55** | 1,706.64 |
| Peak build RSS, KiB | **70,848** | 121,552 |
| JAR size, bytes | **16,159** | 21,313 |
| Uncompressed native payload, bytes | **67,952** | 68,848 |
| Native methods | 7/7 | 7/7 |
| Identical builds | 5/5 | 5/5 |

Six of the seven converted methods emitted no Java bridges. The remaining method emitted five bridge methods for exception paths. The report has bridge diagnostics for Native Obfuscator.

#### JVM startup and steady state

The first-call timer includes class initialization and native registration. Radioegor146's correctness result precluded a matched runtime comparison.

| Runtime metric | JVM control | Native Obfuscator |
| --- | ---: | ---: |
| Fresh process, ms | 28.90 | 58.48 |
| First invocation, ms | 0.146 | 31.440 |
| Peak steady-state RSS, KiB | 41,600 | 45,760 |
| Per-call arithmetic, ns/update | 1.34 | 5.00 |
| Batch-32 arithmetic, ns/update | 1.35 | 1.39 |

#### LLVM pass comparison

Clang 22 compiled the matched C workload to LLVM IR at `-O2` and lowered it at `-O0`. Hikari used its substitution pass. Native Obfuscator used `native-mix` with seed 42, an eight-site cap, and the `workload_` function prefix. All three cases matched checksums and produced identical bytes across five builds.

| Case | Build ms | Startup ms | Peak build RSS KiB | Peak runtime RSS KiB | Executable bytes | Step ns/update | Per-call ns/update | Batch-32 ns/update | Linked kernels changed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Clang 22 control | 78.12 | 0.439 | 85,488 | 1,040 | 72,136 | 1.500 | 3.048 | 2.972 | — |
| Hikari LLVM 22 port | 86.44 | 0.425 | 85,472 | 1,040 | 72,136 | 1.761 | 3.380 | 2.998 | 2/3 |
| Native Obfuscator, `native-mix` | **84.71** | 0.435 | 85,488 | 1,040 | 72,136 | 3.707 | 5.370 | 3.308 | **3/3** |

Hikari changed the linked per-call and batch kernels. Native Obfuscator
changed all three measured kernels relative to the Clang control.

</details>

<details>
<summary><b>Analysis profile cost and footprint</b></summary>

These matched ARM64 runs used GCC with LLVM transformations disabled. The table shows seed 42. The checked-in report includes seed 0, separate startup and first-invocation timings, and steady-state samples. All variants matched the checksums.

| Profile | First invocation, ms | Per-call ns/update | Batch-32 ns/update | JAR bytes |
| --- | ---: | ---: | ---: | ---: |
| JVM control | 0.143 | 1.343 | 1.343 | 4,448 |
| JNI, analysis profile off | 21.901 | 3.315 | 1.386 | 16,158 |
| Balanced | 29.045 | 3.398 | 1.386 | 25,511 |
| Maximum | 31.042 | 4.697 | 1.387 | 40,400 |

**Linked code and resource footprint.** Helper edges were verified in the linked native library. Literal counts show how many of six known fixture constants appeared in scanned Java bytecode or ARM64 instructions.

| Profile | Verified native helper edges | Analysis data, bytes | Java literals present | ARM64 literals present |
| --- | ---: | ---: | ---: | ---: |
| JVM control | — | 0 | 6/6 | — |
| JNI, analysis profile off | 0 | 0 | 0/6 | 6/6 |
| Balanced | 2 | 2,290 | 0/6 | 6/6 |
| Maximum | 9 | 26,922 | 0/6 | 5/6 |

[Raw profile timings, linked evidence, and checksums](benchmarks/results/analysis-profiles-linux-arm64-2026-12-12.json) · [Reproduce the profile matrix](benchmarks/README.md#published-linux-arm64-runs)

</details>

<details>
<summary><b>O-MVLL 1.11.1 (Android)</b></summary>

The separate December 12 Android run used NDK r29 under QEMU 11.1.3,
with static Android ARM64 executables running directly on the Linux
ARM64 host. Both cases reproduced across three builds and matched all
workload checksums. Build timing includes emulation.

| Tool | Build ms | Startup ms | Runtime peak RSS KiB | Executable bytes | Step ns/update | Per-call ns/update | Batch-32 ns/update |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Android NDK r29 control | 1,859.86 | 2.518 | 544 | 2,140,584 | 1.008 | 1.354 | 1.343 |
| O-MVLL 1.11.1 | 2,499.69 | 1.497 | 544 | 2,140,648 | 2.742 | 1.344 | 3.675 |

[Android run samples and hashes](benchmarks/results/omvll-android-arm64-2026-12-12.json)

</details>

See the [comparative evaluation](docs/competitive-evaluation.md) for setup, limitations, and pending competitors, or the [benchmark runner](benchmarks/README.md) to reproduce the measurements. The benchmarks measure conversion, correctness, performance, size, and linked instruction changes. Independent reconstruction difficulty remains unmeasured.

## License and attribution

Original project-owned material is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for the attribution to retain in applicable redistributed products, including commercial products. Third-party components retain their own licenses, and earlier valid license grants remain unaffected.

Please give clear, visible credit to 2q9e in your documentation, acknowledgments, or product credits when you use Native Obfuscator or draw on it as a reference. Suggested wording:

> Built with or inspired by [Native Obfuscator](https://github.com/2q9e/native-obfuscator) by 2q9e.

The additional acknowledgment for reference or inspiration is a request, not a condition beyond Apache 2.0.
