# JVMTP and Native Obfuscator

**Scope.** Public JVMTP material reviewed December 10 and 12, 2026. JVMTP entries describe vendor documentation or vendor tests. Native Obfuscator entries describe checked-in code and test records. An undocumented feature is unknown. No JVMTP binary was run for this report.

## Follow-up implementation

The configuration articles document separate annotation gates for VM selection,
per-method register and dual filters, a dual sampling ratio, and platform-specific
compiler flags. Native Obfuscator now supports an independent VM annotation gate,
ordered stack/register/dual rules, a dual ratio, and per-target speed or size
optimization. The VM options are shared by analysis, protection, and staged
verification. (JVMTP, n.d.-c.) [Vendor configuration](https://jvmtp.dev/docs#configuration) ·
[VM options](usage.md#native-numeric-vm) · [Native build options](usage.md#method-selection-and-native-build-options)

The stack VM now uses method-specific superinstructions for short verified
arithmetic sequences. Both interpreters store opcode and operand words in a
seeded order with a position-dependent mask. Tigress documents similar
instruction fusion. JVMTP documents operand encoding and fusion, and xVMP
describes per-block encryption. Our encoding is reversible using parameters
in the generated interpreter. [Tigress Virtualize](https://tigress.wtf/virtualize.html) ·
[JVMTP features][features] · [xVMP paper](https://doi.org/10.1109/SANER56733.2023.00082)

The VM also uses the JNI backend's opt-in policy for eligible third-party
dynamic call sites and constants. The differential fixture exercises lazy
linkage, mutable call sites, reference identity, and failure replay in all
three modes. See the [VM guide](usage.md#native-numeric-vm) and the
[stack benchmark follow-up](../benchmarks/README.md#stack-superinstruction-follow-up)
for the current implementation and measurements.

## Summary

- **VM and dynamic call support.** JVMTP advertises encrypted stack and register interpreters, dual execution, and a test on a JAR processed by Zelix KlassMaster (ZKM). Our bounded VM has stack, register, and dual modes, with verified support for references, arrays, exception handlers, fields, calls, object construction, and eligible dynamic sites. Our dynamic sites use caller-class JVM bridges for lazy linkage and call-site updates. (JVMTP, n.d.-a, n.d.-b.) [Vendor features][features] · [Vendor benchmarks][benchmarks] · [Our VM](usage.md#native-numeric-vm) · [Our JNI coverage](native-coverage.md)
- **We already overlap in native obfuscation.** Both projects document literal protection, arithmetic rewriting and control-flow changes. JVMTP also describes a general call-concealment option and computed jumps. We have a documented LLVM pass pipeline, linked-code change reports, and explicit growth and eligibility limits. Those reports can establish that machine code changed. Measuring reconstruction difficulty requires a separate experiment. (JVMTP, n.d.-b.) [Vendor features][features] · [Our LLVM passes](../llvm/README.md) · [Our verification report](verification.md)
- **Our distinctive documented features are in release integrity, build verification, and JVM transformations.** The checkout verifies signed inventories and publisher certificates, supports a signature threshold and persistent rollback policy, offers JVM-only protection, and reads Minecraft loader metadata. The JVMTP public material reviewed emphasizes protecting selected native code and integrating with other tools. (JVMTP, n.d.-b, n.d.-c.) [Vendor features][features] · [Vendor overview][docs] · [Our usage guide](usage.md)

## Translation, compatibility, and build workflow

| Area | JVMTP documents | Native Obfuscator at the reviewed revision |
| --- | --- | --- |
| Native pipeline | Method-level Java bytecode to C++ and JNI. The injected loader binds selected native methods. The vendor cites HotSpot's Zero interpreter and JIT as design sources. | Java bytecode to C and JNI. ASM frame and hierarchy analysis checks eligibility. Java bridges preserve caller-sensitive semantics such as linkage, access, and initialization. Both products still need a JVM. |
| Method selection | Annotation simple names and path globs, with inclusion and exclusion modes. The home page describes an exclude-first default. | Full-signature globs and regular expressions, simple or qualified annotation names, explicit exclusions, minimum instruction counts, bridge budgets, and an eligibility preview. The default unsupported policy fails the build, with retention available. |
| Constructors and initializers | Extracts constructor and class-initializer bodies into synthetic entries with selectable naming schemes. | Constructor outlining moves a verified suffix after receiver initialization and final-field assignments. Selected `<clinit>` methods can outline bounded bodies with primitive and reference fields, arrays, object construction, eligible calls, and exception handlers. Helpers use fixed JVM names. |
| Built-in intrinsics | Advertises families including `Math`, `StrictMath`, integral and floating-point wrappers, and `Unsafe`. | Exact string and class queries plus selected numeric operations in the wrappers, `Math`, and `StrictMath`. These include unsigned and rounded division and modulus, wide multiplication, checked arithmetic, integral clamp, adjacent-value stepping, and ULP calculations. |
| User-defined intrinsics | `intrinsics.conf` maps a JVM member signature to a C++ implementation. | A local JSON manifest maps external static class and interface signatures to C functions. It supports primitive, object, and array parameters and results, plus void results. The compiler checks the JNI prototype, preserves initial linkage, tracks references, and routes exceptions. Instance mappings remain open. |
| JNI lookup reuse | Resolves a class's member IDs together on first use through `compiler.batch-resolve`. | Bounded, invocation-local reuse of successful eligible lookups. Java bridge paths preserve their own lazy resolution and failure behavior. |
| Dynamic calls and constants | Reports support for obfuscator-generated `invokedynamic` dispatch and direct native calls for some resolved method-handle shapes. | JNI and all three VM modes use caller-class bridges for supported standard bootstraps and eligible third-party dynamic calls and constants by opt-in. The JVM retains lazy linkage, call-site updates, and caching. Direct calls through resolved method handles remain open. |
| Already-obfuscated input | Advertises compatibility with ZKM and qProtect 2.0, with a published ZKM benchmark. Positioning also includes chaining with external protectors. | Handles the supported bytecode shapes and can explain which methods were retained. The reviewed records contain no matched run of the vendor's obfuscated input. |
| Packaging | Generates a combined JAR plus one JAR for each selected target in a build. Can group native resources in a compressed bundle. | `protect --output-directory` publishes a combined JAR and deterministic per-target JARs in one build, with separate or bundled native resources. `split-native` derives the same variants from an existing artifact, and `repack-native` replaces validated native payloads. |
| Compiler setup and resilience | Downloads Zig at first use. Documents parallel file compilation, retries and platform-specific compiler flags. | Supports a checksum-pinned Zig installer, host compiler use where supported, per-target parallelism, timeouts, and retries for timed-out compiler processes. The automatic installer is opt-in. Each target can override the speed or size setting. |
| External native protectors | Publicly documents VMProtect SDK markers and a repackaging command. Themida is mentioned as a companion tool. | `extract-native` exports validated target libraries and `repack-native` accepts validated replacements after external processing. The LLVM plugin also integrates directly with the native build. Dedicated VMProtect SDK markers remain open. |
| SDK | Documents a Gradle plugin, runtime lifecycle hooks, and replaceable compiler and packer services. | A local [Gradle plugin](../gradle-plugin/README.md) adds a `protectJar` task that stages and verifies a Java or remapped Fabric archive through the CLI. Custom C intrinsics provide a separate extension point. |

Vendor evidence for this table comes from the home page, feature list, documentation and benchmark page. (JVMTP, n.d.-a, n.d.-b, n.d.-c, n.d.-d.) [Home][home] · [Features][features] · [Documentation][docs] · [Benchmarks][benchmarks] · [Our selection and build options](usage.md#method-selection-and-native-build-options) · [Our JNI coverage](native-coverage.md) · [Fabric example](../examples/fabric/README.md)

## Virtualization and obfuscation

JVMTP describes native obfuscation as opt-in, with global and per-module filters. Its [public feature list][features] names `obfuscation.constants.mba`, `obfuscation.jumps`, `vm.harden-interpreter`, `vm.lazy-decrypt`, `antidebug.enable`, `compiler.safe-env` and `resources.compress`. (JVMTP, n.d.-b.)

| Protection | JVMTP documents | Native Obfuscator at the reviewed revision |
| --- | --- | --- |
| VM instruction coverage | Optional encrypted stack VM. The vendor claims broad instruction coverage, including `invokedynamic`, with ordinary native lowering for VM-ineligible methods. | Bounded VM for static and instance methods with numeric and reference values, arrays, calls, object construction, exception handling, and branching. It caps instructions, locals, and stack usage. Ineligible methods follow the explicit unsupported or JNI fallback policy. |
| Register and dual modes | `vm.register` and `vm.dual` add register execution and optional dual representations. | Stack, register, and dual execution modes are available. One seeded ratio chooses between VM and JNI. An independent annotation gate narrows the VM selection. Ordered rules can assign specific methods to a backend, and separate ratios sample dual and register modes. |
| Instruction diversity | Describes variable opcode mappings, operand encodings, handler changes, fragmentation, fusion and inserted instructions. | Opcode tags and operands vary by seed, local loads can fuse, and a deterministic per-build ratio selects VM methods. An arithmetic or logical operation used more than once in a method is additionally given extra opcode tags whose handlers carry different (but semantically identical) mixed-boolean-arithmetic forms, so its occurrences fan out across unrelated opcodes and an opcode-frequency census over the virtual instruction stream no longer fingerprints the operation; this is most effective in the register backend, where no stack fusion merges the operations first. Runtime handler-table mutation is implemented (see the interpreter row). Program and constant tables are static per build, and general junk-instruction insertion into the program stream is not implemented. |
| Interpreter coverage and protection | Advertises a hardened interpreter, deferred decryption of instruction chunks, and dispatch tables that change during execution. | Both interpreters reject invalid dispatch and fallthrough. Opt-in ChaCha20 encrypts instruction words in chunks, with decryption as control enters a chunk. An independent option builds each invocation's computed-jump handler table and mutates it *during* execution: it swaps two handler slots (fixing up the tag→slot indirection so dispatch stays correct) on a moving interval that is re-derived from the per-call random state at each swap, rather than a fixed period a reader could lock onto, and it seeds the live table with 3-8 decoy handlers for unused opcodes so a static reader cannot tell live handlers from dead ones. The VM program decryptor itself (the ChaCha keystream core and the chunk decryptor) is placed in the anti-tamper-sealed code section and its hash folded into the program key, so patching the interpreter to log the decrypted instruction stream corrupts the key and dumps garbage rather than the recovered bytecode. |
| Native strings | Protects Java literals and selected intrinsic identifier strings, with reconstruction at first use. | Direct native literals and selected registration data use optional ChaCha20 with split material. The loader checks the archive share and the decoder clears the temporary plaintext buffer. JVM string masking is separate. We report retained literals and bridge exposure. The vendor pages reviewed do not establish its cipher, key model or per-literal authentication. |
| Constants and arithmetic | Hides native literals and advertises mixed Boolean arithmetic (MBA) and arithmetic/bitwise rewrites. | JVM integer and long masking, LLVM integer substitutions including `native-mix`, and selected native constant splitting in the analysis profiles. The scopes differ. The linked baseline is needed to judge what survived optimization. |
| Control flow | Opaque predicates and flattening, plus an optional register-target transfer mode. | Seeded branch routing in C, LLVM comparison splitting and integer routing, and bounded LLVM dispatch flattening. The LLVM dispatcher has block, instruction and switch limits. No general counterpart to the vendor's computed-jump option was found. |
| Native call targets | Optional call indirection with several scopes and dispatcher forms. | JNI registration and normal JNI dispatch provide indirection of their own. The analysis profile can also outline selected computations and the verifier inspects linked helper edges. No general encrypted call-target pass covering ordinary calls was found. |
| Active runtime checks | Advertises debugger and agent detection, JNI anti-hook behavior, repeated checks and a delayed response. | `--native-anti-debug-seed` guards converted method entries and runs a background monitor thread, so a debugger attached after start-up is caught too, with several independent techniques per platform. On Linux it reads `/proc/self/status` through raw syscalls (resisting the common `LD_PRELOAD`/`ptrace` shim bypass), scans its own code for software breakpoints, and hardens with `PR_SET_DUMPABLE`; Windows cross-checks the debugger APIs against raw PEB, `NtQueryInformationProcess` and hardware-breakpoint (`Dr0`–`Dr3`) reads; macOS uses `sysctl` (`P_TRACED` and the parent process name) and `PT_DENY_ATTACH`. It also detects a Java-level attacker (the matching half of the vendor's "agent detection"): the launch command line and the `JAVA_TOOL_OPTIONS`/`_JAVA_OPTIONS`/`JDK_JAVA_OPTIONS` variables are scanned for `-javaagent`/`-agentlib`/`-agentpath`/`-Xrunjdwp` on every platform. The method-entry enforcer adds the JNI anti-hook behavior the vendor advertises: it checks that representative `JNIEnv` function-table entries still resolve into a real loaded module (`dladdr`/`GetModuleHandleEx`) rather than an injected trampoline, the shape of a Frida-style Java hook. On detection the process waits a short, run-varying interval before terminating (the vendor's "delayed response"), so the timing does not point at which check fired, and two independent sites abort. It remains an in-process check, so a static patch of the shared predicate is still the accepted limit. Two further opt-in seeds extend the same gated, self-scanned, sealed machinery: `--native-anti-vm-seed` scores hypervisor signals (x86 CPUID vendor/brand and VM-exit timing; Linux DMI, device nodes, `/sys/hypervisor/type` and virtual-NIC MAC OUIs; Windows SMBIOS firmware strings; macOS `hw.model`/CPU-brand `sysctl`), and `--native-anti-dump-seed` denies core dumps, marks the sealed section `MADV_DONTDUMP`/`MADV_DONTFORK` (Linux), scrubs the in-memory ELF/PE header, and suppresses the Windows error-reporting dialog. Our other runtime checks target artifact authenticity and integrity: archive contents, registration data, staged filesystem state, and optionally Linux read-time integrity. |

The vendor feature page documents the presence and advertised behavior of these options. Its claims about optimizer resistance, tracing difficulty or coverage are not independent measurements. (JVMTP, n.d.-b.) [Vendor features][features] · [Our integer VM](usage.md#optional-integer-vm) · [VM emitter and tables](../src/main/java/dev/nativeobfuscator/translate/IntegerVm.java) · [LLVM protection](../llvm/README.md) · [Analysis profiles](analysis-resistance.md)

## Features we have that the reviewed JVMTP pages do not establish

| Area | What this checkout provides |
| --- | --- |
| Release identity and rollback | Ed25519 detached attestations, exact-byte pins, signed classpath inventories, trusted certificate fingerprints for standard signed JAR entries, multiple signing keys, an approval threshold, signed sequence minimums and a persistent sequence plus inventory digest. |
| Verified launch and native extraction | Private copies of authenticated classpath members, directory membership and metadata checks, periodic and exit verification, JSON failure reports, native library rereads, and workspace cleanup after forced child termination. Optional Linux kernel integrity applies to staged files and newly extracted native libraries. |
| JVM-only protection | A standalone JVM workflow for layout, string and integer masking, private method and static field renaming, branch inversion, class path remapping and relocation, metadata cleanup and keep rules. Eligible Kotlin interface bodies have dedicated string-mask coverage. |
| Minecraft loader awareness | Reads Fabric, Quilt, Forge and NeoForge metadata, including known entrypoints, Mixins and access descriptors. The checkout contains a Fabric smoke fixture. Metadata-aware protection still requires testing under the target loader. |
| Build and release diagnostics | Eligibility and retention reasons, JVM bridge counts and limits, native payload and executable growth budgets, linked baselines and Linux per-method size/hash reports, reproducibility checks, staged verification, promotion and restore. |
| Archive audits and provenance | Known-literal scans across supported JAR paths, class constants and native payloads, plus a reproducible release watermark. Optional analysis profiles bind auxiliary resources and registration metadata to native code. |

This table describes checked-in capabilities. It does not infer that JVMTP lacks undocumented equivalents. [Verified launch](usage.md#launch-an-authenticated-release) · [JVM transforms](usage.md#optional-jvm-layout-changes) · [Minecraft compatibility](usage.md#minecraft-mods) · [Release workflow](usage.md#staged-release-workflow) · [Build reports](usage.md#llvm-obfuscation)

## Platforms and distribution

Both list x64 and ARM64 targets for Linux, Windows and macOS. In the reviewed JVMTP feature snapshot, Linux ARM64 and Intel macOS are marked experimental, while its pricing FAQ calls all six stable. Native Obfuscator's CI workflow has a runtime job for each of these six target combinations. JVMTP names HotSpot, OpenJ9, GraalVM and Android ART. Its configuration article documents four Android ABIs through an installed NDK, with a configurable minimum API. Native Obfuscator currently ships six desktop targets. The reviewed JVMTP material documents build support for Android without establishing a matched ART runtime test. (JVMTP, n.d.-b, n.d.-e.) [Vendor platforms][features] · [Vendor Android settings](https://jvmtp.dev/docs#configuration) · [Vendor FAQ][pricing] · [Our targets](usage.md#native-targets) · [Our CI matrix](../.github/workflows/verify.yml)

JVMTP is commercial. The reviewed vendor page advertises a €350 standard license for up to three developers, with a year of updates and evaluation samples by request. The published terms describe expiry extensions for the purchased build, so the pricing headline alone is an incomplete description of continuity. Native Obfuscator is proprietary and available under separately negotiated written licensing agreements. Public JVMTP pages display different version numbers, so this report treats them as documentation snapshots. (JVMTP, n.d.-e, n.d.-f.) [License page][pricing] · [Terms][terms] · [Our license](../LICENSE)

## Where the evidence is strongest

| Claim | What the published evidence establishes |
| --- | --- |
| JVMTP handles substantially obfuscated dynamic calls on one workload | Its vendor benchmark reports a ZKM-processed JAR with **749 `invokedynamic` dispatchers** and successful execution across the tested modes. The vendor identifies stack mode as its smallest and fastest VM configuration in that sweep. This supports a specific interoperability claim. It leaves arbitrary custom bootstrap coverage open. |
| JVMTP's direct dynamic dispatch reduces steady-state cost in its microbenchmark | The vendor reports roughly **5–9×** versus its boxed reference path for supported call-site shapes. The timing excludes one-time resolution. It compares two paths in a standalone JNI microbenchmark rather than testing a competitor. |
| JVMTP has a startup cost | The vendor reports roughly **70 ms to 130 ms** in its ordinary protected modes, using the minimum of seven serial launches. Its aggressive mode is described as heavier. This is evidence about that startup harness. |
| Our VM's current coverage and overhead are measured for integer kernels | Our local published fixture reports **3.42–7.62×** the cost of ordinary JNI across three kernels, using paired process samples. The values do not cover JVMTP's workload, full Minecraft performance or resistance to reconstruction. |

Comparing these numbers directly would compare different workloads, baselines and summary statistics. A useful next comparison would use the same legally available input, target, JDK, method selections and fixture outputs, then report translation/VM coverage, bridge footprint, startup, steady-state time and output size. (JVMTP, n.d.-a.) [Vendor benchmark and methodology][benchmarks] · [Our VM results](../README.md#integer-vm-benchmark) · [Our comparison methodology](competitive-evaluation.md#interpreting-these-results)

## Gaps worth validating first

1. **Dynamic call coverage on real inputs.** Compare supported and retained methods with a small representative corpus that includes standard Java bootstraps and legally available obfuscated JARs. Record cold linkage separately from repeated calls, and include exception and relinking behavior in the checks.
2. **VM coverage on representative inputs.** Use `analyze --compare-native-vm` to compare JNI and VM eligibility and rejection reasons on the same selection. Record runtime and linked size for the same methods separately.
3. **Intrinsic breadth and lookup cost.** Profile which Java API calls dominate JNI time in your own workloads. Compare checked built-ins and class-level resolution strategies against the current lazy semantics, including class-loader isolation.
4. **Native resource layouts.** Compare startup and size for bundled and separate resources on the same artifacts produced by `protect --output-directory`.

## References and evidence provenance

- JVMTP. (n.d.-a). [Benchmarks][benchmarks]. Vendor measurements and comparison methodology.
- JVMTP. (n.d.-b). [Features][features]. Primary source for the public protection, VM, build and target inventory. The page does not independently demonstrate feature effectiveness.
- JVMTP. (n.d.-c). [Documentation][docs]. The underlying configuration and SDK articles establish annotation and backend filters, Android NDK settings, native hook points, and build-service extension points. They describe the vendor interface without independently verifying runtime behavior.
- JVMTP. (n.d.-d). [Home][home]. Product overview and advertised compatibility.
- JVMTP. (n.d.-e). [License and pricing][pricing]. Commercial offering and the vendor's platform FAQ.
- JVMTP. (n.d.-f). [Terms of Purchase][terms]. Source for the distinction between a license and extensions for a delivered build.

The user supplied the JVMTP site. The comparison uses the retrieved public material and the linked Native Obfuscator source, docs and recorded tests. The gap priorities are engineering judgments. The follow-up adds local differential and reproducibility checks for the new VM controls and compiler settings. It adds no matched JVMTP performance or protection-strength measurements.

[home]: https://jvmtp.dev/
[features]: https://jvmtp.dev/features
[docs]: https://jvmtp.dev/docs
[benchmarks]: https://jvmtp.dev/benchmarks
[pricing]: https://jvmtp.dev/pricing
[terms]: https://jvmtp.dev/terms
