# Utility class padding

Padding adds JVM classes with utility bodies before the native plan is finalized. Existing application code does not call them. Each generated class must contribute at least one converted native method through the same C or LLVM pipeline and target compiler as application methods. LLVM diagnostics identify the JVM method, target, pass, and number of transformed sites, including zero.

```
native-obfuscator harden --input input.jar --output staged.jar --include 'app/Kernel#mix*' --padding-count 12 --padding-seed 42
native-obfuscator verify --input input.jar --staged staged.jar --include 'app/Kernel#mix*' --padding-count 12 --padding-seed 42
native-obfuscator apply --input input.jar --staged staged.jar --output release.jar --include 'app/Kernel#mix*' --padding-count 12 --padding-seed 42
```

Repeat target, selection, padding, and any `--markers` or `--marker-seed` options for verification and promotion. The verifier derives expected generated entries from the original input and build options. It verifies class content after JNI stubbing, checks registration indices and metadata, validates each library's architecture and checksum, and rejects unexpected entries and bindings. Optional marker resources must match the trusted count and seed. Run the original and protected applications to check runtime equivalence.

`--padding-count` accepts integers from 0 through 1,000. `--padding on` defaults to 12 when no count is supplied. `--padding off` means zero. When both options are supplied they must agree on whether padding is enabled. Non-interactive builds default to zero. JSON settings are `paddingCount` and `paddingSeed`. The legacy `padding` setting accepts `on` and `off`.

The signed 64-bit padding seed defaults to zero and is independent of the unsigned LLVM seed. Reproducing the generated class set requires the same original JAR, tool version, application method selection, padding count, and padding seed. The `verification.expectedGeneratedClasses` array on the final JSON line from `verify` contains the derived entry names. To make a local inventory for the archive checker, save those names one per line.

The generator samples the input's concrete native-bearing peers when available. It measures their class sizes, field counts, method counts, and native mix after JNI rewriting and debug cleanup. Small peer pools get a wider range of target shapes. Candidate fitting uses the production JNI rewriter to include registration overhead, with bounded attempts per generated class.

Generated classes include several retained Java utility algorithms as well as native methods. Some functions call a related utility in an earlier generated class from the same package and bound its result. Original application classes retain their existing call graphs. Utility entry names are checked against existing files, directory prefixes, and class identities, including case-insensitive collisions.

Use the [matched padding benchmark](../benchmarks/README.md) to compare final class distributions, repeated shapes, build time, JAR growth, and program output across revisions. The [archive-only checker](padding-heuristics.md) reports which patterns it can observe and evaluates those flags against a local inventory. Narrow input samples and high class counts can still produce visible clustering.
