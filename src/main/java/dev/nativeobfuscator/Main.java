package dev.nativeobfuscator;

import com.google.gson.Gson;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import java.util.regex.Pattern;

public final class Main {
    private Main() {}

    public static void main(String[] arguments) {
        System.exit(run(arguments));
    }

    @SuppressWarnings("try") // The build input scope includes tool discovery and target workers.
    static int run(String[] arguments) {
        if (arguments.length == 1 && arguments[0].equals("--version")) {
            String version = Main.class.getPackage().getImplementationVersion();
            System.out.println("native-obfuscator " + (version == null ? "0.0.0-dev" : version));
            return 0;
        }
        if (arguments.length == 0 || (arguments.length == 1 && arguments[0].equals("--help"))) {
            System.out.print("""
                Usage:
                  native-obfuscator --version
                  native-obfuscator --help-config [COMMAND]
                  native-obfuscator inspect-jar --input IN.jar [--application-profile java|minecraft] [--minecraft-keep-entrypoints]
                  native-obfuscator select-release --input IN.jar --java-release N --output OUT.jar
                  native-obfuscator split-native --input PROTECTED.jar --output-directory NEW_DIR
                  native-obfuscator extract-native --input PROTECTED.jar --output-directory NEW_DIR
                  native-obfuscator repack-native --input PROTECTED.jar --output NEW.jar --library TARGET=PATH
                  native-obfuscator install-zig --cache-directory DIR [--archive PINNED_ARCHIVE]
                  native-obfuscator read-watermark --input RELEASE.jar
                  native-obfuscator generate-class-map --input IN.jar --include 'pkg/Internal*' [--include GLOB] --seed UINT64 [--style absurd] [--relocate-packages] [--application-profile java|minecraft]
                  native-obfuscator protect-jvm --input IN.jar --output OUT.jar --jvm-noise-seed UINT64
                  native-obfuscator verify-jvm --input IN.jar --staged OUT.jar --jvm-noise-seed UINT64
                  native-obfuscator audit-release --input RELEASE.jar --rules LITERALS.txt [--scan-native] [--scan-paths]
                  native-obfuscator manifest-release --artifact RELEASE.jar [--artifact OTHER.jar] [--sequence N]
                  native-obfuscator verify-release-manifest --manifest RELEASE.json --artifact RELEASE.jar [--artifact OTHER.jar]
                  native-obfuscator attest --input ARTIFACT --output ATTESTATION.json --private-key PRIVATE.pem
                  native-obfuscator verify-attestation --input ARTIFACT --attestation ATTESTATION.json --public-key PUBLIC.pem
                                                       [--expected-sha256 SHA256]
                  native-obfuscator launch-verified --input RELEASE.jar --attestation ATTESTATION.json --public-key PUBLIC.pem
                                                    [--manifest RELEASE.json] [--expected-sha256 SHA256]
                                                    [--signature-threshold N] [--minimum-sequence N] [--release-state-directory DIR]
                                                    [--jar-publisher-sha256 SHA256] [--integrity-report text|json]
                                                    [--integrity-interval-seconds N] [--kernel-integrity-tool PATH]
                                                    [--snapshot-directory DIR]
                                                    [-- APPLICATION_ARGUMENTS...]
                  native-obfuscator analyze --input IN.jar --include 'pkg/Class#method*'
                  native-obfuscator protect --input IN.jar (--output OUT.jar | --output-directory NEW_DIR) --include 'pkg/Class#method*'
                  native-obfuscator harden --input IN.jar --output STAGED.jar --include 'pkg/Class#method*'
                  native-obfuscator verify --input IN.jar --staged STAGED.jar --include 'pkg/Class#method*'
                  native-obfuscator apply --input IN.jar --staged STAGED.jar --output RELEASE.jar --include 'pkg/Class#method*' --confirm-overwrite
                  native-obfuscator restore --output RELEASE.jar
                  native-obfuscator strip-metadata --input IN.jar --output OUT.jar [--class-map PATH] [--strict-paths [--path-rules PATH]]

                Method selection
                --include GLOB        Select an owner#name(descriptor) signature. Repeatable.
                --hierarchy-jar PATH  Read dependency class headers for JVM call bridges. Repeatable.
                --include-regex REGEX  Select a full owner#name(descriptor) signature. Repeatable.
                --exclude-regex REGEX  Exclude a full signature. Repeatable.
                --jnic-selection PATH  Read JNIC XML method rules in place of --include options.
                --include-annotation CLASS  Select annotated classes or methods.
                --exclude-annotation CLASS  Exclude annotated classes or methods.
                --annotation-match MODE    full (default) or simple binary annotation names.
                --exclude GLOB        Retain a matching signature in Java. Repeatable.
                --min-instructions N  Skip compatible methods under N JVM instructions (default 0).
                --max-jvm-bridge-instructions N  Limit generated Java bridge code per selected input method.
                --allow-custom-invokedynamic  Keep eligible third-party dynamic calls and constants in JVM bridges.
                --outline-constructors        Convert eligible constructor suffixes to native helpers.
                --pin-default-serial-uid     Preserve a provable default UID when converting serializable classes.
                --unsupported POLICY  fail (default) or retain.
                --class-map PATH      Remap internal class paths before method selection.
                --application-profile PROFILE  java (default) or minecraft for mod loader metadata.
                --minecraft-keep-entrypoints  Keep Fabric/Quilt entrypoint classes fully as bytecode. By default the minecraft profile virtualizes their method bodies (the class name stays) so init logic is protected too.

                Native build
                --output-directory DIR  With protect, write a combined archive and one archive per target to a new directory.
                --native-jobs N|auto  Build targets concurrently (default 1). Auto uses available CPUs.
                --native-optimization MODE  speed (default) or size.
                --native-target-optimization TARGET=MODE  Override optimization for one target. Repeatable.
                --native-string-seed UINT64  Mask native string loads and JNI registration resources.
                --native-flow-seed UINT64  Dispatch native branches through a seeded switch in generated C.
                --native-anti-debug-seed UINT64  Abort converted method entries when a debugger is attached.
                --native-anti-vm-seed UINT64  Also abort when running under a virtual machine (requires --native-anti-debug-seed).
                --native-anti-dump-seed UINT64  Harden the native library against memory dumping (requires --native-anti-debug-seed).
                --native-payload-seed UINT64  Store encrypted native libraries in one protect --output archive. Staging and per-target archive operations require plain images.
                --native-key-password-stdin  Read a UTF-8 passphrase from a pipe. Choose one input for protect only.
                --native-key-password-env NAME  Read the passphrase from the named environment variable.
                --native-key-password-file PATH Read the passphrase from a dedicated UTF-8 file.
                At launch, supply the value through NATIVE_OBFUSCATOR_KEY or nativeobfuscator.key.
                --native-key-password TEXT   Legacy literal input for protect. Prefer --native-key-password-stdin to keep values out of arguments and settings.
                --insecure-no-passphrase  Acknowledge an obfuscation-only build (a native payload or string seed without external input) and silence the keyless at-rest warning. The at-rest key is reproducible from the JAR. Omit it and the build still succeeds, printing the warning.
                --native-vm-seed UINT64    Virtualize eligible selected methods.
                --native-vm-mode MODE      stack (default), register, or dual.
                --native-vm-lazy-decrypt    Encrypt VM words and decode only the current instruction chunk.
                --native-vm-no-rotate-dispatch  Use a plain dispatch switch; the rotating, decoy-seeded handler table is the VM default.
                --native-vm-fallback MODE policy (default) or native for methods outside the VM subset.
                --native-vm-include GLOB, --native-vm-exclude GLOB  Filter selected methods for the VM. Repeatable.
                --native-vm-include-annotation NAME, --native-vm-exclude-annotation NAME
                    Filter VM methods by a method or class annotation. Exclusion wins.
                --native-vm-annotation-match MODE  full (default) or simple annotation names.
                --native-vm-ratio PERCENT   Deterministically virtualize this percent of filtered methods (default 100).
                --native-vm-register-ratio PERCENT  Use register mode for this share of VM methods and stack for the rest.
                --native-vm-dual-ratio PERCENT  Use dual mode for this share of VM methods before the register split.
                --native-vm-backend MODE=GLOB  Pin matching VM methods to stack, register, or dual. Last match wins.
                --compare-native-vm        With analyze, compare JNI and VM eligibility for the same method selection.
                --native-layout MODE  separate (default) or bundle.
                --target TARGET       Repeatable. host, x86_64-linux, aarch64-linux,
                                      x86_64-windows, aarch64-windows,
                                      x86_64-macos, aarch64-macos, or all.
                --zig PATH            Override the Zig executable found via NATIVE_OBFUSCATOR_ZIG or PATH.
                --managed-zig DIR     Install or reuse the pinned Zig toolchain in this cache directory.
                --native-intrinsics PATH  Load a trusted local custom C intrinsic manifest.
                --report-native-sizes Report exact Linux function sizes as JSON records.
                --max-native-bytes N  Cap each packaged native library in bytes.
                --native-timeout-seconds N  Cap each compiler process (default 180 seconds).
                --native-retries N          Retry timed-out target builds up to twice (default 0).
                --emit-c              Write generated C to --output for inspection.

                LLVM
                --profile PROFILE     compatibility, balanced, aggressive or maximum.
                --seed UNSIGNED        Reproducible LLVM build seed (default 0).
                --require-llvm-change  Reject targets with unchanged linked executable sections.
                --max-growth PERCENT  Cap executable code growth relative to the LLVM baseline.
                --clang PATH          Clang executable for optional LLVM processing.
                --llvm-opt PATH       Matching opt executable.
                --llvm-plugin PATH    Trusted local LLVM pass plugin.
                --llvm-passes TEXT    Explicit opt pipeline.
                --llvm-include GLOB   Run preset LLVM passes on matching converted methods. Repeatable.
                --llvm-exclude GLOB   Skip preset LLVM passes on matching converted methods. Repeatable.

                Analysis resistance and padding
                --analysis-resistance MODE  off (default), balanced, or maximum.
                --analysis-seed UINT64      Independent deterministic seed (default 0).
                --analysis-resource-budget BYTES  Cap additional uncompressed analysis resources.
                --analysis-entry-budget COUNT    Cap generated analysis resource entries.
                --analysis-helper-methods COUNT  Cap application methods with native helpers.
                --analysis-helpers-per-method COUNT  Cap linked helper depth per eligible method.
                --analysis-decoy-methods COUNT   Cap independently generated native utility methods.
                --analysis-llvm-sites COUNT      Cap extra preset LLVM sites per function.
                --padding MODE        on (12 classes) or off. Interactive JAR builds prompt.
                --padding-count N     Generate 0-1000 utility classes; positive enables padding.
                --padding-seed INT64  Reproduce generated classes independently of --seed (default 0).
                --markers COUNT       Add 1-1000 inert analysis markers (disabled by default).
                --marker-seed UINT64  Reproducible marker seed (default 0).

                JVM transforms and metadata
                --jvm-layout-seed UINT64  Shuffle eligible private members and add a JVM layout attribute.
                --jvm-integer-seed UINT64 Mask eligible JVM integer and long literals.
                --jvm-string-seed UINT64  Mask eligible JVM string literals.
                --jvm-noise-seed UINT64   Enable the high-noise JVM profile with all three passes.
                --jvm-all-seed UINT64    Enable all six optional JVM passes with one seed.
                --jvm-keep PATH          Keep listed JVM class names outside the optional JVM passes.
                --jvm-private-method-seed UINT64  Rename eligible private JVM methods.
                --jvm-private-field-seed UINT64   Rename eligible private static JVM fields.
                --jvm-branch-seed UINT64  Invert equivalent conditional branches with primitive literal arms.
                --metadata-decoy-seed UINT64  Add synthetic source labels, class metadata and inert resources.
                --metadata-decoy-count N  Add 0-1000 decoy resources when using the seed (default 128).
                --watermark ID           Embed an application or build ID in the output JAR.

                Configuration and release workflow
                --config PATH         Read a JSON settings layer. Repeat to override earlier files.
                --dry-run             With harden, report eligible methods without writing output.
                --state-dir PATH      Store apply/restore state (default ~/.native-obfuscator/state).
                --attestation PATH --public-key PATH  Require a valid signature before apply.
                --integrity-interval-seconds N        Set the delay between verified-launch checks (default 30).
                """);
            return arguments.length == 0 ? 2 : 0;
        }
        try {
            ConfigOptions.checkArgumentForms(arguments);
            if (arguments[0].equals("--help-config")) {
                if (arguments.length > 2) throw new IllegalArgumentException("Usage: --help-config [COMMAND]");
                System.out.print(ConfigOptions.help(arguments.length == 1 ? null : ConfigOptions.Command.parse(arguments[1])));
                return 0;
            }
            if (arguments[0].equals("strip-metadata")) return runStripMetadata(arguments);
            if (arguments[0].equals("generate-class-map")) return runClassMapPlan(arguments);
            var gson = new Gson();
            if (arguments[0].equals("select-release")) {
                var options = fileOptions(arguments, Set.of("--input", "--output", "--java-release"));
                String release = options.get("--java-release");
                if (release == null) throw new IllegalArgumentException("Required option --java-release");
                var result = MultiReleaseArchive.project(ConfigOptions.path(options, "--input"),
                    ConfigOptions.path(options, "--output"), Integer.parseInt(release));
                System.out.println(gson.toJson(result));
                return 0;
            }
            if (arguments[0].equals("repack-native")) return runNativeRepack(arguments, gson);
            if (arguments[0].equals("install-zig")) {
                var options = fileOptions(arguments, Set.of("--cache-directory", "--archive"));
                Path executable = ZigToolchain.install(ConfigOptions.path(options, "--cache-directory"),
                    optionalPath(options, "--archive"));
                System.out.println(gson.toJson(Map.of("status", "zig-ready", "version", ZigToolchain.VERSION,
                    "executable", executable.toString())));
                return 0;
            }
            if (arguments[0].equals("split-native")) {
                var options = fileOptions(arguments, Set.of("--input", "--output-directory"));
                var outputs = TargetArchives.split(ConfigOptions.path(options, "--input"),
                    ConfigOptions.path(options, "--output-directory"));
                System.out.println(gson.toJson(Map.of("status", "split", "targets", targetPaths(outputs))));
                return 0;
            }
            if (arguments[0].equals("extract-native")) {
                var options = fileOptions(arguments, Set.of("--input", "--output-directory"));
                var outputs = TargetArchives.extract(ConfigOptions.path(options, "--input"),
                    ConfigOptions.path(options, "--output-directory"));
                System.out.println(gson.toJson(Map.of("status", "extracted", "targets", targetPaths(outputs))));
                return 0;
            }
            if (arguments[0].equals("read-watermark")) {
                var options = fileOptions(arguments, Set.of("--input"));
                var files = Archive.readLibrary(ConfigOptions.path(options, "--input"));
                System.out.println(gson.toJson(Map.of("watermark", JarWatermark.read(files))));
                return 0;
            }
            if (arguments[0].equals("inspect-jar")) {
                var options = fileOptions(arguments, Set.of("--input", "--application-profile"),
                    Set.of("--minecraft-keep-entrypoints"));
                var profile = ApplicationProfile.parse(options.get("--application-profile"));
                System.out.println(gson.toJson(JarInspection.inspect(ConfigOptions.path(options, "--input"), profile,
                    options.containsKey("--minecraft-keep-entrypoints"))));
                return 0;
            }
            if (arguments[0].equals("attest") || arguments[0].equals("verify-attestation"))
                return runAttestation(arguments, gson);
            if (arguments[0].equals("launch-verified")) return runVerifiedLaunch(arguments);
            if (arguments[0].equals("manifest-release") || arguments[0].equals("verify-release-manifest"))
                return runReleaseManifest(arguments, gson);
            if (arguments[0].equals("protect-jvm") || arguments[0].equals("verify-jvm"))
                return runJvmArchive(arguments, gson);
            if (arguments[0].equals("audit-release")) {
                var options = fileOptions(arguments, Set.of("--input", "--rules"), Set.of("--scan-native", "--scan-paths"));
                var report = ReleaseAudit.scan(ConfigOptions.path(options, "--input"), ConfigOptions.path(options, "--rules"),
                    options.containsKey("--scan-native"), options.containsKey("--scan-paths"));
                System.out.println(gson.toJson(Map.of("status", report.clean() ? "clean" : "review-required",
                    "audit", report)));
                return report.clean() ? 0 : 1;
            }
            if (arguments[0].equals("harden")) return runHarden(arguments, gson);
            if (arguments[0].equals("verify")) return runVerify(arguments, gson);
            if (arguments[0].equals("apply")) return runApply(arguments, gson);
            if (arguments[0].equals("restore")) return runRestore(arguments, gson);
            var parsed = ConfigOptions.parse(arguments);
            if (parsed.scalars().containsKey("--compare-native-vm")) {
                var result = NativeCoverageComparison.analyze(parsed, method -> System.out.println(gson.toJson(method)));
                System.out.println(gson.toJson(result));
                return 0;
            }
            try (var scope = new Subprocesses.BuildScope(parsed.scalars().get("--native-key-password-env"));
                 var config = ProtectionOptions.resolve(parsed)) {
                if (parsed.scalars().containsKey("--output-directory")) {
                    var archiveSet = TargetArchives.buildSet(config.output(),
                        combined -> runProtection(config.withOutput(combined), gson, decision -> {}));
                    System.out.println(gson.toJson(Map.of("status", "packaged", "combined", archiveSet.combined().toString(),
                        "targets", targetPaths(archiveSet.targets()), "generatedMethods", archiveSet.generatedMethods())));
                    System.err.println("Generated methods: " + archiveSet.generatedMethods());
                    return 0;
                }
                int count = runProtection(config, gson, decision -> {});
                System.err.println((config.analyze() ? "Eligible" : "Generated") + " methods: " + count);
                return 0;
            }
        } catch (IllegalArgumentException e) {
            System.err.println(e.getMessage());
            return 2;
        } catch (IOException e) {
            System.err.println(e.getMessage());
            return 1;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            System.err.println(arguments[0].equals("launch-verified") ? "Verified launch interrupted" : "Native compilation interrupted");
            return 1;
        }
    }

    private static int runAttestation(String[] arguments, Gson gson) throws IOException {
        boolean sign = arguments[0].equals("attest");
        String sidecar = sign ? "--output" : "--attestation";
        String key = sign ? "--private-key" : "--public-key";
        var options = fileOptions(arguments, sign ? Set.of("--input", sidecar, key)
            : Set.of("--input", sidecar, key, "--expected-sha256"));
        Path jar = ConfigOptions.path(options, "--input");
        var result = sign ? ArtifactAttestation.sign(jar, ConfigOptions.path(options, sidecar), ConfigOptions.path(options, key))
            : ArtifactAttestation.verify(jar, ConfigOptions.path(options, sidecar), ConfigOptions.path(options, key),
                expectedHash(options));
        System.out.println(gson.toJson(Map.of("status", sign ? "attested" : "attestation-verified", "artifact", result)));
        return 0;
    }

    private static int runVerifiedLaunch(String[] arguments) throws IOException, InterruptedException {
        int separator = 1;
        while (separator < arguments.length && !arguments[separator].equals("--")) separator++;
        var attestations = new ArrayList<Path>();
        var publicKeys = new ArrayList<Path>();
        var allowed = Set.of("--input", "--manifest", "--expected-sha256", "--integrity-interval-seconds",
            "--signature-threshold", "--minimum-sequence", "--jar-publisher-sha256", "--integrity-report",
            "--kernel-integrity-tool", "--snapshot-directory", "--release-state-directory");
        var remaining = new ArrayList<>(List.of(arguments[0]));
        for (int i = 1; i < separator; i += 2) {
            String option = arguments[i];
            boolean repeatable = option.equals("--attestation") || option.equals("--public-key");
            if (!repeatable && !allowed.contains(option)) throw ConfigOptions.invalidOption(i, option, allowed);
            if (i + 1 == separator) throw new IllegalArgumentException("Missing value for " + option);
            String value = arguments[i + 1];
            switch (option) {
                case "--attestation" -> attestations.add(Path.of(value));
                case "--public-key" -> publicKeys.add(Path.of(value));
                default -> remaining.addAll(List.of(option, value));
            }
        }
        var options = fileOptions(remaining.toArray(String[]::new), allowed);
        if (attestations.isEmpty() || publicKeys.isEmpty())
            throw new IllegalArgumentException("Required options --attestation and --public-key");
        int threshold = 1;
        if (options.containsKey("--signature-threshold")) {
            String value = options.get("--signature-threshold");
            if (!value.matches("[1-9][0-9]?")) throw new IllegalArgumentException("Invalid --signature-threshold");
            threshold = Integer.parseInt(value);
        } else if (publicKeys.size() > 1) {
            throw new IllegalArgumentException("Multiple trusted keys require an explicit --signature-threshold");
        }
        Path inventory = optionalPath(options, "--manifest");
        String minimum = options.get("--minimum-sequence");
        if (minimum != null && inventory == null) throw new IllegalArgumentException("--minimum-sequence requires --manifest");
        Path state = optionalPath(options, "--release-state-directory");
        if (state != null && inventory == null) throw new IllegalArgumentException("--release-state-directory requires --manifest");
        String report = options.getOrDefault("--integrity-report", "text");
        if (!report.equals("text") && !report.equals("json"))
            throw new IllegalArgumentException("--integrity-report requires text or json");
        var policy = new VerifiedLaunch.Policy(new ArtifactAttestation.Trust(attestations, publicKeys, threshold),
            inventory, expectedHash(options), minimum == null ? null : ReleaseManifest.sequence(minimum), state,
            sha256Option(options, "--jar-publisher-sha256"), optionalPath(options, "--snapshot-directory"),
            optionalPath(options, "--kernel-integrity-tool"),
            integrityInterval(options.getOrDefault("--integrity-interval-seconds", "30")), report.equals("json"));
        var appArguments = Arrays.asList(arguments).subList(Math.min(separator + 1, arguments.length), arguments.length);
        return VerifiedLaunch.run(ConfigOptions.path(options, "--input"), policy, appArguments);
    }

    private static Path optionalPath(Map<String, String> options, String option) {
        return options.containsKey(option) ? ConfigOptions.path(options, option) : null;
    }

    private static Map<String, String> targetPaths(Map<String, Path> outputs) {
        var paths = new java.util.TreeMap<String, String>();
        outputs.forEach((target, path) -> paths.put(target, path.toString()));
        return paths;
    }

    private static int runNativeRepack(String[] arguments, Gson gson) throws IOException {
        var libraries = new java.util.EnumMap<NativeTarget, Path>(NativeTarget.class);
        var allowed = Set.of("--input", "--output", "--library");
        var remaining = new ArrayList<>(List.of(arguments[0]));
        for (int index = 1; index < arguments.length; index += 2) {
            String option = arguments[index];
            if (!allowed.contains(option)) throw ConfigOptions.invalidOption(index, option, allowed);
            if (index + 1 == arguments.length) throw ConfigOptions.missingValue(index, option, allowed);
            String value = arguments[index + 1];
            if (!option.equals("--library")) {
                remaining.addAll(List.of(option, value));
                continue;
            }
            int equals = value.indexOf('=');
            if (equals <= 0 || equals + 1 == value.length()) throw new IllegalArgumentException("Expected --library TARGET=PATH");
            var target = NativeTarget.parse(value.substring(0, equals));
            if (libraries.putIfAbsent(target, Path.of(value.substring(equals + 1))) != null)
                throw new IllegalArgumentException("Duplicate replacement target " + target.key);
        }
        if (libraries.isEmpty()) throw new IllegalArgumentException("At least one --library is required");
        var options = fileOptions(remaining.toArray(String[]::new), Set.of("--input", "--output"));
        Path output = TargetArchives.repack(ConfigOptions.path(options, "--input"), ConfigOptions.path(options, "--output"), libraries);
        System.out.println(gson.toJson(Map.of("status", "native-libraries-repacked", "output", output.toString(),
            "targets", libraries.keySet().stream().map(target -> target.key).toList())));
        return 0;
    }

    private static int integrityInterval(String value) {
        if (value.matches("[0-9]{1,4}")) {
            int seconds = Integer.parseInt(value);
            if (seconds >= 1 && seconds <= 3600) return seconds;
        }
        throw new IllegalArgumentException("--integrity-interval-seconds requires an integer from 1 to 3600");
    }

    private static String expectedHash(Map<String, String> options) {
        return sha256Option(options, "--expected-sha256");
    }

    private static String sha256Option(Map<String, String> options, String option) {
        String hash = options.get(option);
        if (hash != null && !hash.matches("[0-9a-f]{64}"))
            throw new IllegalArgumentException(option + " requires 64 lowercase hexadecimal digits");
        return hash;
    }

    private static int runReleaseManifest(String[] arguments, Gson gson) throws IOException {
        boolean verify = arguments[0].equals("verify-release-manifest");
        var allowed = Set.of("--artifact", verify ? "--manifest" : "--sequence");
        var artifacts = new ArrayList<Path>();
        Path manifest = null;
        Long sequence = null;
        for (int index = 1; index < arguments.length; index += 2) {
            String option = arguments[index];
            if (index + 1 == arguments.length) throw ConfigOptions.missingValue(index, option, allowed);
            String value = arguments[index + 1];
            if (option.equals("--artifact")) artifacts.add(Path.of(value).toAbsolutePath().normalize());
            else if (verify && option.equals("--manifest") && manifest == null)
                manifest = Path.of(value).toAbsolutePath().normalize();
            else if (!verify && option.equals("--sequence") && sequence == null) sequence = ReleaseManifest.sequence(value);
            else if (allowed.contains(option)) throw new IllegalArgumentException("Repeated option " + option);
            else throw ConfigOptions.invalidOption(index, option, allowed);
        }
        if (verify) {
            if (manifest == null) throw new IllegalArgumentException("Required option --manifest");
            ReleaseManifest.verify(manifest, artifacts);
            System.out.println(gson.toJson(Map.of("status", "release-verified", "artifacts", artifacts.size())));
        } else {
            System.out.write(ReleaseManifest.create(artifacts, sequence).getBytes(StandardCharsets.UTF_8));
        }
        return System.out.checkError() ? 1 : 0;
    }

    private static int runClassMapPlan(String[] arguments) throws IOException {
        var allowed = Set.of("--include", "--input", "--seed", "--style", "--application-profile");
        var options = new HashMap<String, String>();
        var includes = new ArrayList<Pattern>();
        boolean relocatePackages = false;
        for (int index = 1; index < arguments.length; index++) {
            String option = arguments[index];
            if (option.equals("--relocate-packages")) {
                if (relocatePackages) throw new IllegalArgumentException("Repeated option " + option);
                relocatePackages = true;
                continue;
            }
            if (index + 1 == arguments.length) throw ConfigOptions.missingValue(index, option, allowed);
            String value = arguments[++index];
            switch (option) {
                case "--include" -> includes.add(ConfigOptions.glob(value));
                case "--input", "--seed", "--style", "--application-profile" -> {
                    if (options.putIfAbsent(option, value) != null)
                        throw new IllegalArgumentException("Repeated option " + option);
                }
                default -> throw ConfigOptions.invalidOption(index - 1, option, allowed);
            }
        }
        Long seed = ConfigOptions.unsignedOption(options, "--seed");
        if (seed == null) throw new IllegalArgumentException("Required option --seed");
        String style = options.get("--style");
        if (style != null && !style.equals("absurd"))
            throw new IllegalArgumentException("--style must be absurd");
        var entries = Archive.read(ConfigOptions.path(options, "--input"));
        var profile = ApplicationProfile.parse(options.get("--application-profile"));
        var aliases = relocatePackages
            ? ClassAliasPlan.planRelocation(entries, includes, seed, style != null, profile)
            : ClassAliasPlan.plan(entries, includes, seed, style != null, profile);
        var mapping = new StringBuilder();
        aliases.forEach((owner, alias) -> mapping.append(owner).append('=').append(alias).append('\n'));
        System.out.write(mapping.toString().getBytes(StandardCharsets.UTF_8));
        return System.out.checkError() ? 1 : 0;
    }

    private static int runJvmArchive(String[] arguments, Gson gson) throws IOException {
        var parsed = ConfigOptions.parse(arguments);
        boolean verify = parsed.command() == ConfigOptions.Command.VERIFY_JVM;
        String destination = verify ? "--staged" : "--output";
        var options = parsed.scalars();
        Path input = ConfigOptions.path(options, "--input");
        Path output = ConfigOptions.path(options, destination);
        var aliases = options.containsKey("--class-map") ? ClassPaths.read(ConfigOptions.path(options, "--class-map"))
            : Map.<String, String>of();
        var transforms = ProtectionOptions.jvmTransforms(options, aliases);
        var profile = ApplicationProfile.parse(options.get("--application-profile"));
        if (!transforms.enabled() && aliases.isEmpty() && transforms.watermark() == null)
            throw new IllegalArgumentException("Select a JVM transformation, --class-map, or --watermark");
        if (!verify && (transforms.enabled() || !aliases.isEmpty())) warnJvmCompatibility();
        var result = verify ? JvmArchive.verify(input, output, aliases, transforms, profile)
            : JvmArchive.protect(input, output, aliases, transforms, profile);
        String status = verify ? result.verified() ? "verified" : "verification-failed" : "protected";
        System.out.println(gson.toJson(Map.of("status", status, "transformations", result.transformations(),
            "classAliases", aliases.size(), "watermarkRequested", transforms.watermark() != null,
            "differences", result.differences())));
        return result.verified() ? 0 : 1;
    }

    private static Map<String, String> fileOptions(String[] arguments, Set<String> allowed) {
        return fileOptions(arguments, allowed, Set.of());
    }

    private static Map<String, String> fileOptions(String[] arguments, Set<String> allowed, Set<String> flags) {
        var options = new HashMap<String, String>();
        for (int i = 1; i < arguments.length; i++) {
            String key = arguments[i];
            if (flags.contains(key)) {
                if (options.putIfAbsent(key, "true") != null)
                    throw new IllegalArgumentException("Repeated option " + key);
            } else {
                if (!allowed.contains(key)) throw ConfigOptions.invalidOption(i, key, allowed);
                if (++i == arguments.length || options.putIfAbsent(key, arguments[i]) != null)
                    throw new IllegalArgumentException("Expected one value for " + key);
            }
        }
        return options;
    }

    private static int runStripMetadata(String[] arguments) throws IOException {
        var options = ConfigOptions.parse(arguments).scalars();
        var profile = ApplicationProfile.parse(options.get("--application-profile"));
        boolean strictPaths = options.containsKey("--strict-paths");
        if (!strictPaths && options.containsKey("--path-rules"))
            throw new IllegalArgumentException("--path-rules requires --strict-paths");
        Path input = ConfigOptions.path(options, "--input");
        Path output = ConfigOptions.path(options, "--output");
        if (input.equals(output) || Files.exists(output) && Files.isSameFile(input, output))
            throw new IOException("Input and output must be different files");
        var source = Archive.readWithLayout(input);
        var files = source.entries();
        if (files.containsKey("META-INF/wocky-build.json") || files.containsKey("META-INF/wocky/runtime.jar"))
            throw new IOException("Strip metadata on the loader template and runtime before signing and wrapping");
        if (options.containsKey("--class-map"))
            files = ClassPaths.remap(files, ClassPaths.read(ConfigOptions.path(options, "--class-map")), profile);
        var cleaned = DebugMetadata.strip(files, strictPaths, name -> true, profile.nativeKeeps(files));
        if (options.containsKey("--path-rules")) {
            Path rules = ConfigOptions.path(options, "--path-rules");
            if (rules.equals(output) || Files.exists(output) && Files.isSameFile(rules, output))
                throw new IOException("Path rules and output must be different files");
            var audit = ReleaseAudit.scan(cleaned, rules, true, true);
            if (!audit.findings().isEmpty()) {
                var first = audit.findings().getFirst();
                throw new IOException("Strict path cleanup matched rule line " + first.ruleLine() + " in " + first.entry());
            }
            if (!audit.unscannedTextEntries().isEmpty())
                throw new IOException("Strict path cleanup could not audit " + audit.unscannedTextEntries().getFirst());
        }
        Archive.write(cleaned, output, false, source.layout());
        return 0;
    }

    private record Coverage(Protector.Config config, Set<String> methods, Set<String> vmMethods) {}

    private static final class SelectionSummary {
        int inputMethods;
        int generatedMethods;
        final Map<String, Integer> excludedReasons = new java.util.TreeMap<>();
        final Map<String, Integer> unsupportedReasons = new java.util.TreeMap<>();

        void record(Protector.Decision decision) {
            switch (decision.result()) {
                case "eligible", "selected" -> {
                    if ("generated".equals(decision.origin())) generatedMethods++;
                    else inputMethods++;
                }
                case "excluded" -> excludedReasons.merge(decision.reason(), 1, Integer::sum);
                case "retained", "rejected" -> unsupportedReasons.merge(decision.reason(), 1, Integer::sum);
                default -> { }  // Secondary diagnostics are not selection outcomes.
            }
        }
    }

    private static int runHarden(String[] arguments, Gson gson) throws IOException, InterruptedException {
        var parsed = ConfigOptions.parse(arguments);
        var options = parsed.scalars();
        if (options.containsKey("--emit-c"))
            throw new IllegalArgumentException("harden requires a staged JAR output and cannot use --emit-c");
        if (options.containsKey("--confirm-overwrite"))
            throw new IllegalArgumentException("--confirm-overwrite requires apply");
        boolean dryRun = options.containsKey("--dry-run");
        var config = ProtectionOptions.resolve(parsed);
        var selection = new SelectionSummary();
        if (dryRun) {
            int count = runProtection(config, gson, selection::record);
            System.err.println("Eligible methods: " + count);
            System.out.println(gson.toJson(Map.of("status", "dry-run-complete",
                "eligibleMethods", count, "methodSelection", selection, "writesOutput", false,
                "nextSteps", "Run harden without --dry-run to create and verify a staged JAR.")));
            return 0;
        }
        Path candidate = Files.createTempFile(config.output().getParent(), ".native-obfuscator-stage-", ".jar");
        Workflow.VerificationReport report;
        int count;
        try {
            var expected = new java.util.TreeSet<String>();
            var vmMethods = new java.util.HashSet<String>();
            count = runProtection(config.withOutput(candidate), gson, decision -> {
                selection.record(decision);
                if (decision.result().equals("selected")) expected.add(decision.method());
                if (decision.result().equals("native-vm-selected")) vmMethods.add(decision.method());
            });
            report = Workflow.verify(config.input(), candidate, expected, targetKeys(config.targets()),
                config.paddingCount(), config.paddingSeed(), config.markers(), config.markerSeed(), config.analysis(),
                config.clang(), config.hierarchyJars(), config.classPaths(), config.jvmTransforms(), config.nativeBundle(),
                config.nativeStringSeed(), config.customDynamic(), config.vmPolicy(), config.outlineConstructors(),
                config.intrinsicPolicy(), vmMethods, config.pinDefaultSerialUid(), config.applicationProfile(),
                config.minecraftKeepEntrypoints());
            if (report.structurallyValid()) Workflow.publishStage(candidate, config.output(), report);
        } finally {
            Files.deleteIfExists(candidate);
        }
        System.out.println(gson.toJson(Map.of("status", report.structurallyValid() ? "staged" : "verification-failed",
            "generatedMethods", count, "methodSelection", selection, "verification", report,
            "nextSteps", report.structurallyValid()
                ? "Run verify, then apply the staged JAR to a release path."
                : "Inspect the verification errors and keep the source JAR unchanged.")));
        System.err.println((report.structurallyValid() ? "Staged and verified" : "Structural verification failed")
            + " methods: " + count);
        return report.structurallyValid() ? 0 : 1;
    }

    private static int runVerify(String[] arguments, Gson gson) throws IOException, InterruptedException {
        var parsed = ConfigOptions.parse(arguments);
        var options = parsed.scalars();
        String staged = required(options, "--staged");
        Coverage coverage = analyzeCoverage(parsed, gson);
        var report = verifyCoverage(coverage, Path.of(staged), options.get("--clang"));
        System.out.println(gson.toJson(Map.of("status", report.structurallyValid() ? "verified" : "verification-failed",
            "verification", report,
            "nextSteps", report.structurallyValid()
                ? "The JAR is structurally valid. Runtime equivalence still requires running your own application checks."
                : "Fix the reported structural issues before applying this JAR.")));
        return report.structurallyValid() ? 0 : 1;
    }

    private static int runApply(String[] arguments, Gson gson) throws IOException, InterruptedException {
        var parsed = ConfigOptions.parse(arguments);
        var options = parsed.scalars();
        Path staged = Path.of(required(options, "--staged"));
        Path release = Path.of(required(options, "--output"));
        var attestation = verifyPromotionAttestation(options, staged, release);
        Coverage coverage = analyzeCoverage(parsed, gson);
        var verification = verifyCoverage(coverage, staged, options.get("--clang"));
        if (!verification.structurallyValid()) {
            System.out.println(gson.toJson(Map.of("status", "verification-failed", "verification", verification,
                "nextSteps", "Fix the reported structural issues before applying this JAR.")));
            return 1;
        }
        String verifiedHash = verification.stagedSha256();
        if (attestation != null && !attestation.sha256().equals(verifiedHash))
            throw new IOException("Staged artifact changed between signature and structural verification");
        var result = Workflow.apply(staged, release, stateRoot(options),
            options.containsKey("--confirm-overwrite"), verifiedHash);
        var report = new HashMap<String, Object>(Map.of("status", result.status(), "promotion", result,
            "verification", verification,
            "nextSteps", result.status().equals("confirmation-required")
                ? "Review the release path and rerun with --confirm-overwrite."
                : "Use restore to roll back this promotion if needed."));
        if (attestation != null) report.put("attestation", attestation);
        System.out.println(gson.toJson(report));
        return result.status().equals("confirmation-required") ? 2 : 0;
    }

    private static ArtifactAttestation.Result verifyPromotionAttestation(Map<String, String> options,
                                                                         Path staged, Path release)
            throws IOException {
        boolean hasAttestation = options.containsKey("--attestation");
        if (hasAttestation != options.containsKey("--public-key"))
            throw new IllegalArgumentException("Apply requires --attestation and --public-key together");
        if (!hasAttestation) return null;
        Path sidecar = ConfigOptions.path(options, "--attestation");
        Path key = ConfigOptions.path(options, "--public-key");
        for (Path evidence : List.of(sidecar, key)) {
            if (release.toAbsolutePath().normalize().equals(evidence)
                || Files.exists(release) && Files.exists(evidence) && Files.isSameFile(release, evidence))
                throw new IOException("Release output must differ from the attestation and public key");
        }
        return ArtifactAttestation.verify(staged, sidecar, key);
    }

    private static int runRestore(String[] arguments, Gson gson) throws IOException {
        var options = ConfigOptions.parse(arguments).scalars();
        String release = required(options, "--output");
        var result = Workflow.restore(Path.of(release), stateRoot(options));
        System.out.println(gson.toJson(Map.of("status", result.status(), "promotion", result)));
        return 0;
    }

    private static Workflow.VerificationReport verifyCoverage(Coverage coverage, Path staged, String clang)
            throws IOException, InterruptedException {
        var config = coverage.config;
        return Workflow.verify(config.input(), staged, coverage.methods, verificationTargets(config),
            config.paddingCount(), config.paddingSeed(), config.markers(), config.markerSeed(), config.analysis(), clang,
            config.hierarchyJars(), config.classPaths(), config.jvmTransforms(), config.nativeBundle(),
            config.nativeStringSeed(), config.customDynamic(), config.vmPolicy(), config.outlineConstructors(),
            config.intrinsicPolicy(), coverage.vmMethods(), config.pinDefaultSerialUid(), config.applicationProfile(),
            config.minecraftKeepEntrypoints());
    }

    private static int runProtection(Protector.Config config, Gson gson, Consumer<Protector.Decision> collect)
            throws IOException, InterruptedException {
        if (!config.analyze() && !config.emitC() && (config.jvmTransforms().enabled() || !config.classPaths().isEmpty()))
            warnJvmCompatibility();
        return Protector.run(config, decision -> {
            collect.accept(decision);
            System.out.println(gson.toJson(decision));
        }, analysis -> System.out.println(gson.toJson(analysis)), llvm -> System.out.println(gson.toJson(llvm)));
    }

    private static void warnJvmCompatibility() {
        System.err.println("Warning: JVM protection can affect reflection and custom loader hooks. "
            + "Keep dynamically accessed classes and test the protected JAR on its target loader before release.");
    }

    private static Coverage analyzeCoverage(ConfigOptions.Parsed parsed, Gson gson)
            throws IOException, InterruptedException {
        Protector.Config config = ProtectionOptions.resolve(parsed.coverage());
        var eligible = new java.util.TreeSet<String>();
        var vmMethods = new java.util.HashSet<String>();
        runProtection(config, gson, decision -> {
            if (decision.result().equals("eligible")) eligible.add(decision.method());
            if (decision.result().equals("native-vm-eligible")) vmMethods.add(decision.method());
        });
        return new Coverage(config, Set.copyOf(eligible), Set.copyOf(vmMethods));
    }

    private static String required(Map<String, String> options, String key) {
        String value = options.get(key);
        if (value == null) throw new IllegalArgumentException("Required option " + key);
        return value;
    }

    private static Path stateRoot(Map<String, String> options) {
        return options.containsKey("--state-dir") ? Path.of(options.get("--state-dir"))
            : Path.of(System.getProperty("user.home"), ".native-obfuscator", "state");
    }

    private static Set<String> targetKeys(List<NativeTarget> targets) {
        var keys = new java.util.TreeSet<String>();
        targets.forEach(target -> keys.add(target.key));
        return Set.copyOf(keys);
    }

    private static Set<String> verificationTargets(Protector.Config config) {
        Set<String> targets = targetKeys(config.targets());
        return targets.isEmpty() ? Set.of(NativeTarget.host().key) : targets;
    }
}
