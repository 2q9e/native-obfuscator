package dev.nativeobfuscator;

import dev.nativeobfuscator.translate.CustomIntrinsics;
import java.io.BufferedReader;
import java.io.Console;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** Validates option combinations and resolves the settings used by a protection build. */
final class ProtectionOptions {
    private ProtectionOptions() {}

    static Protector.Config resolve(ConfigOptions.Parsed parsed) throws IOException {
        return resolve(parsed, false);
    }

    static Protector.Config resolve(ConfigOptions.Parsed parsed, boolean retainUnsupported) throws IOException {
        if (!parsed.command().build()) throw new IllegalArgumentException("Expected analyze or protect");
        boolean analyze = parsed.command() == ConfigOptions.Command.ANALYZE;
        var options = parsed.scalars();
        var applicationProfile = ApplicationProfile.parse(options.get("--application-profile"));
        boolean dryRun = parsed.command() == ConfigOptions.Command.HARDEN && options.containsKey("--dry-run");
        boolean emitC = options.containsKey("--emit-c");
        boolean reportNativeSizes = options.containsKey("--report-native-sizes");
        var includes = new ArrayList<Pattern>();
        var excludes = new ArrayList<Pattern>();
        var llvmIncludes = new ArrayList<Pattern>();
        var llvmExcludes = new ArrayList<Pattern>();
        var vmIncludes = new ArrayList<Pattern>();
        var vmExcludes = new ArrayList<Pattern>();
        var vmBackends = new ArrayList<VmRouting.BackendRule>();
        var targetOptimization = new EnumMap<NativeTarget, String>(NativeTarget.class);
        var hierarchyJars = new ArrayList<Path>();
        var targets = new LinkedHashSet<NativeTarget>();
        for (var option : parsed.values()) {
            String value = option.value();
            switch (option.flag()) {
                case "--include" -> includes.add(ConfigOptions.glob(value));
                case "--exclude" -> excludes.add(ConfigOptions.glob(value));
                case "--include-regex" -> includes.add(Pattern.compile(value));
                case "--exclude-regex" -> excludes.add(Pattern.compile(value));
                case "--llvm-include" -> llvmIncludes.add(ConfigOptions.glob(value));
                case "--llvm-exclude" -> llvmExcludes.add(ConfigOptions.glob(value));
                case "--native-vm-include" -> vmIncludes.add(ConfigOptions.glob(value));
                case "--native-vm-exclude" -> vmExcludes.add(ConfigOptions.glob(value));
                case "--native-vm-backend" -> vmBackends.add(VmRouting.BackendRule.parse(value));
                case "--native-target-optimization" -> {
                    String[] setting = value.split("=", -1);
                    if (setting.length != 2)
                        throw new IllegalArgumentException("Expected --native-target-optimization TARGET=MODE");
                    NativeTarget target = requestedTarget(setting[0]);
                    String flag = optimizationFlag(setting[1], "--native-target-optimization");
                    if (targetOptimization.putIfAbsent(target, flag) != null)
                        throw new IllegalArgumentException("Repeated --native-target-optimization for " + target.key);
                }
                case "--hierarchy-jar" -> hierarchyJars.add(Path.of(value));
                case "--target" -> {
                    if (value.equals("all")) targets.addAll(List.of(NativeTarget.values()));
                    else targets.add(requestedTarget(value));
                }
                default -> {}
            }
        }
        var selection = MethodSelection.parse(options.get("--include-annotation"), options.get("--exclude-annotation"),
            options.getOrDefault("--annotation-match", "full"), "--annotation-match");
        JnicSelection jnic = null;
        if (options.containsKey("--jnic-selection")) {
            if (!includes.isEmpty() || selection.includeAnnotation() != null)
                throw new IllegalArgumentException("--jnic-selection replaces --include, --include-regex and --include-annotation");
            jnic = JnicSelection.load(ConfigOptions.path(options, "--jnic-selection"));
        } else if (includes.isEmpty() && selection.includeAnnotation() == null) {
            throw new IllegalArgumentException("Select methods with --include, --include-regex, --include-annotation or --jnic-selection");
        }
        Path input = ConfigOptions.path(options, "--input");
        boolean outputDirectory = options.containsKey("--output-directory");
        if (outputDirectory && (emitC || options.containsKey("--output")))
            throw new IllegalArgumentException("--output-directory cannot be combined with --output or --emit-c");
        Path output = analyze || dryRun && !options.containsKey("--output") ? null
            : ConfigOptions.path(options, outputDirectory ? "--output-directory" : "--output");
        if (analyze && (options.containsKey("--output") || emitC))
            throw new IllegalArgumentException("Output options require protect");
        if (output != null && (input.equals(output) || (Files.exists(output) && Files.isSameFile(input, output))))
            throw new IllegalArgumentException("Input and output must be distinct files");
        if (output != null) ConfigOptions.rejectConfigOverwrite(output, parsed.configs());
        // Minecraft mods always carry methods the VM cannot take whole (modern invokedynamic string
        // concatenation, some lambda metafactory shapes), and those must stay as bytecode rather than
        // fail the build -- so the Minecraft profile retains unsupported methods by default. An explicit
        // --unsupported still wins, and the plain Java profile keeps the strict "fail" default.
        String unsupportedDefault = applicationProfile == ApplicationProfile.MINECRAFT ? "retain" : "fail";
        boolean skip = switch (options.getOrDefault("--unsupported", unsupportedDefault)) {
            case "fail" -> false;
            case "retain" -> true;
            default -> throw new IllegalArgumentException("Expected --unsupported fail or retain");
        };
        AnalysisConfig analysis = AnalysisConfig.resolve(options.get("--analysis-resistance"),
            options.get("--analysis-seed"), options.get("--analysis-resource-budget"), options.get("--analysis-entry-budget"),
            options.get("--analysis-helper-methods"), options.get("--analysis-helpers-per-method"),
            options.get("--analysis-decoy-methods"), options.get("--analysis-llvm-sites"));
        var llvmScope = new LlvmScope(llvmIncludes, llvmExcludes);
        var llvm = resolveLlvm(options, llvmScope, analysis, analyze, emitC);
        if (targets.isEmpty() && !analyze && !emitC) targets.add(NativeTarget.host());
        int markers = Integer.parseInt(options.getOrDefault("--markers", "0"));
        long markerSeed = Long.parseUnsignedLong(options.getOrDefault("--marker-seed", "0"));
        if (markers < 0 || markers > 1000)
            throw new IllegalArgumentException("--markers must be between 0 and 1000");
        if ((markers > 0 && emitC) || (markers == 0 && options.containsKey("--marker-seed")))
            throw new IllegalArgumentException("Markers require JAR output or analyze and a positive --markers count");
        int minInstructions = Integer.parseInt(options.getOrDefault("--min-instructions", "0"));
        if (minInstructions < 0) throw new IllegalArgumentException("--min-instructions must be non-negative");
        Integer bridgeLimit = null;
        if (options.containsKey("--max-jvm-bridge-instructions")) {
            bridgeLimit = Integer.parseInt(options.get("--max-jvm-bridge-instructions"));
            if (bridgeLimit < 0) throw new IllegalArgumentException("--max-jvm-bridge-instructions must be non-negative");
        }
        if (reportNativeSizes && (analyze || emitC || targets.stream().noneMatch(t -> t.key.endsWith("-linux"))))
            throw new IllegalArgumentException("--report-native-sizes requires at least one Linux JAR target");
        var limits = nativeLimits(options, analyze || emitC);
        int paddingCount = parsePadding(options, !emitC, !analyze && !dryRun);
        long paddingSeed;
        try { paddingSeed = Long.parseLong(options.getOrDefault("--padding-seed", "0")); }
        catch (NumberFormatException invalid) { throw new IllegalArgumentException("--padding-seed must be a signed 64-bit integer"); }
        var classPaths = options.containsKey("--class-map") ? ClassPaths.read(ConfigOptions.path(options, "--class-map"))
            : Map.<String, String>of();
        var jvmTransforms = jvmTransforms(options, classPaths);
        if (emitC && (jvmTransforms.enabled() || jvmTransforms.watermark() != null))
            throw new IllegalArgumentException("JVM transformations and watermarks require JAR output");
        List<NativeTarget> orderedTargets = analysis.enabled() ? targets.stream().sorted().toList() : List.copyOf(targets);
        String jobSetting = options.getOrDefault("--native-jobs", "1");
        int jobs = jobSetting.equals("auto")
            ? Math.min(Runtime.getRuntime().availableProcessors(), NativeTarget.values().length)
            : positiveInteger(jobSetting, "--native-jobs");
        if (jobs > NativeTarget.values().length)
            throw new IllegalArgumentException("--native-jobs cannot exceed the number of supported targets");
        String optimization = optimizationFlag(options.getOrDefault("--native-optimization", "speed"), "--native-optimization");
        boolean bundle = switch (options.getOrDefault("--native-layout", "separate")) {
            case "separate" -> false;
            case "bundle" -> true;
            default -> throw new IllegalArgumentException("Expected --native-layout separate or bundle");
        };
        String zig = options.get("--zig");
        boolean managedZig = options.containsKey("--managed-zig");
        if (zig != null && managedZig) throw new IllegalArgumentException("Choose --zig or --managed-zig");
        if (emitC && (bundle || options.containsKey("--native-jobs") || options.containsKey("--native-optimization")
                || !targetOptimization.isEmpty()))
            throw new IllegalArgumentException("Native build options require JAR output");
        Long flowSeed = ConfigOptions.unsignedOption(options, "--native-flow-seed");
        Long antiDebugSeed = ConfigOptions.unsignedOption(options, "--native-anti-debug-seed");
        Long antiVmSeed = ConfigOptions.unsignedOption(options, "--native-anti-vm-seed");
        if (antiVmSeed != null && antiDebugSeed == null)
            throw new IllegalArgumentException("--native-anti-vm-seed requires --native-anti-debug-seed");
        if (antiVmSeed != null && applicationProfile == ApplicationProfile.MINECRAFT) {
            // Anti-VM aborts a protected method when it detects a virtual machine. Minecraft servers
            // routinely run on VPS/virtualized hosts and many players run the game inside a VM, so for a
            // publicly distributed mod anti-VM refuses to run for legitimate users. Warn loudly rather
            // than silently ship a mod that dies on those machines; the feature itself is unchanged.
            System.err.println("========================================================================");
            System.err.println("WARNING: anti-VM is enabled for a Minecraft mod.");
            System.err.println("  A protected method aborts when it detects a virtual machine. Minecraft");
            System.err.println("  servers almost always run on VPS/virtualized hosts, and some players run");
            System.err.println("  the game inside a VM, so anti-VM will refuse to run for legitimate users");
            System.err.println("  of a publicly distributed mod. Drop --native-anti-vm-seed unless every");
            System.err.println("  target machine is known to be bare metal. Anti-debug and anti-dump are");
            System.err.println("  safe to keep, but test the mod on its target launcher before release.");
            System.err.println("========================================================================");
        }
        Long antiDumpSeed = ConfigOptions.unsignedOption(options, "--native-anti-dump-seed");
        if (antiDumpSeed != null && antiDebugSeed == null)
            throw new IllegalArgumentException("--native-anti-dump-seed requires --native-anti-debug-seed");
        Long stringSeed = ConfigOptions.unsignedOption(options, "--native-string-seed");
        Long payloadSeed = ConfigOptions.unsignedOption(options, "--native-payload-seed");
        String keyPassword = resolveKeyPassword(options);
        // P5 and the documented staging limitation: the staged verifier and the per-target archive reader
        // validate the plaintext native image and cannot reproduce an out-of-artifact key, so an encrypted
        // payload (ciphertext plus a MAC and bootstrap resources they do not recognize) or a passphrase-bound
        // loader would make them report a spurious mismatch. Refuse these early, before anything is written.
        if (parsed.command() == ConfigOptions.Command.HARDEN && (payloadSeed != null || keyPassword != null))
            throw new IllegalArgumentException("harden stages and re-verifies the build, but it cannot reproduce "
                + "an out-of-artifact key: --native-payload-seed or a build key would make verification report a "
                + "spurious mismatch. Build these with protect, then attest and verify the artifact separately.");
        if (outputDirectory && payloadSeed != null)
            throw new IllegalArgumentException("--native-payload-seed cannot be combined with --output-directory: "
                + "the per-target archive reader validates the plaintext native image and does not recognize the "
                + "encrypted payload, its MAC and bootstrap resources. Use --output for an encrypted-payload build.");
        // P4: a supplied build key must have a component that consumes it. A real protect build always binds
        // the loader's own string constants to it, and the payload key consumes it when an encrypted payload is
        // produced. An analyze build ships the analysis loader (which does not bind the passphrase) and writes no
        // payload, and analyze/emit-c produce no shippable loader at all, so a key there would be accepted but
        // never used -- which must never be read as proof that it took effect.
        boolean keyConsumed = !analyze && !emitC && (!analysis.enabled() || payloadSeed != null);
        if (keyPassword != null && !keyConsumed)
            throw new IllegalArgumentException("A build key was supplied but nothing in this build consumes it: it "
                + "binds a protect loader's string keystream and the --native-payload-seed key, and this "
                + "configuration produces neither. Remove the key source or produce a payload-bound protect build.");
        // The payload (and string) key is bound to a run-time passphrase only when one is given.
        // Without it the key is derived purely from material shipped inside the JAR, so anyone with
        // the file can recompute it: that is obfuscation at rest, not a secret the shipper controls.
        // The build still proceeds with no extra input required, but prints a loud, unmissable
        // warning so a keyless "protected" build can never go out unnoticed. --insecure-no-passphrase
        // silences the warning for anyone who genuinely wants obfuscation-only and accepts the trade.
        boolean insecureNoPassphrase = options.containsKey("--insecure-no-passphrase");
        if (keyPassword == null && (payloadSeed != null || stringSeed != null) && !insecureNoPassphrase) {
            String which = payloadSeed != null ? "--native-payload-seed" : "--native-string-seed";
            System.err.println("========================================================================");
            System.err.println("WARNING: at-rest encryption has NO out-of-artifact key.");
            System.err.println("  " + which + " was set without --native-key-password. The key is");
            System.err.println("  derived entirely from material shipped inside the JAR, so anyone with");
            System.err.println("  the file can recompute it and decrypt the payload. This raises the bar");
            System.err.println("  to reverse-engineering, but it is obfuscation at rest, not a secret you");
            System.err.println("  control. For a real key, add --native-key-password <phrase> (supplied");
            System.err.println("  at run time via the NATIVE_OBFUSCATOR_KEY env var or -Dnativeobfuscator.key).");
            System.err.println("  Pass --insecure-no-passphrase to acknowledge this and silence the warning.");
            System.err.println("========================================================================");
        }
        Long vmSeed = ConfigOptions.unsignedOption(options, "--native-vm-seed");
        boolean vmLazyDecrypt = options.containsKey("--native-vm-lazy-decrypt");
        boolean rotateExplicitOn = options.containsKey("--native-vm-rotate-dispatch");
        boolean rotateExplicitOff = options.containsKey("--native-vm-no-rotate-dispatch");
        int vmRatio = percentage(options.getOrDefault("--native-vm-ratio", "100"), "--native-vm-ratio");
        String registerRatioOption = options.get("--native-vm-register-ratio");
        Integer vmRegisterRatio = registerRatioOption == null ? null
            : percentage(registerRatioOption, "--native-vm-register-ratio");
        int vmDualRatio = percentage(options.getOrDefault("--native-vm-dual-ratio", "0"), "--native-vm-dual-ratio");
        var vmAnnotations = MethodSelection.parse(options.get("--native-vm-include-annotation"),
            options.get("--native-vm-exclude-annotation"), options.getOrDefault("--native-vm-annotation-match", "full"),
            "--native-vm-annotation-match");
        var vmRouting = new VmRouting(new LlvmScope(vmIncludes, vmExcludes), vmAnnotations, vmBackends, vmDualRatio);
        if (vmSeed == null && (options.containsKey("--native-vm-mode") || options.containsKey("--native-vm-fallback")
                || options.containsKey("--native-vm-ratio") || vmRegisterRatio != null
                || options.containsKey("--native-vm-dual-ratio") || options.containsKey("--native-vm-annotation-match")
                || vmRouting.filtered() || vmRouting.hasBackendRouting()))
            throw new IllegalArgumentException("VM mode, fallback, ratio and filters require --native-vm-seed");
        if (vmSeed == null && vmLazyDecrypt)
            throw new IllegalArgumentException("--native-vm-lazy-decrypt requires --native-vm-seed");
        if (rotateExplicitOn && rotateExplicitOff)
            throw new IllegalArgumentException("--native-vm-rotate-dispatch and --native-vm-no-rotate-dispatch cannot be combined");
        if (vmSeed == null && (rotateExplicitOn || rotateExplicitOff))
            throw new IllegalArgumentException("--native-vm-rotate-dispatch requires --native-vm-seed");
        // Rotating, decoy-seeded dispatch is the default whenever the VM runs; the plain switch is
        // opt-in via --native-vm-no-rotate-dispatch (lower runtime overhead, more portable C).
        boolean vmRotateDispatch = vmSeed != null && !rotateExplicitOff;
        if (vmRegisterRatio != null && options.containsKey("--native-vm-mode"))
            throw new IllegalArgumentException("--native-vm-register-ratio cannot be combined with --native-vm-mode");
        var vmMode = VmRouting.parseMode(options.getOrDefault("--native-vm-mode", "stack"), "--native-vm-mode");
        boolean vmFallback = switch (options.getOrDefault("--native-vm-fallback", "policy")) {
            case "policy" -> false;
            case "native" -> true;
            default -> throw new IllegalArgumentException("Expected --native-vm-fallback policy or native");
        };
        if (vmSeed != null && analysis.enabled())
            throw new IllegalArgumentException("--native-vm-seed cannot be combined with analysis resistance");
        if (vmSeed != null && vmRatio == 100 && !vmRouting.filtered() && flowSeed != null)
            throw new IllegalArgumentException("--native-vm-seed cannot be combined with native flow without VM filters");
        boolean requireLlvmChange = options.containsKey("--require-llvm-change");
        if (requireLlvmChange && llvm.plugin == null)
            throw new IllegalArgumentException("--require-llvm-change needs an LLVM protection profile and toolchain");
        var intrinsics = options.containsKey("--native-intrinsics")
            ? CustomIntrinsics.load(ConfigOptions.path(options, "--native-intrinsics")) : CustomIntrinsics.EMPTY;
        if (zig == null && !analyze && !dryRun && !emitC) {
            zig = managedZig ? ZigToolchain.install(ConfigOptions.path(options, "--managed-zig"), null).toString()
                : NativeTarget.discoverZig(targets);
        }
        return new Protector.Config(input, output, List.copyOf(includes), List.copyOf(excludes), orderedTargets,
            zig, skip || retainUnsupported, analyze || dryRun, emitC, llvm.clang, llvm.opt,
            llvm.plugin, llvm.passes, llvm.maxGrowth, markers, markerSeed, paddingCount, paddingSeed,
            minInstructions, reportNativeSizes, analysis, hierarchyJars,
            classPaths,
            limits, llvmScope, jvmTransforms, selection, jnic, jobs, optimization, targetOptimization, bundle,
            flowSeed, stringSeed, bridgeLimit, vmSeed, requireLlvmChange, vmMode, vmFallback, vmRatio, vmRegisterRatio,
            vmLazyDecrypt, vmRotateDispatch,
            options.containsKey("--allow-custom-invokedynamic"), vmRouting,
            options.containsKey("--outline-constructors"), options.containsKey("--pin-default-serial-uid"), intrinsics,
            options.containsKey("--minecraft-keep-entrypoints"),
            applicationProfile, antiDebugSeed, antiVmSeed, antiDumpSeed, payloadSeed, keyPassword);
    }

    private static final int MAX_KEY_FILE_BYTES = 4096;

    // Resolve the build key passphrase from exactly one source (P1). The literal --native-key-password
    // keeps working, but it, like a persisted config field, exposes the secret in argv and saved settings;
    // the env/file/stdin channels keep it out of both. Exactly one source may be given (ambiguous input is
    // refused), and a requested source that yields nothing is an error rather than a silent downgrade.
    private static String resolveKeyPassword(Map<String, String> options) throws IOException {
        String literal = options.get("--native-key-password");
        String envName = options.get("--native-key-password-env");
        String file = options.get("--native-key-password-file");
        boolean stdin = options.containsKey("--native-key-password-stdin");
        int sources = (literal != null ? 1 : 0) + (envName != null ? 1 : 0) + (file != null ? 1 : 0) + (stdin ? 1 : 0);
        if (sources > 1)
            throw new IllegalArgumentException("Choose a single build key source: --native-key-password, "
                + "--native-key-password-env, --native-key-password-file or --native-key-password-stdin");
        if (sources == 0) return null;
        String phrase;
        if (literal != null) {
            phrase = literal;
        } else if (envName != null) {
            if (!envName.matches("[A-Za-z_][A-Za-z0-9_]*"))
                throw new IllegalArgumentException("--native-key-password-env must name an environment variable");
            phrase = System.getenv(envName);
            if (phrase == null)
                throw new IllegalArgumentException("The environment variable named by --native-key-password-env is not set");
        } else if (file != null) {
            phrase = readKeyLine(ConfigOptions.path(options, "--native-key-password-file"));
        } else {
            phrase = readKeyStdin();
        }
        if (phrase == null || phrase.isEmpty())
            throw new IllegalArgumentException("The build key source produced an empty passphrase");
        return phrase;
    }

    // First line of a key file (UTF-8, trailing CR/LF removed) with a small size cap; the owned buffer is
    // cleared after decoding so the raw bytes do not linger (compare P6).
    private static String readKeyLine(Path path) throws IOException {
        byte[] bytes;
        try (var input = Files.newInputStream(path)) {
            bytes = input.readNBytes(MAX_KEY_FILE_BYTES + 1);
        }
        try {
            if (bytes.length > MAX_KEY_FILE_BYTES)
                throw new IOException("--native-key-password-file exceeds " + MAX_KEY_FILE_BYTES + " bytes");
            String text = new String(bytes, StandardCharsets.UTF_8);
            int newline = text.indexOf('\n');
            if (newline >= 0) text = text.substring(0, newline);
            if (text.endsWith("\r")) text = text.substring(0, text.length() - 1);
            return text;
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    // First line from standard input; never closes System.in so a surrounding pipeline keeps working.
    private static String readKeyStdin() throws IOException {
        String line = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8)).readLine();
        if (line == null)
            throw new IOException("--native-key-password-stdin expected a passphrase on standard input");
        return line;
    }

    private record LlvmSettings(String clang, String opt, Path plugin, String passes, int maxGrowth) {}

    private static NativeTarget requestedTarget(String value) {
        return value.equals("host") ? NativeTarget.host() : NativeTarget.parse(value);
    }

    private static String optimizationFlag(String mode, String option) {
        return switch (mode) {
            case "speed" -> "-O2";
            case "size" -> "-Os";
            default -> throw new IllegalArgumentException("Expected speed or size for " + option);
        };
    }

    private static int percentage(String value, String option) {
        final int ratio;
        try {
            ratio = Integer.parseInt(value);
        } catch (NumberFormatException invalid) {
            throw new IllegalArgumentException(option + " must be an integer from 0 to 100");
        }
        if (ratio < 0 || ratio > 100)
            throw new IllegalArgumentException(option + " must be an integer from 0 to 100");
        return ratio;
    }

    private static LlvmSettings resolveLlvm(Map<String, String> options, LlvmScope llvmScope, AnalysisConfig analysis,
                                            boolean analyze, boolean emitC) {
        boolean llvm = options.containsKey("--clang") || options.containsKey("--llvm-opt")
            || options.containsKey("--llvm-plugin") || options.containsKey("--llvm-passes");
        String profile = options.getOrDefault("--profile", llvm ? "balanced" : "compatibility");
        int sites = switch (profile) {
            case "compatibility" -> 0;
            case "balanced" -> 4;
            case "aggressive" -> 12;
            case "maximum" -> 32;
            default -> throw new IllegalArgumentException("Unknown profile " + profile);
        };
        if (llvm && (analyze || emitC))
            throw new IllegalArgumentException("LLVM options require a protect build");
        if ((sites > 0 || llvm) && (!options.containsKey("--clang") || !options.containsKey("--llvm-opt")
            || !options.containsKey("--llvm-plugin")))
            throw new IllegalArgumentException("Specify --clang, --llvm-opt and --llvm-plugin together");
        if (llvm && sites == 0 && options.containsKey("--llvm-passes"))
            throw new IllegalArgumentException("Use a protection profile for an explicit LLVM pipeline");
        String seed = Long.toUnsignedString(Long.parseUnsignedLong(options.getOrDefault("--seed", "0")));
        int growth = options.containsKey("--max-growth") ? Integer.parseInt(options.get("--max-growth")) : -1;
        if (options.containsKey("--max-growth") && (growth < 0 || !llvm || sites == 0))
            throw new IllegalArgumentException("--max-growth needs a non-negative percentage and an LLVM protection profile");
        if (options.containsKey("--seed") && (!llvm || sites == 0 || options.containsKey("--llvm-passes")))
            throw new IllegalArgumentException("--seed applies to preset LLVM passes; configure explicit passes directly");
        String arithmetic = "native-encode<seed=" + seed + ";max=" + sites + ";prefix=method_>";
        int branches = switch (profile) {
            case "aggressive" -> 1;
            case "maximum" -> 3;
            default -> 0;
        };
        String preset = arithmetic;
        if (branches > 0) {
            int mixSites = profile.equals("maximum") ? 8 : 4;
            preset = "native-diversify<seed=" + seed + ";max=" + branches + ";prefix=method_>,"
                + "native-mix<seed=" + seed + ";max=" + mixSites + ";prefix=method_>," + arithmetic;
        }
        boolean customPasses = options.containsKey("--llvm-passes");
        if (llvmScope.enabled() && (!llvm || sites == 0 || customPasses))
            throw new IllegalArgumentException("--llvm-include and --llvm-exclude require a preset LLVM pipeline");
        if (!analyze && options.containsKey("--analysis-llvm-sites") && analysis.llvmSites() > 0
            && (!llvm || sites == 0 || customPasses))
            throw new IllegalArgumentException("--analysis-llvm-sites needs the preset LLVM pipeline and its toolchain");
        if (llvm && sites > 0 && !customPasses && analysis.llvmSites() > 0)
            preset = extendedAnalysisPasses(preset, analysis);
        if (profile.equals("maximum") && !customPasses)
            preset += ",native-select<seed=" + seed + ";max=2;prefix=method_>,"
                + "native-dispatch<seed=" + seed + ";max=16;prefix=method_>";
        String passes = options.getOrDefault("--llvm-passes", llvmScope.preset(preset));
        Path plugin = llvm && sites > 0 ? ConfigOptions.path(options, "--llvm-plugin") : null;
        if (plugin != null && !Files.isRegularFile(plugin))
            throw new IllegalArgumentException("--llvm-plugin must name an existing file: " + plugin);
        return new LlvmSettings(options.get("--clang"), options.get("--llvm-opt"), plugin,
            plugin == null ? null : passes, growth);
    }

    static JvmTransforms jvmTransforms(Map<String, String> options, Map<String, String> aliases)
            throws IOException {
        Long layout = ConfigOptions.unsignedOption(options, "--jvm-layout-seed");
        Long integers = ConfigOptions.unsignedOption(options, "--jvm-integer-seed");
        Long strings = ConfigOptions.unsignedOption(options, "--jvm-string-seed");
        Long privateMethods = ConfigOptions.unsignedOption(options, "--jvm-private-method-seed");
        Long privateFields = ConfigOptions.unsignedOption(options, "--jvm-private-field-seed");
        Long branches = ConfigOptions.unsignedOption(options, "--jvm-branch-seed");
        Long noiseSeed = ConfigOptions.unsignedOption(options, "--jvm-noise-seed");
        Long allSeed = ConfigOptions.unsignedOption(options, "--jvm-all-seed");
        if (allSeed != null && (noiseSeed != null || layout != null || integers != null || strings != null
                || privateMethods != null || privateFields != null || branches != null))
            throw new IllegalArgumentException("Choose --jvm-all-seed or other JVM seed options");
        if (noiseSeed != null && (layout != null || integers != null || strings != null))
            throw new IllegalArgumentException("Choose --jvm-noise-seed or individual JVM seeds");
        var keep = options.containsKey("--jvm-keep")
            ? JvmTransforms.mapKeep(JvmTransforms.readKeep(ConfigOptions.path(options, "--jvm-keep")), aliases)
            : Set.<String>of();
        String watermark = options.get("--watermark");
        Long metadataSeed = ConfigOptions.unsignedOption(options, "--metadata-decoy-seed");
        String resourceCount = options.get("--metadata-decoy-count");
        if (metadataSeed == null && resourceCount != null)
            throw new IllegalArgumentException("--metadata-decoy-count requires --metadata-decoy-seed");
        int decoyCount = metadataSeed == null ? 0 : resourceCount == null ? JvmTransforms.DEFAULT_METADATA_DECOYS
            : Integer.parseInt(resourceCount);
        if (allSeed != null)
            return new JvmTransforms(allSeed, allSeed, allSeed, allSeed, allSeed, allSeed, keep, watermark,
                metadataSeed, decoyCount);
        return noiseSeed == null
            ? new JvmTransforms(layout, integers, strings, privateMethods, privateFields, branches, keep, watermark,
                metadataSeed, decoyCount)
            : new JvmTransforms(noiseSeed, noiseSeed, noiseSeed, privateMethods, privateFields, branches, keep, watermark,
                metadataSeed, decoyCount);
    }

    private static NativeTarget.Limits nativeLimits(Map<String, String> options, boolean noNativeBuild) {
        String size = options.get("--max-native-bytes");
        String timeout = options.get("--native-timeout-seconds");
        String retries = options.get("--native-retries");
        if (noNativeBuild && (size != null || timeout != null || retries != null))
            throw new IllegalArgumentException("Native build limits require JAR output");
        if (retries != null && !retries.matches("[0-2]"))
            throw new IllegalArgumentException("--native-retries requires 0, 1, or 2");
        return new NativeTarget.Limits(size == null ? 0 : positiveInteger(size, "--max-native-bytes"),
            timeout == null ? NativeTarget.Limits.DEFAULT.timeoutSeconds()
                : positiveInteger(timeout, "--native-timeout-seconds"), retries == null ? 0 : Integer.parseInt(retries));
    }

    private static int positiveInteger(String value, String option) {
        try {
            int parsed = Integer.parseInt(value);
            if (parsed > 0) return parsed;
        } catch (NumberFormatException invalid) {
            // Report the option with invalid input.
        }
        throw new IllegalArgumentException(option + " must be a positive integer");
    }

    static String extendedAnalysisPasses(String legacy, AnalysisConfig analysis) {
        String seed = Long.toUnsignedString(analysis.seed());
        int budget = analysis.llvmSites();
        boolean route = budget > 0 && analysis.profile() == AnalysisConfig.Profile.MAXIMUM;
        boolean compare = route && budget >= 3;
        int mixSites = budget - (route ? 1 : 0) - (compare ? 1 : 0);
        StringBuilder pipeline = new StringBuilder();
        if (route) pipeline.append("native-route<seed=").append(seed).append(";max=1;prefix=method_>,");
        if (compare) pipeline.append("native-compare<seed=").append(seed).append(";max=1;prefix=method_>,");
        if (mixSites > 0)
            pipeline.append("native-mix<seed=").append(seed).append(";max=").append(mixSites).append(";prefix=method_>,");
        return pipeline.append(legacy).toString();
    }

    private static int parsePadding(Map<String, String> options, boolean supported, boolean prompt) {
        String mode = options.get("--padding");
        String countText = options.get("--padding-count");
        if (!supported && (mode != null || countText != null || options.containsKey("--padding-seed")))
            throw new IllegalArgumentException("Padding requires JAR output or analyze");
        if (mode != null && !mode.equals("on") && !mode.equals("off"))
            throw new IllegalArgumentException("--padding must be on or off");
        Integer count = null;
        if (countText != null) {
            try { count = Integer.valueOf(countText); }
            catch (NumberFormatException invalid) {
                throw new IllegalArgumentException("--padding-count must be an integer between 0 and 1000");
            }
            if (count < 0 || count > 1000)
                throw new IllegalArgumentException("--padding-count must be between 0 and 1000");
            if (mode != null && (mode.equals("on") != (count > 0)))
                throw new IllegalArgumentException("Conflicting --padding " + mode + " and --padding-count " + count);
        }
        if (count != null) return count;
        if (mode != null) return mode.equals("on") ? 12 : 0;
        Console console = System.console();
        if (!prompt || System.getenv("CI") != null || !isTerminal(console)) return 0;
        System.err.print("Add 12 utility classes as file padding? [y/N] ");
        System.err.flush();
        String answer = console.readLine();
        return answer != null && (answer.strip().equalsIgnoreCase("y") || answer.strip().equalsIgnoreCase("yes")) ? 12 : 0;
    }

    private static boolean isTerminal(Console console) {
        if (console == null) return false;
        try {
            // Newer JDKs can return a Console for redirected input as well.
            return Boolean.TRUE.equals(Console.class.getMethod("isTerminal").invoke(console));
        } catch (NoSuchMethodException java21) {
            return true;
        } catch (ReflectiveOperationException failure) {
            return false;
        }
    }
}
