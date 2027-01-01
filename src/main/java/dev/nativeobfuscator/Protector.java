package dev.nativeobfuscator;

import dev.nativeobfuscator.MethodSelection.Choice;
import dev.nativeobfuscator.runtime.AnalysisManifest;
import dev.nativeobfuscator.runtime.NativeRuntime;
import dev.nativeobfuscator.translate.AntiDebug;
import dev.nativeobfuscator.translate.IntegerVm;
import dev.nativeobfuscator.translate.CustomIntrinsics;
import dev.nativeobfuscator.translate.MethodCompiler;
import dev.nativeobfuscator.translate.NativeStrings;
import dev.nativeobfuscator.translate.NativeInitializer;
import dev.nativeobfuscator.translate.NativeConstructor;
import dev.nativeobfuscator.translate.ReferenceHierarchy;
import dev.nativeobfuscator.translate.VmProgramCipher;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import java.util.regex.Pattern;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.SimpleRemapper;
import org.objectweb.asm.tree.*;

import static org.objectweb.asm.Opcodes.*;

final class Protector {
    private static final String RUNTIME = Type.getInternalName(NativeRuntime.class);
    private static final String RESOURCE = "META-INF/";
    private static final Pattern RESOURCE_NAMESPACE = Pattern.compile("^META-INF/Runtime[0-9a-f]{32}/");
    static final String VM_OPTIONS = "vm-options.sha256";
    static final String INTRINSIC_OPTIONS = "intrinsics-options.sha256";

    record Config(Path input, Path output, List<Pattern> includes, List<Pattern> excludes,
                  List<NativeTarget> targets, String zig, boolean skipUnsupported,
                  boolean analyze, boolean emitC, String clang, String llvmOpt, Path llvmPlugin, String llvmPasses, int maxGrowth, int markers, long markerSeed,
                  int paddingCount, long paddingSeed, int minInstructions, boolean reportNativeSizes,
                  AnalysisConfig analysis, List<Path> hierarchyJars, Map<String, String> classPaths,
                  NativeTarget.Limits nativeLimits, LlvmScope llvmScope, JvmTransforms jvmTransforms,
                  MethodSelection selection, JnicSelection jnic, int nativeJobs, String nativeOptimization,
                  Map<NativeTarget, String> targetOptimization, boolean nativeBundle, Long nativeFlowSeed,
                  Long nativeStringSeed, Integer maxJvmBridgeInstructions, Long nativeVmSeed, boolean requireLlvmChange,
                  IntegerVm.Mode nativeVmMode, boolean nativeVmFallback, int nativeVmRatio, Integer nativeVmRegisterRatio,
                  boolean nativeVmLazyDecrypt, boolean nativeVmRotateDispatch,
                  boolean customDynamic, VmRouting nativeVmRouting,
                  boolean outlineConstructors, boolean pinDefaultSerialUid, CustomIntrinsics intrinsics,
                  boolean minecraftKeepEntrypoints,
                  ApplicationProfile applicationProfile, Long nativeAntiDebugSeed, Long nativeAntiVmSeed,
                  Long nativeAntiDumpSeed, Long nativePayloadSeed, String nativeKeyPassword) {
        Config {
            hierarchyJars = List.copyOf(hierarchyJars);
            classPaths = Map.copyOf(classPaths);
            targetOptimization = Map.copyOf(targetOptimization);
        }

        // The default record toString would print every component, including the out-of-artifact
        // nativeKeyPassword. Render an allowlisted subset of useful, non-confidential option names and
        // never the passphrase itself, only whether one is bound (P2).
        @Override
        public String toString() {
            return "Config[input=" + input + ", output=" + output + ", targets=" + targets
                + ", analyze=" + analyze + ", emitC=" + emitC + ", nativeBundle=" + nativeBundle
                + ", applicationProfile=" + applicationProfile
                + ", nativePayloadSeed=" + (nativePayloadSeed == null ? "unset" : "set")
                + ", nativeKeyPassword=" + (nativeKeyPassword == null ? "unset" : "<redacted>") + "]";
        }

        Config(Path input, Path output, List<Pattern> includes, List<Pattern> excludes,
               List<NativeTarget> targets, String zig, boolean skipUnsupported, boolean analyze,
               boolean emitC, String clang, String llvmOpt, Path llvmPlugin, String llvmPasses,
               int maxGrowth, int markers, long markerSeed, int paddingCount, long paddingSeed,
               int minInstructions, boolean reportNativeSizes) {
            this(input, output, includes, excludes, targets, zig, skipUnsupported, analyze, emitC, clang,
                llvmOpt, llvmPlugin, llvmPasses, maxGrowth, markers, markerSeed, paddingCount, paddingSeed,
                minInstructions, reportNativeSizes, AnalysisConfig.OFF, List.of(), Map.of(),
                NativeTarget.Limits.DEFAULT, LlvmScope.ALL, JvmTransforms.OFF, MethodSelection.NONE, null, 1, "-O2", Map.of(), false,
                null, null, null, null, false, IntegerVm.Mode.STACK, false, 100, null, false, false, false,
                VmRouting.ALL, false, false,
                CustomIntrinsics.EMPTY, false, ApplicationProfile.JAVA, null, null, null, null, null);
        }

        Config withOutput(Path replacement) {
            return new Config(input, replacement, includes, excludes, targets, zig, skipUnsupported, analyze,
                emitC, clang, llvmOpt, llvmPlugin, llvmPasses, maxGrowth, markers, markerSeed, paddingCount,
                paddingSeed, minInstructions, reportNativeSizes, analysis, hierarchyJars, classPaths,
                nativeLimits, llvmScope, jvmTransforms, selection, jnic, nativeJobs, nativeOptimization, targetOptimization,
                nativeBundle, nativeFlowSeed, nativeStringSeed,
                maxJvmBridgeInstructions, nativeVmSeed, requireLlvmChange, nativeVmMode, nativeVmFallback, nativeVmRatio,
                nativeVmRegisterRatio, nativeVmLazyDecrypt, nativeVmRotateDispatch, customDynamic, nativeVmRouting, outlineConstructors,
                pinDefaultSerialUid, intrinsics, minecraftKeepEntrypoints, applicationProfile, nativeAntiDebugSeed, nativeAntiVmSeed,
                nativeAntiDumpSeed, nativePayloadSeed, nativeKeyPassword);
        }

        byte[] intrinsicPolicy() {
            byte[] fingerprint = intrinsics.fingerprint();
            return fingerprint == null ? null : HexFormat.of().formatHex(fingerprint).getBytes(StandardCharsets.US_ASCII);
        }

        byte[] vmPolicy() {
            if (nativeVmSeed == null || nativeVmMode == IntegerVm.Mode.STACK && !nativeVmFallback
                    && nativeVmRatio == 100 && nativeVmRegisterRatio == null && !nativeVmRouting.filtered()
                    && !nativeVmRouting.hasBackendRouting()
                    && !nativeVmLazyDecrypt && !nativeVmRotateDispatch)
                return null;
            var digest = Archive.sha256();
            digest.update(("numeric VM options v2\n" + nativeVmSeed + "\n" + nativeVmMode + "\n" + nativeVmFallback
                + "\n" + nativeVmRatio)
                .getBytes(StandardCharsets.US_ASCII));
            updatePatterns(digest, nativeVmRouting.scope().includes());
            updatePatterns(digest, nativeVmRouting.scope().excludes());
            if (nativeVmRegisterRatio != null)
                digest.update(("register ratio " + nativeVmRegisterRatio).getBytes(StandardCharsets.US_ASCII));
            if (nativeVmLazyDecrypt)
                digest.update("\nChaCha20 VM chunks v1".getBytes(StandardCharsets.US_ASCII));
            if (nativeVmRotateDispatch)
                digest.update("\nRotating VM dispatch v1".getBytes(StandardCharsets.US_ASCII));
            if (!nativeVmRouting.annotations().equals(MethodSelection.NONE))
                updateString(digest, "\nVM annotations " + nativeVmRouting.annotations());
            if (nativeVmRouting.hasBackendRouting()) {
                updateString(digest, "\nVM backend routing v1");
                digest.update(ByteBuffer.allocate(8).putInt(nativeVmRouting.dualRatio())
                    .putInt(nativeVmRouting.rules().size()).array());
                for (var rule : nativeVmRouting.rules()) {
                    updateString(digest, rule.mode().name());
                    updateString(digest, rule.pattern().pattern());
                }
            }
            return HexFormat.of().formatHex(digest.digest()).getBytes(StandardCharsets.US_ASCII);
        }

        boolean vmCandidate(ClassNode owner, MethodNode method, String signature) {
            return nativeVmSeed != null && nativeVmRouting.includes(owner, method, signature);
        }

        IntegerVm.Mode vmModeFor(String signature) {
            IntegerVm.Mode override = nativeVmRouting.override(signature);
            if (override != null) return override;
            if (nativeVmRouting.dualRatio() != 0
                    && selectedByVmRatio(signature, nativeVmSeed ^ 0x1db128078ef95c35L, nativeVmRouting.dualRatio()))
                return IntegerVm.Mode.DUAL;
            if (nativeVmRegisterRatio == null) return nativeVmMode;
            // Use a separate sample from the VM-versus-JNI decision.
            return selectedByVmRatio(signature, nativeVmSeed ^ 0x7cb61befd92d488eL, nativeVmRegisterRatio)
                ? IntegerVm.Mode.REGISTER : IntegerVm.Mode.STACK;
        }

        private static void updatePatterns(java.security.MessageDigest digest, List<Pattern> patterns) {
            digest.update(ByteBuffer.allocate(4).putInt(patterns.size()).array());
            for (Pattern pattern : patterns) updateString(digest, pattern.pattern());
        }

        private static void updateString(java.security.MessageDigest digest, String value) {
            byte[] text = value.getBytes(StandardCharsets.UTF_8);
            digest.update(ByteBuffer.allocate(4).putInt(text.length).array());
            digest.update(text);
        }
    }
    record Decision(String method, String result, String reason, Integer instructions,
                    Integer branches, String target, Long nativeBytes, String origin, BridgeFootprint jvmBridges) {
        Decision(String method, String result, String reason) {
            this(method, result, reason, null, null, null, null, null, null);
        }

        Decision(String method, String result, String reason, MethodMetrics metrics) {
            this(method, result, reason, metrics, null, null);
        }

        Decision(String method, String result, String reason, MethodMetrics metrics, String origin,
                 BridgeFootprint jvmBridges) {
            this(method, result, reason, metrics.instructions, metrics.branches, null, null, origin, jvmBridges);
        }
    }

    record AnalysisReport(String analysisResistance, String analysisSeed, int resourceBudget, int entryBudget,
                          String status, String binding, int resourceBytes, int resourceEntries,
                          int selectedApplicationMethods, int nativeHelperMethods, int nativeHelperFunctions,
                          int nativeMethodLimit, int nativeHelpersPerMethod, int generatedUtilityMethods,
                          boolean utilityCatalogIncluded, Map<String, String> utilitySections, int plannedLlvmSites,
                          String llvmStatus, String llvmPipeline, List<TargetAnalysis> targets, Archive.WrittenJar artifact) {
        AnalysisReport {
            targets = List.copyOf(targets);
        }
    }

    record TargetAnalysis(String target, int libraryBytes, long executableBytes,
                          List<AnalysisNative.Evidence> helpers, Map<String, Long> utilityCodeBytes,
                          NativeTarget.LinkedComparison llvmComparison, List<NativeTarget.LlvmPassReport> llvmPasses) {
        TargetAnalysis {
            helpers = List.copyOf(helpers);
            utilityCodeBytes = Map.copyOf(utilityCodeBytes);
            llvmPasses = List.copyOf(llvmPasses);
        }
    }

    record LlvmBuildReport(String llvmPipeline, List<LlvmTargetReport> targets) {
        LlvmBuildReport {
            targets = List.copyOf(targets);
        }
    }

    record LlvmTargetReport(String target, int libraryBytes, long executableBytes,
                            NativeTarget.LinkedComparison llvmComparison, List<NativeTarget.LlvmPassReport> llvmPasses) {}

    private record MethodMetrics(int instructions, int branches) {}
    private record Binding(MethodNode method, String symbol, String c, List<MethodNode> bridges,
                           NativeConstructor.Plan constructor) {
        String registeredName() {
            if (constructor != null) return NativeConstructor.HELPER;
            return method.name.equals(NativeInitializer.NAME) ? NativeInitializer.HELPER : method.name;
        }
    }

    private static void reportJvmPass(Consumer<Decision> report, String pass, Integer updated, int candidates) {
        if (updated != null)
            report.accept(new Decision(null, pass, "Updated " + updated + " of " + candidates + " candidate classes"));
    }

    static int run(Config config, Consumer<Decision> report) throws IOException, InterruptedException {
        return run(config, report, analysis -> {}, llvm -> {});
    }

    static int run(Config config, Consumer<Decision> report, Consumer<AnalysisReport> analysisReport,
                   Consumer<LlvmBuildReport> llvmReport)
            throws IOException, InterruptedException {
        return run(config, Archive.readWithLayout(config.input), report, analysisReport, llvmReport);
    }

    static void analyze(Config config, Archive.ReadJar input, Consumer<Decision> report)
            throws IOException, InterruptedException {
        if (!config.analyze) throw new IllegalArgumentException("Expected analysis configuration");
        var snapshot = new Archive.ReadJar(new LinkedHashMap<>(input.entries()), input.layout());
        run(config, snapshot, report, analysis -> {}, llvm -> {});
    }

    private static int run(Config config, Archive.ReadJar original, Consumer<Decision> report,
                           Consumer<AnalysisReport> analysisReport, Consumer<LlvmBuildReport> llvmReport)
            throws IOException, InterruptedException {
        var archiveLayout = ApplicationArchives.nativeLayout(original.entries().keySet());
        var outer = ClassPaths.remap(original.entries(), config.classPaths, config.applicationProfile);
        var files = archiveLayout.application(outer);
        if (files.keySet().stream().anyMatch(name -> RESOURCE_NAMESPACE.matcher(name).find())
                || archiveLayout.packaged() && outer.keySet().stream().anyMatch(name -> RESOURCE_NAMESPACE.matcher(name).find()))
            throw new IOException("Input already uses the generated runtime resource namespace");
        var exclusions = new java.util.LinkedHashMap<>(config.applicationProfile.nativeKeeps(files));
        if (config.applicationProfile == ApplicationProfile.MINECRAFT) {
            if (!config.minecraftKeepEntrypoints) {
                // Virtualize Fabric/Quilt entrypoint method bodies. Drop them from the bytecode-keep gate so
                // their methods are selected and lowered to native, while the class NAME stays protected via
                // the separate class map (ClassPaths.remap/classKeeps, already applied above). The register
                // call injected at the head of each rewritten class's <clinit> binds its natives before the
                // loader can construct the class or call onInitialize, so JNI dispatch is linked in time -
                // the same guarantee every other virtualized class relies on. Language adapters, mixin
                // plugins, access transformers, and Forge entrypoints deliberately stay as bytecode (they run
                // in early/woven contexts); --minecraft-keep-entrypoints restores the whole-class keep.
                exclusions.values().removeIf(FabricExclusions.OPTIONAL_ENTRYPOINT_REASONS::contains);
            }
            // Fabric jar-in-jar (META-INF/jars) and Forge JarJar (META-INF/jarjar) nested mod jars are
            // preserved byte-for-byte, but their classes are NOT translated or obfuscated. If an author
            // hid their own code in a nested jar expecting protection, it ships fully readable. Warn once,
            // listing the nested jars, so "skids can't source it" never rests on a false belief.
            var nested = original.entries().keySet().stream()
                .filter(e -> e.length() > 4 && e.regionMatches(true, e.length() - 4, ".jar", 0, 4)
                    && (e.regionMatches(true, 0, "META-INF/jars/", 0, 14)
                        || e.regionMatches(true, 0, "META-INF/jarjar/", 0, 16)))
                .sorted().toList();
            if (!nested.isEmpty()) {
                System.err.println("========================================================================");
                System.err.println("WARNING: " + nested.size() + " nested jar-in-jar archive(s) are preserved but NOT protected.");
                System.err.println("  Code inside these bundled jars ships readable (no virtualization, string");
                System.err.println("  masking, or renaming). Keep only third-party dependencies here; move your");
                System.err.println("  own mod logic into the top-level jar so it is virtualized and protected:");
                for (String n : nested) System.err.println("    " + n);
                System.err.println("========================================================================");
            }
        }
        var jvmCandidates = config.jvmTransforms.candidates(files, config.applicationProfile);
        byte[] watermark = JarWatermark.plan(files, config.jvmTransforms.watermark());
        var metadataDecoys = config.analyze || config.emitC ? Map.<String, byte[]>of()
            : config.jvmTransforms.decoyResources(files.keySet());
        var versioned = versionedClasses(files);
        var hierarchy = referenceHierarchy(files, versioned, config.hierarchyJars);
        var vmSelection = vmSelection(config, files, exclusions, versioned);
        var paddingPlan = config.paddingCount == 0 ? new PaddingPlan(Set.of(), Set.of())
            : paddingReferencePlan(files, config, exclusions, versioned, hierarchy, vmSelection);
        var generated = FilePadding.generate(files, config.paddingCount, config.paddingSeed, paddingPlan.methods(),
            hierarchy, config.customDynamic, config.outlineConstructors, config.nativeStringSeed,
            paddingPlan.vmMethods(), config.pinDefaultSerialUid, exclusions);
        var layout = config.analysis.enabled() ? AnalysisNames.from(files, config.analysis.seed()) : null;
        var utilities = AnalysisDecoys.generate(files, config.analysis.decoyMethods(), config.analysis.seed(),
            generated.classes().keySet(), layout, exclusions.keySet());
        var utilitySections = layout == null ? Map.<String, String>of() : AnalysisUtilitySections.names(utilities, layout);
        files.putAll(generated.classes());
        files.putAll(utilities.classes());
        var analysisPlan = layout == null ? null : AnalysisCorpus.plan(
            config.analysis.profile().id, config.analysis.seed(), config.analysis.resourceBudget(),
            config.analysis.entryBudget(), layout);
        if (analysisPlan != null && !config.emitC)
            Archive.preflight(files, analysisPlan.byteCount(), analysisPlan.entryCount() + 2);
        var nativePlan = config.analysis.nativeMethodLimit() == 0 ? null
            : new AnalysisNative(config.analysis, layout);
        String id = runtimeId(files, config, hierarchy);
        var module = ModuleArchives.layout(files);
        String loader = module.loader(id);
        boolean maskRegistration = config.nativeStringSeed != null;
        byte[] stringShare = maskRegistration ? NativeStrings.archiveShare(id, config.nativeStringSeed) : null;
        String sharePath = RESOURCE + id + "/" + NativeStrings.shareResourceName(id);
        if (maskRegistration && files.containsKey(sharePath))
            throw new IOException("Native string material path collides with input");
        // When both anti-debug and string encryption are on, the string key is folded with the
        // anti-debug code hash (Linux), so patching a detector corrupts decryption rather than
        // leaving a bypassable branch. The fold accessor's name is threaded into the string support.
        // The fold accessor binds either the string key material, the VM program key, or both to the
        // anti-tamper hash; it is needed whenever anti-debug runs together with string masking or the
        // lazy-decrypt VM, so anti-dump no longer requires string masking to cover the VM program.
        String keyfold = config.nativeAntiDebugSeed != null && (maskRegistration || config.nativeVmLazyDecrypt)
            ? AntiDebug.keyfold(config.nativeAntiDebugSeed, id) : null;
        AntiDebug.SectionNames sec = config.nativeAntiDebugSeed != null
            ? AntiDebug.sections(config.nativeAntiDebugSeed) : null;
        var source = new StringBuilder(MethodCompiler.runtimeSupport(maskRegistration, keyfold, sec))
            .append(registrationSupport(maskRegistration)).append(config.intrinsics.source());
        if (config.nativeVmLazyDecrypt) source.append(VmProgramCipher.support(maskRegistration, keyfold, sec));
        if (config.nativeAntiDebugSeed != null)
            source.append(AntiDebug.support(config.nativeAntiDebugSeed, id, maskRegistration,
                config.nativeVmLazyDecrypt, config.nativeAntiVmSeed, config.nativeAntiDumpSeed));
        int helperOffset = source.length();
        var registrationResources = new LinkedHashMap<String, byte[]>();
        var registrations = new StringBuilder();
        var outputs = new LinkedHashMap<String, byte[]>();
        var selectedSymbols = new LinkedHashMap<String, String>();
        var generatedBridges = new HashSet<String>();
        int ordinal = 0;
        int applicationMethods = 0;
        int unsupported = 0;
        for (var file : files.entrySet()) {
            String entry = file.getKey();
            if (!applicationClass(entry)) continue;
            ClassNode node = readClass(entry, file.getValue());
            if (node == null) {
                report.accept(new Decision(null, "class-resource-kept", entry));
                continue;
            }
            String owner = node.name;
            String exclusion = classExclusion(node, exclusions, versioned);
            SerialVersionPolicy serialization = null;
            var bindings = new ArrayList<Binding>();
            int bridgeCount = 0;
            // Registration adds a <clinit> when the class has none; that method counts toward the class
            // method limit, so reserve one slot per class that needs it (#18).
            boolean addsInitializer = node.methods.stream().noneMatch(m -> m.name.equals(NativeInitializer.NAME));
            boolean generatedClass = generated.classes().containsKey(entry) || utilities.classes().containsKey(entry);
            for (MethodNode method : node.methods) {
                String name = owner + "#" + method.name + method.desc;
                String utilityFamily = utilities.nativeMethods().get(name);
                boolean required = utilityFamily != null || generated.nativeMethods().containsKey(name);
                if (!required && generatedClass) continue;
                Choice choice = required ? Choice.INCLUDED : select(config, node, method, name);
                if (choice == Choice.OUTSIDE) continue;
                if (choice != Choice.INCLUDED) {
                    report.accept(new Decision(name, "excluded", choice.reason));
                } else if (exclusion != null) {
                    report.accept(new Decision(name, "excluded", exclusion));
                } else {
                    String symbol = GeneratedNames.nativeFunction(id, name);
                    try {
                        var constructor = constructorPlan(node, method, config.outlineConstructors);
                        MethodNode body = constructor == null ? method : constructor.body();
                        var site = nativePlan != null && !required && constructor == null ? nativePlan.prepare(method, symbol, name) : null;
                        boolean vmCandidate = !required && config.vmCandidate(node, method, name);
                        boolean virtualized = vmCandidate && virtualizes(vmSelection, name);
                        IntegerVm.Mode vmMode = virtualized ? config.vmModeFor(name) : null;
                        String fallback = null;
                        MethodCompiler.Compilation compiled = null;
                        if (virtualized) {
                            try {
                                compiled = IntegerVm.compile(node, body, symbol, config.nativeVmSeed, vmMode,
                                    config.nativeStringSeed, stringShare, hierarchy, config.customDynamic,
                                    config.nativeVmLazyDecrypt, config.nativeVmRotateDispatch);
                            } catch (MethodCompiler.Unsupported rejected) {
                                if (!config.nativeVmFallback) throw rejected;
                                fallback = rejected.getMessage();
                            }
                        }
                        if (compiled == null)
                            compiled = compile(node, body, symbol, site, utilitySections.get(name), hierarchy,
                                config.nativeFlowSeed, config.nativeStringSeed, stringShare, config.customDynamic, config.intrinsics);
                        MethodMetrics metrics = measure(method);
                        if (!required && metrics.instructions < config.minInstructions) {
                            report.accept(new Decision(name, "excluded",
                                "below minimum JVM instruction count " + config.minInstructions, metrics));
                            continue;
                        }
                        var footprint = BridgeFootprint.measure(compiled.bridges());
                        if (!required && config.maxJvmBridgeInstructions != null
                            && footprint.instructions() > config.maxJvmBridgeInstructions) {
                            unsupported++;
                            report.accept(new Decision(name, config.skipUnsupported ? "retained" : "rejected",
                                "generated JVM bridge instructions " + footprint.instructions()
                                    + " exceed limit " + config.maxJvmBridgeInstructions, metrics, "input", footprint));
                            continue;
                        }
                        if (serialization == null) serialization = serialVersionPolicy(node, hierarchy, config.pinDefaultSerialUid);
                        serialization.requireCompatible(method);
                        int addedMethods = compiled.bridges().size() + (constructor != null || method.name.equals(NativeInitializer.NAME) ? 1 : 0);
                        if (exceedsMethodLimit(node.methods.size(), bridgeCount, addedMethods, addsInitializer))
                            throw new MethodCompiler.Unsupported("generated methods exceed the class method limit");
                        if (site != null) {
                            nativePlan.accept(site);
                            report.accept(new Decision(name, site.enabled() ? "native-helper-planned" : "native-helper-skipped",
                                site.enabled() ? site.helperCount() + " helpers for a wrapping operation in the return value" : site.reason(), metrics));
                        }
                        String methodCode = config.nativeAntiDebugSeed == null ? compiled.code()
                            : AntiDebug.instrument(compiled.code(), symbol, config.nativeAntiDebugSeed, id);
                        bindings.add(new Binding(method, symbol, methodCode, compiled.bridges(), constructor));
                        bridgeCount += addedMethods;
                        if (!config.analyze && config.llvmPlugin == null)
                            System.err.println("native-obfuscator: method=" + name + " function=" + symbol
                                + " profile=compatibility transformed=0");
                        if (!config.analyze) selectedSymbols.put(symbol, name);
                        ordinal++;
                        if (!required) applicationMethods++;
                        report.accept(new Decision(name, config.analyze ? "eligible" : "selected", "", metrics,
                            required ? "generated" : "input", footprint));
                        if (constructor != null) report.accept(new Decision(name, "native-constructor",
                            "constructor suffix outlined after receiver initialization and final field writes"));
                        if (fallback != null)
                            report.accept(new Decision(name, "native-vm-fallback", fallback));
                        else if (virtualized)
                            report.accept(new Decision(name, config.analyze ? "native-vm-eligible" : "native-vm-selected",
                                vmMode == IntegerVm.Mode.STACK && config.nativeVmRegisterRatio == null
                                    && !config.nativeVmRouting.hasBackendRouting() ? "numeric virtual machine"
                                    : "numeric virtual machine (" + vmMode.name().toLowerCase(Locale.ROOT) + ")"));
                        else if (vmCandidate)
                            report.accept(new Decision(name, "native-vm-skipped",
                                "outside the deterministic " + config.nativeVmRatio + "% VM selection"));
                        if (config.nativeStringSeed != null && compiled.protectedStrings() != 0)
                            report.accept(new Decision(name,
                                config.analyze ? "native-string-eligible" : "native-string-protected",
                                compiled.protectedStrings() + " native string load sites"));
                        if (compiled.protectedLookups() != 0)
                            report.accept(new Decision(name,
                                config.analyze ? "native-lookup-eligible" : "native-lookup-protected",
                                compiled.protectedLookups() + " distinct encrypted JNI lookups"));
                        if (utilityFamily != null)
                            report.accept(new Decision(name, "analysis-utility", utilityFamily, metrics));
                    } catch (MethodCompiler.Unsupported failure) {
                        if (required) throw new IOException("Generated utility method cannot be converted: " + name
                            + ": " + failure.getMessage());
                        unsupported++;
                        report.accept(new Decision(name, config.skipUnsupported ? "retained" : "rejected", failure.getMessage()));
                    }
                }
            }
            if (generatedClass && bindings.isEmpty())
                throw new IOException("Generated class has zero converted methods: " + owner);
            if (!bindings.isEmpty() && !config.analyze) {
                int index = outputs.size();
                var methods = bindings.stream().map(binding -> new RegistrationMetadata.Method(binding.registeredName(),
                    binding.method.desc)).toList();
                var metadata = RegistrationMetadata.encode(methods, id, index, config.nativeStringSeed);
                appendRegistrations(source, registrations, bindings, index, metadata, analysisPlan != null);
                registrationResources.put(RESOURCE + id + "/" + NativeStrings.registrationDirName(id) + "/" + index + ".bin", metadata.bytes());
                if (config.nativeStringSeed != null) {
                    for (var binding : bindings)
                        for (var bridge : binding.bridges)
                            generatedBridges.add(owner + "#" + bridge.name + bridge.desc);
                }
                outputs.put(entry, rewrite(node, loader, index, bindings, serialization));
            }
        }
        if (unsupported != 0 && !config.skipUnsupported)
            throw new IOException(unsupported + " selected methods require JVM bytecode; see method diagnostics");
        if (config.analyze) {
            if (analysisPlan != null)
                analysisReport.accept(analysisReport(config, analysisPlan, applicationMethods,
                    applicationMethods == 0 ? "skipped-no-eligible-application-methods" : "planned",
                    "planned-native-registration", nativePlan, utilitySections, List.of(), null));
            return ordinal;
        }
        if (outputs.isEmpty()) throw new IOException("No supported methods were selected");
        if (nativePlan != null) source.insert(helperOffset, nativePlan.support());
        if (analysisPlan != null && applicationMethods == 0)
            throw new IOException("Analysis resistance requires a supported application method");
        if (files.containsKey(loader + ".class")) throw new IOException("Injected runtime path collides with input");
        String manifestClass = AnalysisRuntime.manifestClass(loader) + ".class";
        if (analysisPlan != null && files.containsKey(manifestClass))
            throw new IOException("Injected analysis manifest class collides with input");
        if (analysisPlan != null && !config.emitC) {
            var current = new LinkedHashMap<>(files);
            current.putAll(outputs);
            current.putAll(registrationResources);
            if (maskRegistration) current.put(sharePath, stringShare);
            Archive.preflight(current, analysisPlan.byteCount(),
                analysisPlan.entryCount() + 2 + config.targets.size() * 2 + (config.markers > 0 ? 1 : 0));
        }
        var analysisResources = analysisPlan == null ? Map.<String, byte[]>of() : AnalysisCorpus.generate(analysisPlan);
        byte[] manifest = analysisResources.get(AnalysisManifest.PATH);
        byte[] binding = manifest == null ? null : AnalysisBinding.payload(Archive.sha256().digest(manifest));
        byte[] registrationBinding = binding == null ? null : AnalysisBinding.registrationPayload(registrationResources.values());
        if (binding != null) {
            source.append(AnalysisBinding.source(binding));
            source.append(AnalysisBinding.registrationSource(registrationBinding));
        }
        if (maskRegistration) appendStringShareInstaller(source, loader, stringShare);
        source.append("JNIEXPORT void JNICALL ").append(registrationExport(loader, analysisPlan != null))
            .append("(JNIEnv *env, jclass runtime, jclass owner, jint index, jbyteArray metadata, jbyteArray digest");
        if (analysisPlan != null) source.append(", jbyteArray analysis_digest");
        source.append(") {\n").append("    (void)runtime;\n");
        if (analysisPlan != null) source.append("    if (!check_analysis_binding(env, analysis_digest)) return;\n");
        source.append("    unsigned char actual_digest[32];\n")
            .append("    (*env)->GetByteArrayRegion(env, digest, 0, 32, (jbyte *)actual_digest);\n")
            .append("    if ((*env)->ExceptionCheck(env)) return;\n")
            .append(maskRegistration ? "    if (string_share_ready) " : "    ")
            .append("switch (index) {\n").append(registrations)
            .append("    default: break;\n    }\n")
            .append("    if (!(*env)->ExceptionCheck(env)) {\n")
            .append("        jclass error = (*env)->FindClass(env, \"java/lang/UnsatisfiedLinkError\");\n")
            .append("        if (error != NULL) (*env)->ThrowNew(env, error, \"Native method registration failed\");\n")
            .append("    }\n}\n");
        if (config.emitC) {
            writeSource(config.output, source);
            if (analysisPlan != null)
                analysisReport.accept(analysisReport(config, analysisPlan, applicationMethods,
                    "c-emitted-resources-omitted", "requires-packaged-jar-runtime", nativePlan, utilitySections, List.of(), null));
            return ordinal;
        }
        Path workspace = Files.createTempDirectory("native-obfuscator-build-");
        try {
            Path c = workspace.resolve("translated.c");
            writeSource(c, source);
            if (config.llvmPlugin != null)
                config.llvmScope.stageSelection(workspace, selectedSymbols, config.llvmPasses);
            files.putAll(outputs);
            files.putAll(registrationResources);
            if (maskRegistration) files.put(sharePath, stringShare);
            files.put(loader + ".class", analysisPlan == null ? runtime(loader, config.nativeKeyPassword) : AnalysisRuntime.loader(loader));
            if (analysisPlan != null) {
                files.put(manifestClass, AnalysisRuntime.manifest(loader));
                analysisResources.forEach((path, data) -> files.put(RESOURCE + id + "/" + path, data));
            }
            if (!module.descriptors().isEmpty()) {
                var generatedClasses = new LinkedHashSet<>(generated.classes().keySet());
                generatedClasses.addAll(utilities.classes().keySet());
                var packages = ModuleArchives.newPackages(loader, generatedClasses);
                for (String descriptor : module.descriptors())
                    files.put(descriptor, module.addPackages(descriptor, files.get(descriptor), packages));
            }
            var packaged = DebugMetadata.strip(files, false, name -> true, exclusions);
            if (config.nativeStringSeed != null) {
                var retained = NativeStringCoverage.inspect(packaged, Set.of(loader + ".class", manifestClass), generatedBridges);
                report.accept(new Decision(null, "native-string-retained", retained));
            }
            var jvmReport = config.jvmTransforms.applyTo(packaged, jvmCandidates);
            if (watermark != null) packaged.put(JarWatermark.ENTRY, watermark);
            packaged.putAll(metadataDecoys);
            byte[] vmPolicy = config.vmPolicy();
            if (vmPolicy != null) packaged.put(RESOURCE + id + "/" + VM_OPTIONS, vmPolicy);
            byte[] intrinsicPolicy = config.intrinsicPolicy();
            if (intrinsicPolicy != null) packaged.put(RESOURCE + id + "/" + INTRINSIC_OPTIONS, intrinsicPolicy);
            if (!metadataDecoys.isEmpty())
                Archive.preflight(packaged, 0, config.targets.size() * 2 + (config.markers > 0 ? 1 : 0));
            var nativeSizes = new ArrayList<Decision>();
            var targetAnalysis = new ArrayList<TargetAnalysis>();
            var llvmTargets = new ArrayList<LlvmTargetReport>();
            String objdump = nativePlan == null ? null : AnalysisNative.objdump(config.clang);
            var bundled = new java.util.EnumMap<NativeTarget, byte[]>(NativeTarget.class);
            // Bind the payload key to the loader's own (stripped, as-shipped) class bytes: patching the
            // loader to dump the image or skip a check changes this hash, so the key derives wrong and
            // the payload decrypts to garbage rather than the real library.
            byte[] payloadLoaderHash = config.nativePayloadSeed != null
                ? Archive.sha256().digest(packaged.get(loader + ".class")) : null;
            for (var result : buildTargets(workspace, c, config, selectedSymbols)) {
                var target = result.target();
                var build = result.build();
                if (config.reportNativeSizes)
                    selectedSymbols.forEach((symbol, method) -> nativeSizes.add(new Decision(method, "native-size",
                        result.sizes().containsKey(symbol) ? "" : "no linked symbol",
                        null, null, target.key, result.sizes().get(symbol), null, null)));
                byte[] binary = build.binary();
                if (maskRegistration) NativeExports.requireFunction(binary, target, stringShareExport(loader));
                if (binding != null) {
                    try {
                        AnalysisBinding.require(binary, target, binding, loader);
                        AnalysisBinding.requireRegistrations(binary, target, registrationBinding);
                    } catch (IOException failure) {
                        throw new IOException("Native analysis binding invalid for " + target.key + ": "
                            + failure.getMessage(), failure);
                    }
                } else {
                    try {
                        NativeExports.requireFunction(binary, target, registrationExport(loader, false));
                    } catch (IOException failure) {
                        throw new IOException("Invalid native registration export for " + target.key + ": "
                            + failure.getMessage(), failure);
                    }
                }
                if (analysisPlan != null) {
                    List<AnalysisNative.Evidence> helpers = nativePlan == null ? List.of()
                        : nativePlan.verify(target.linkedLibrary(workspace), target, objdump);
                    for (var helper : helpers) {
                        if (!helper.status().equals("verified"))
                            throw new IOException("Native analysis helper " + helper.status() + " for " + target.key
                                + " " + selectedSymbols.get(helper.root()) + ": " + helper.reason());
                    }
                    targetAnalysis.add(new TargetAnalysis(target.key, binary.length, build.executableBytes(), helpers,
                        AnalysisUtilitySections.require(binary, target, utilitySections),
                        build.llvmComparison(), build.llvmPasses()));
                } else if (build.llvmComparison() != null) {
                    llvmTargets.add(new LlvmTargetReport(target.key, binary.length, build.executableBytes(),
                        build.llvmComparison(), build.llvmPasses()));
                }
                String base = RESOURCE + id + "/" + target.key + "/" + target.file;
                // The checksum covers the plaintext image; the loader verifies it after decrypting.
                byte[] checksum = HexFormat.of().formatHex(Archive.sha256().digest(binary))
                    .getBytes(StandardCharsets.US_ASCII);
                byte[] stored = config.nativePayloadSeed != null
                    ? PayloadCipher.encrypt(config.nativePayloadSeed, payloadLoaderHash, target.key,
                        LoaderObfuscation.passphraseMaterial(config.nativeKeyPassword), binary) : binary;
                if (config.nativeBundle) bundled.put(target, stored);
                else packaged.put(base, stored);
                packaged.put(base + ".sha256", checksum);
                if (config.nativePayloadSeed != null) {
                    // The unencrypted bootstrap stub derives the key and decrypts the payload in native
                    // code, so that logic has no readable-bytecode form to replay; it authenticates the
                    // ciphertext (encrypt-then-MAC) before decrypting. Shipped in clear beside the payload.
                    packaged.put(base + ".mac", BootstrapStub.macTag(config.nativePayloadSeed, payloadLoaderHash,
                        target.key, LoaderObfuscation.passphraseMaterial(config.nativeKeyPassword), stored));
                    packaged.put(RESOURCE + id + "/" + target.key + "/" + BootstrapStub.binary(target),
                        target.compileBootstrap(workspace, config, loader,
                            NativeTarget.remainingBudget(config.nativeLimits().retries(), build.retriesUsed())));
                }
            }
            if (config.nativeBundle) packaged.put(RESOURCE + id + "/" + NativeBundle.NAME, NativeBundle.write(bundled));
            if (config.nativePayloadSeed != null)
                packaged.put(RESOURCE + id + "/" + PayloadCipher.seedResourceName(id),
                    PayloadCipher.seedResource(config.nativePayloadSeed, payloadLoaderHash));
            if (config.markers > 0) {
                packaged.put(RESOURCE + id + "/markers.txt", markers(id, config.markers, config.markerSeed));
            }
            var artifact = Archive.write(archiveLayout.assemble(outer, packaged), config.output, analysisPlan != null, original.layout());
            reportJvmPass(report, "jvm-layout", jvmReport.layoutClasses(), jvmReport.candidateClasses());
            reportJvmPass(report, "jvm-integers", jvmReport.integerClasses(), jvmReport.candidateClasses());
            reportJvmPass(report, "jvm-strings", jvmReport.stringClasses(), jvmReport.candidateClasses());
            reportJvmPass(report, "jvm-private-methods", jvmReport.privateMethodClasses(), jvmReport.candidateClasses());
            reportJvmPass(report, "jvm-private-fields", jvmReport.privateFieldClasses(), jvmReport.candidateClasses());
            reportJvmPass(report, "jvm-branches", jvmReport.branchClasses(), jvmReport.candidateClasses());
            reportJvmPass(report, "metadata-decoy-classes", jvmReport.metadataDecoyClasses(), jvmReport.candidateClasses());
            if (jvmReport.metadataDecoyResources() != null)
                report.accept(new Decision(null, "metadata-decoy-resources", "Added " + metadataDecoys.size() + " entries"));
            nativeSizes.forEach(report);
            if (analysisPlan != null)
                analysisReport.accept(analysisReport(config, analysisPlan, applicationMethods,
                    "packaged", "native-registration", nativePlan, utilitySections, targetAnalysis, artifact));
            else if (!llvmTargets.isEmpty())
                llvmReport.accept(new LlvmBuildReport(config.llvmPasses, llvmTargets));
        } finally {
            try (var paths = Files.walk(workspace)) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(path);
            }
        }
        return ordinal;
    }

    private record TargetBuild(NativeTarget target, NativeTarget.Build build, Map<String, Long> sizes) {}

    private static void writeSource(Path output, StringBuilder source) throws IOException {
        // A generated translation unit can be large. Encode it without making a second
        // full copy of the string and a full-size UTF-8 byte array.
        char[] chunk = new char[Math.min(source.length(), 16 * 1024)];
        try (var writer = Files.newBufferedWriter(output, StandardCharsets.UTF_8)) {
            for (int start = 0; start < source.length();) {
                int count = Math.min(chunk.length, source.length() - start);
                source.getChars(start, start + count, chunk, 0);
                writer.write(chunk, 0, count);
                start += count;
            }
        }
    }

    private static TargetBuild buildTarget(Path workspace, Path source, Config config, NativeTarget target,
                                           Map<String, String> symbols) throws IOException, InterruptedException {
        var sizes = new LinkedHashMap<String, Long>();
        var build = target.compile(workspace, source, config, symbols, config.reportNativeSizes ? sizes::putAll : null);
        return new TargetBuild(target, build, sizes);
    }

    private static List<TargetBuild> buildTargets(Path workspace, Path source, Config config,
                                                   Map<String, String> symbols) throws IOException, InterruptedException {
        var results = new ArrayList<TargetBuild>();
        int jobs = Math.min(config.nativeJobs, config.targets.size());
        if (jobs == 1) {
            for (var target : config.targets) results.add(buildTarget(workspace, source, config, target, symbols));
            return results;
        }
        try (var workers = java.util.concurrent.Executors.newFixedThreadPool(jobs)) {
            var completion = new java.util.concurrent.ExecutorCompletionService<TargetBuild>(workers);
            try {
                for (var target : config.targets)
                    completion.submit(() -> buildTarget(workspace, source, config, target, symbols));
                var completed = new java.util.EnumMap<NativeTarget, TargetBuild>(NativeTarget.class);
                for (int i = 0; i < config.targets.size(); i++) {
                    var result = completion.take().get();
                    completed.put(result.target(), result);
                }
                return config.targets.stream().map(completed::get).toList();
            } catch (java.util.concurrent.ExecutionException failed) {
                if (failed.getCause() instanceof IOException io) throw io;
                if (failed.getCause() instanceof InterruptedException interrupted) throw interrupted;
                if (failed.getCause() instanceof RuntimeException runtime) throw runtime;
                if (failed.getCause() instanceof Error error) throw error;
                throw new IOException("Target compilation failed", failed.getCause());
            } finally {
                workers.shutdownNow();
            }
        }
    }

    private static AnalysisReport analysisReport(Config config, AnalysisCorpus.Plan plan,
                                                 int applicationMethods, String status, String binding,
                                                 AnalysisNative nativePlan, Map<String, String> utilitySections,
                                                 List<TargetAnalysis> nativeTargets,
                                                 Archive.WrittenJar artifact) {
        var analysis = config.analysis;
        String llvmStatus = config.llvmPlugin != null ? "configured"
            : analysis.llvmSites() == 0 ? "disabled" : "no-llvm-build-configured";
        return new AnalysisReport(analysis.profile().option, Long.toUnsignedString(analysis.seed()),
            analysis.resourceBudget(), analysis.entryBudget(), status, binding, plan.byteCount(), plan.entryCount(),
            applicationMethods, nativePlan == null ? 0 : nativePlan.selectedCount(),
            nativePlan == null ? 0 : nativePlan.helperCount(), analysis.nativeMethodLimit(), analysis.nativeHelpersPerRoot(),
            analysis.decoyMethods(), false, utilitySections, analysis.llvmSites(), llvmStatus,
            config.llvmPasses, nativeTargets, artifact);
    }

    static byte[] markers(String id, int count, long seed) {
        var markerText = new StringBuilder();
        var input = ByteBuffer.allocate(Long.BYTES + Integer.BYTES);
        var digest = Archive.sha256();
        byte[] build = id.getBytes(StandardCharsets.US_ASCII);
        for (int i = 0; i < count; i++) {
            input.clear();
            input.putLong(seed).putInt(i);
            digest.update(build);
            markerText.append("canary-").append(HexFormat.of().formatHex(digest.digest(input.array())))
                .append('\n');
        }
        return markerText.toString().getBytes(StandardCharsets.US_ASCII);
    }

    private static String runtimeId(Map<String, byte[]> files, Config config, ReferenceHierarchy hierarchy) {
        var digest = Archive.sha256();
        files.forEach((name, data) -> {
            byte[] key = name.getBytes(StandardCharsets.UTF_8);
            digest.update(ByteBuffer.allocate(8).putInt(key.length).putInt(data.length).array());
            digest.update(key);
            digest.update(data);
        });
        digest.update((config.includes + "\n" + config.excludes + "\n" + config.targets
            + "\n" + config.llvmPasses + "\nformat 2").getBytes(StandardCharsets.UTF_8));
        if (config.applicationProfile == ApplicationProfile.MINECRAFT)
            Config.updateString(digest, "\napplication profile minecraft");
        if (!config.selection.equals(MethodSelection.NONE))
            digest.update(config.selection.toString().getBytes(StandardCharsets.UTF_8));
        if (config.jnic != null) config.jnic.updateDigest(digest);
        if (!config.nativeOptimization.equals("-O2") || config.nativeBundle)
            digest.update((config.nativeOptimization + ":" + config.nativeBundle).getBytes(StandardCharsets.US_ASCII));
        if (!config.targetOptimization.isEmpty()) {
            for (NativeTarget target : NativeTarget.values()) {
                String flag = config.targetOptimization.get(target);
                if (flag != null)
                    Config.updateString(digest, "\nTarget optimization " + target.key + " " + flag);
            }
        }
        if (config.nativeFlowSeed != null)
            digest.update(("native flow " + config.nativeFlowSeed).getBytes(StandardCharsets.US_ASCII));
        if (config.nativeAntiDebugSeed != null)
            digest.update(("native anti-debug v2 " + config.nativeAntiDebugSeed).getBytes(StandardCharsets.US_ASCII));
        if (config.nativeAntiVmSeed != null)
            digest.update(("native anti-vm v1 " + config.nativeAntiVmSeed).getBytes(StandardCharsets.US_ASCII));
        if (config.nativeAntiDumpSeed != null)
            digest.update(("native anti-dump v1 " + config.nativeAntiDumpSeed).getBytes(StandardCharsets.US_ASCII));
        if (config.nativePayloadSeed != null)
            digest.update(("native payload v1 " + config.nativePayloadSeed).getBytes(StandardCharsets.US_ASCII));
        if (config.nativeStringSeed != null)
            digest.update(("native strings v4 " + config.nativeStringSeed).getBytes(StandardCharsets.US_ASCII));
        if (config.nativeVmSeed != null)
            digest.update(("numeric VM v2 " + config.nativeVmSeed).getBytes(StandardCharsets.US_ASCII));
        byte[] vmPolicy = config.vmPolicy();
        if (vmPolicy != null) digest.update(vmPolicy);
        if (config.customDynamic)
            digest.update("custom invokedynamic JVM linkage v1".getBytes(StandardCharsets.US_ASCII));
        if (config.outlineConstructors) digest.update("constructor suffix v1".getBytes(StandardCharsets.US_ASCII));
        if (config.pinDefaultSerialUid) digest.update("pin default serial UID v1".getBytes(StandardCharsets.US_ASCII));
        byte[] intrinsicPolicy = config.intrinsicPolicy();
        if (intrinsicPolicy != null) {
            digest.update("custom intrinsic policy v1".getBytes(StandardCharsets.US_ASCII));
            digest.update(intrinsicPolicy);
        }
        if (config.llvmScope.enabled())
            digest.update((config.llvmScope.includes() + "\n" + config.llvmScope.excludes())
                .getBytes(StandardCharsets.UTF_8));
        if (!config.hierarchyJars.isEmpty()) hierarchy.updateDigest(digest);
        if (config.minInstructions != 0)
            digest.update(("minimum instructions " + config.minInstructions).getBytes(StandardCharsets.UTF_8));
        if (config.analysis.enabled()) {
            digest.update("\nanalysis resistance format 3\n".getBytes(StandardCharsets.US_ASCII));
            digest.update(ByteBuffer.allocate(10 * Integer.BYTES + 3 * Long.BYTES + 1)
                .putInt(config.analysis.profile().id).putLong(config.analysis.seed())
                .putInt(config.analysis.resourceBudget()).putInt(config.analysis.entryBudget())
                .putInt(config.maxGrowth).putInt(config.markers).putLong(config.markerSeed)
                .putInt(config.paddingCount).putLong(config.paddingSeed)
                .putInt(config.analysis.nativeMethodLimit()).putInt(config.analysis.nativeHelpersPerRoot())
                .putInt(config.analysis.decoyMethods()).putInt(config.analysis.llvmSites())
                .put((byte) (config.skipUnsupported ? 1 : 0)).array());
        }
        return "Runtime" + HexFormat.of().formatHex(digest.digest(), 0, 16);
    }

    private static MethodMetrics measure(MethodNode method) {
        int instructions = 0;
        int branches = 0;
        for (AbstractInsnNode instruction : method.instructions) {
            int opcode = instruction.getOpcode();
            if (opcode < 0) continue;
            instructions++;
            if (instruction instanceof TableSwitchInsnNode || instruction instanceof LookupSwitchInsnNode
                || (instruction instanceof JumpInsnNode && opcode != GOTO && opcode != JSR))
                branches++;
        }
        return new MethodMetrics(instructions, branches);
    }

    private record PaddingPlan(Set<String> methods, Set<String> vmMethods) {}

    /** Resolve the genuine native selection before sampling final class structures. */
    private static PaddingPlan paddingReferencePlan(Map<String, byte[]> files, Config config,
            Map<String, String> exclusions, Set<String> versioned, ReferenceHierarchy hierarchy,
            Set<String> vmSelection) throws IOException {
        var selected = new HashSet<String>();
        var vmMethods = new HashSet<String>();
        for (var file : files.entrySet()) {
            String path = file.getKey();
            if (!applicationClass(path)) continue;
            ClassNode node = readClass(path, file.getValue());
            if (node == null || classExclusion(node, exclusions, versioned) != null) continue;
            SerialVersionPolicy serialization = null;
            boolean addsInitializer = node.methods.stream().noneMatch(m -> m.name.equals(NativeInitializer.NAME));
            int addedSoFar = 0;
            for (MethodNode method : node.methods) {
                String signature = node.name + "#" + method.name + method.desc;
                if (select(config, node, method, signature) != Choice.INCLUDED) continue;
                try {
                    var constructor = constructorPlan(node, method, config.outlineConstructors);
                    MethodNode body = constructor == null ? method : constructor.body();
                    MethodCompiler.Compilation compiled = null;
                    if (config.vmCandidate(node, method, signature)
                        && virtualizes(vmSelection, signature)) {
                        try {
                            compiled = IntegerVm.compile(node, body, "reference_plan", config.nativeVmSeed,
                                config.vmModeFor(signature), config.nativeStringSeed, null, hierarchy, config.customDynamic);
                        } catch (MethodCompiler.Unsupported unsupported) {
                            if (!config.nativeVmFallback) throw unsupported;
                        }
                    }
                    boolean virtualized = compiled != null;
                    if (compiled == null) {
                        compiled = compile(node, body, "reference_plan", null, null, hierarchy,
                            null, config.nativeStringSeed, null, config.customDynamic, config.intrinsics);
                    }
                    if (measure(method).instructions < config.minInstructions) continue;
                    if (config.maxJvmBridgeInstructions != null
                        && BridgeFootprint.measure(compiled.bridges()).instructions() > config.maxJvmBridgeInstructions) continue;
                    if (serialization == null) serialization = serialVersionPolicy(node, hierarchy, config.pinDefaultSerialUid);
                    serialization.requireCompatible(method);
                    int addedNow = compiled.bridges().size() + (constructor != null || method.name.equals(NativeInitializer.NAME) ? 1 : 0);
                    if (exceedsMethodLimit(node.methods.size(), addedSoFar, addedNow, addsInitializer)) continue;
                    selected.add(signature);
                    addedSoFar += addedNow;
                    if (virtualized) vmMethods.add(signature);
                } catch (MethodCompiler.Unsupported ignored) {
                    // The main plan reports the precise unsupported-policy decision.
                }
            }
        }
        return new PaddingPlan(Set.copyOf(selected), Set.copyOf(vmMethods));
    }

    private static boolean applicationClass(String path) {
        return path.endsWith(".class") && !path.startsWith("META-INF/") && !path.equals("module-info.class");
    }

    static ReferenceHierarchy referenceHierarchy(Map<String, byte[]> files) throws IOException {
        return referenceHierarchy(files, List.of());
    }

    static ReferenceHierarchy referenceHierarchy(Map<String, byte[]> files, List<Path> libraries) throws IOException {
        return referenceHierarchy(files, versionedClasses(files), libraries);
    }

    private static ReferenceHierarchy referenceHierarchy(Map<String, byte[]> files, Set<String> versioned,
                                                         List<Path> libraries) throws IOException {
        var parents = classParents(files, versioned);
        if (libraries.isEmpty()) return new ReferenceHierarchy(parents);
        var dependencyParents = new LinkedHashMap<String, List<String>>();
        var ambiguous = new HashSet<>(versioned);
        for (Path library : libraries) {
            try {
                var entries = Archive.readLibraryClasses(library);
                var variants = versionedClasses(entries);
                ambiguous.addAll(variants);
                classParents(entries, variants).forEach((name, supers) -> {
                    var previous = dependencyParents.putIfAbsent(name, supers);
                    if (previous != null && !previous.equals(supers)) ambiguous.add(name);
                });
            } catch (IOException invalid) {
                throw new IOException("Cannot index hierarchy JAR " + library + ": " + invalid.getMessage(), invalid);
            }
        }
        ambiguous.forEach(dependencyParents::remove);
        dependencyParents.forEach(parents::putIfAbsent);
        return new ReferenceHierarchy(parents);
    }

    private static Map<String, List<String>> classParents(Map<String, byte[]> files, Set<String> versioned)
            throws IOException {
        var parents = new LinkedHashMap<String, List<String>>();
        for (var entry : files.entrySet()) {
            String path = entry.getKey();
            if (!applicationClass(path) || versioned.contains(path.substring(0, path.length() - 6))) continue;
            var reader = ClassEntry.matching(path, path, entry.getValue());
            if (reader == null) continue;
            try {
                var supers = new ArrayList<>(List.of(reader.getInterfaces()));
                if (reader.getSuperName() != null) supers.add(reader.getSuperName());
                parents.put(reader.getClassName(), supers);
            } catch (RuntimeException invalid) {
                throw new IOException("Invalid class hierarchy in " + path, invalid);
            }
        }
        return parents;
    }

    private static ClassNode readClass(String path, byte[] bytes) throws IOException {
        var reader = ClassEntry.matching(path, path, bytes);
        if (reader == null) return null;
        var node = new ClassNode();
        try {
            reader.accept(node, 0);
        } catch (RuntimeException failure) {
            throw new IOException("Invalid or unsupported classfile " + path, failure);
        }
        return node;
    }

    // JVMS 4.11 caps a class at 65535 declared methods. A rewrite that adds a <clinit> to a class without
    // one consumes a single extra slot, charged once per class rather than per converted method (#18).
    static final int MAX_METHODS = 65535;

    static boolean exceedsMethodLimit(int originalMethods, int addedSoFar, int addedNow, boolean addsInitializer) {
        return originalMethods + addedSoFar + addedNow + (addsInitializer ? 1 : 0) > MAX_METHODS;
    }

    // Classes that a *base* entry should defer to because an active versioned override exists. Only an
    // archive that declares Multi-Release: true has overrides, and only a well-formed version directory
    // (>= 9, no leading zero, not META-INF) names one -- the JVM ignores the rest. Using the shared parser
    // and the manifest avoids excluding a base class for an inactive or invalid versioned entry (#5).
    static Set<String> versionedClasses(Map<String, byte[]> files) {
        var versioned = new HashSet<String>();
        java.util.jar.Manifest manifest;
        try {
            manifest = MultiReleaseArchive.manifest(files);
        } catch (IOException malformed) {
            return versioned;  // A malformed manifest is not a valid multi-release declaration.
        }
        if (!MultiReleaseArchive.enabled(manifest)) return versioned;
        for (String path : files.keySet()) {
            var entry = MultiReleaseArchive.versioned(path);
            if (entry != null && entry.path().endsWith(".class"))
                versioned.add(entry.path().substring(0, entry.path().length() - ".class".length()));
        }
        return versioned;
    }

    private static String classExclusion(ClassNode node, Map<String, String> exclusions, Set<String> versioned) {
        if (node.attrs != null || node.methods.stream().anyMatch(m -> m.attrs != null)
            || node.fields.stream().anyMatch(f -> f.attrs != null)
            || (node.recordComponents != null && node.recordComponents.stream().anyMatch(r -> r.attrs != null)))
            return "custom classfile attributes";
        if (isMixin(node.visibleAnnotations) || isMixin(node.invisibleAnnotations)) return "Mixin class";
        if ((node.access & ACC_INTERFACE) != 0) return "interface class";
        if (versioned.contains(node.name)) return "multi-release class";
        return exclusions.get(node.name);
    }

    private record SerialVersionPolicy(boolean protectedUid, boolean hasInitializer, Long originalUid) {
        private static final SerialVersionPolicy ANY_METHOD = new SerialVersionPolicy(false, false, null);

        boolean needsPin(MethodNode method) {
            return protectedUid && (!hasInitializer
                || (!method.name.startsWith("<") && (method.access & ACC_PRIVATE) == 0));
        }

        void requireCompatible(MethodNode method) throws MethodCompiler.Unsupported {
            if (needsPin(method) && originalUid == null)
                throw new MethodCompiler.Unsupported("native rewrite would change the default serialVersionUID");
        }

        void pinIfNeeded(ClassNode owner, List<Binding> bindings) {
            if (originalUid != null && bindings.stream().anyMatch(binding -> needsPin(binding.method))) {
                owner.fields.add(new FieldNode(ACC_PRIVATE | ACC_STATIC | ACC_FINAL | ACC_SYNTHETIC,
                    "serialVersionUID", "J", null, originalUid));
            }
        }
    }

    private static SerialVersionPolicy serialVersionPolicy(ClassNode node, ReferenceHierarchy hierarchy, boolean pinDefaultSerialUid) {
        if ((node.access & (ACC_ENUM | ACC_RECORD)) != 0) return SerialVersionPolicy.ANY_METHOD;
        var ancestry = hierarchy.serialization(node.superName, node.interfaces);
        if (ancestry == ReferenceHierarchy.Serialization.NON_SERIALIZABLE) return SerialVersionPolicy.ANY_METHOD;
        var uidFields = node.fields.stream().filter(field -> field.name.equals("serialVersionUID")).toList();
        if (uidFields.size() == 1) {
            var uid = uidFields.getFirst();
            int explicitUid = ACC_STATIC | ACC_FINAL;
            if (uid.desc.equals("J") && (uid.access & explicitUid) == explicitUid)
                return SerialVersionPolicy.ANY_METHOD;
        }
        // Pin the original default value only when a selected method would otherwise change it.
        boolean hasInitializer = node.methods.stream().anyMatch(method -> method.name.equals("<clinit>"));
        Long originalUid = pinDefaultSerialUid && ancestry == ReferenceHierarchy.Serialization.SERIALIZABLE && uidFields.isEmpty()
            && node.fields.size() < 65535 ? SerialUid.defaultValue(node) : null;
        return new SerialVersionPolicy(true, hasInitializer, originalUid);
    }

    private static MethodCompiler.Compilation compile(ClassNode node, MethodNode method, String symbol,
                AnalysisNative.Selection site, String utilitySection, ReferenceHierarchy hierarchy, Long flowSeed, Long stringSeed,
                byte[] stringShare, boolean customDynamic, CustomIntrinsics intrinsics)
            throws MethodCompiler.Unsupported {
        if (utilitySection != null)
            return MethodCompiler.compileWithBridges(node, method, symbol,
                "__attribute__((section(NATIVE_CODE_SECTION(\"" + utilitySection + "\")))) ", null, hierarchy, flowSeed, stringSeed, stringShare,
                customDynamic, intrinsics);
        if (site == null || !site.enabled())
            return MethodCompiler.compileWithBridges(node, method, symbol, "", null, hierarchy, flowSeed, stringSeed, stringShare,
                customDynamic, intrinsics);
        return MethodCompiler.compileWithBridges(node, method, symbol, site.rootAttribute(), site::lower, hierarchy,
            flowSeed, stringSeed, stringShare, customDynamic, intrinsics);
    }

    private static NativeConstructor.Plan constructorPlan(ClassNode owner, MethodNode method, boolean enabled)
            throws MethodCompiler.Unsupported {
        return enabled && method.name.equals(NativeConstructor.NAME) ? NativeConstructor.plan(owner, method) : null;
    }

    private static boolean selectedByVmRatio(String signature, long seed, int ratio) {
        if (ratio >= 100) return true;
        if (ratio <= 0) return false;
        var digest = Archive.sha256();
        digest.update(ByteBuffer.allocate(Long.BYTES).putLong(seed).array());
        digest.update(signature.getBytes(StandardCharsets.UTF_8));
        int bucket = Integer.remainderUnsigned(ByteBuffer.wrap(digest.digest()).getInt(), 100);
        return bucket < ratio;
    }

    /**
     * Picks which VM-eligible methods are virtualized when {@code --native-vm-ratio} is below 100.
     * Instead of a uniform random hash sample, it ranks the candidates by complexity (an instruction
     * count weighted by branch count) and keeps the top {@code ratio} percent, so a partial VM budget
     * covers the methods whose logic is worth hiding rather than whichever ones a hash happens to land
     * on. Returns {@code null} when every candidate is virtualized (ratio 100, or the VM is off), which
     * callers treat as select-all and which skips the scan and the scoring entirely at the default
     * ratio. The result is a pure function of the input classes and the seed, so protect, verify and
     * apply all derive the identical set and the build stays reproducible. Ties in complexity are
     * broken by a seeded per-method hash and then the signature, so the choice never depends on map
     * iteration order.
     */
    private static Set<String> vmSelection(Config config, Map<String, byte[]> files,
            Map<String, String> exclusions, Set<String> versioned) throws IOException {
        if (config.nativeVmSeed == null || config.nativeVmRatio >= 100) return null;
        if (config.nativeVmRatio <= 0) return Set.of();
        record Candidate(String name, long score, long rank) {}
        var candidates = new ArrayList<Candidate>();
        for (var file : files.entrySet()) {
            String entry = file.getKey();
            if (!applicationClass(entry)) continue;
            ClassNode node = readClass(entry, file.getValue());
            if (node == null || classExclusion(node, exclusions, versioned) != null) continue;
            for (MethodNode method : node.methods) {
                String name = node.name + "#" + method.name + method.desc;
                if (select(config, node, method, name) != Choice.INCLUDED) continue;
                if (!config.vmCandidate(node, method, name)) continue;
                MethodMetrics metrics = measure(method);
                candidates.add(new Candidate(name, (long) metrics.instructions() + 8L * metrics.branches(),
                    vmSelectionRank(name, config.nativeVmSeed)));
            }
        }
        if (candidates.isEmpty()) return Set.of();
        candidates.sort((a, b) -> {
            if (a.score() != b.score()) return Long.compare(b.score(), a.score());
            int rank = Long.compareUnsigned(a.rank(), b.rank());
            return rank != 0 ? rank : a.name().compareTo(b.name());
        });
        int target = (int) Math.round(candidates.size() * (config.nativeVmRatio / 100.0));
        var selected = new HashSet<String>();
        for (int i = 0; i < target; i++) selected.add(candidates.get(i).name());
        return selected;
    }

    private static long vmSelectionRank(String signature, long seed) {
        var digest = Archive.sha256();
        digest.update(ByteBuffer.allocate(Long.BYTES).putLong(seed ^ 0x53f0a1c7b29d6e4fL).array());
        digest.update(signature.getBytes(StandardCharsets.UTF_8));
        return ByteBuffer.wrap(digest.digest()).getLong();
    }

    /** True when {@code signature} is virtualized: no ratio filter (select-all), or in the chosen set. */
    private static boolean virtualizes(Set<String> vmSelection, String signature) {
        return vmSelection == null || vmSelection.contains(signature);
    }

    private static Choice select(Config config, ClassNode owner, MethodNode method, String signature) {
        if (config.jnic != null) {
            Choice choice = config.jnic.select(owner, method);
            if (choice != Choice.INCLUDED) return choice;
        } else if (!matches(config.includes, signature) && !config.selection.includes(owner, method)) {
            return Choice.OUTSIDE;
        }
        if (config.selection.excludes(owner, method)) return Choice.ANNOTATION;
        return matches(config.excludes, signature) ? Choice.EXCLUDED : Choice.INCLUDED;
    }

    private static boolean matches(List<Pattern> patterns, String method) {
        return patterns.stream().anyMatch(pattern -> pattern.matcher(method).matches());
    }

    private static boolean isMixin(List<AnnotationNode> annotations) {
        return annotations != null && annotations.stream()
            .anyMatch(annotation -> annotation.desc.equals("Lorg/spongepowered/asm/mixin/Mixin;"));
    }

    private static byte[] rewrite(ClassNode node, String loader, int id, List<Binding> bindings,
                                  SerialVersionPolicy serialization) {
        serialization.pinIfNeeded(node, bindings);
        for (Binding binding : bindings) {
            MethodNode method = binding.method;
            if (binding.constructor != null) {
                binding.constructor.rewrite(node, method);
                node.methods.addAll(binding.bridges);
                continue;
            }
            boolean initializer = method.name.equals(NativeInitializer.NAME);
            if (!initializer) method.access |= ACC_NATIVE;
            method.instructions.clear();
            method.tryCatchBlocks.clear();
            method.localVariables = null;
            method.visibleLocalVariableAnnotations = null;
            method.invisibleLocalVariableAnnotations = null;
            if (initializer) {
                var helper = new MethodNode(ACC_PRIVATE | ACC_STATIC | ACC_NATIVE | ACC_SYNTHETIC,
                    NativeInitializer.HELPER, NativeInitializer.DESCRIPTOR, null, null);
                node.methods.add(node.methods.indexOf(method) + 1, helper);
                method.instructions.add(new MethodInsnNode(INVOKESTATIC, node.name, helper.name, helper.desc, false));
                method.instructions.add(new InsnNode(RETURN));
                method.maxLocals = 0;
                method.maxStack = 0;
            }
            node.methods.addAll(binding.bridges);
        }
        MethodNode init = node.methods.stream().filter(method -> method.name.equals("<clinit>"))
            .findFirst().orElseGet(() -> {
                MethodNode method = new MethodNode(ACC_STATIC, "<clinit>", "()V", null, null);
                method.instructions.add(new InsnNode(RETURN));
                node.methods.add(method);
                return method;
            });
        InsnList register = new InsnList();
        register.add(new LdcInsnNode(Type.getObjectType(node.name)));
        register.add(new LdcInsnNode(id));
        register.add(new MethodInsnNode(INVOKESTATIC, loader, "register", "(Ljava/lang/Class;I)V", false));
        init.instructions.insert(register);
        init.maxStack = Math.max(init.maxStack, 2);
        ClassWriter writer = new ClassWriter(0);
        node.accept(writer);
        return writer.toByteArray();
    }

    static byte[] rewriteExpected(byte[] original, String loader, int index,
                                  Set<String> methodSignatures) throws IOException {
        return rewriteExpected(original, loader, index, methodSignatures, ReferenceHierarchy.EMPTY, null);
    }

    static byte[] rewriteExpected(byte[] original, String loader, int index,
                                  Set<String> methodSignatures, ReferenceHierarchy hierarchy) throws IOException {
        return rewriteExpected(original, loader, index, methodSignatures, hierarchy, null);
    }

    static byte[] rewriteExpected(byte[] original, String loader, int index,
                                  Set<String> methodSignatures, ReferenceHierarchy hierarchy, Long stringSeed) throws IOException {
        return rewriteExpected(original, loader, index, methodSignatures, hierarchy, stringSeed, false);
    }

    static byte[] rewriteExpected(byte[] original, String loader, int index,
                                  Set<String> methodSignatures, ReferenceHierarchy hierarchy, Long stringSeed,
                                  boolean customDynamic) throws IOException {
        return rewriteExpected(original, loader, index, methodSignatures, hierarchy, stringSeed, customDynamic, false);
    }

    static byte[] rewriteExpected(byte[] original, String loader, int index,
                                  Set<String> methodSignatures, ReferenceHierarchy hierarchy, Long stringSeed,
                                  boolean customDynamic, boolean outlineConstructors) throws IOException {
        return rewriteExpected(original, loader, index, methodSignatures, hierarchy, stringSeed, customDynamic,
            outlineConstructors, Set.of(), false);
    }

    static byte[] rewriteExpected(byte[] original, String loader, int index,
                                  Set<String> methodSignatures, ReferenceHierarchy hierarchy, Long stringSeed,
                                  boolean customDynamic, boolean outlineConstructors, Set<String> vmMethods,
                                  boolean pinDefaultSerialUid) throws IOException {
        ClassNode node = new ClassNode();
        new ClassReader(original).accept(node, 0);
        var serialization = serialVersionPolicy(node, hierarchy, pinDefaultSerialUid);
        var bindings = new ArrayList<Binding>();
        for (MethodNode method : node.methods) {
            if (!methodSignatures.contains(method.name + method.desc)) continue;
            try {
                serialization.requireCompatible(method);
                var constructor = constructorPlan(node, method, outlineConstructors);
                MethodNode body = constructor == null ? method : constructor.body();
                // The VM seed and interpreter mode affect native code, but not its JVM bridges.
                var bridges = vmMethods.contains(node.name + "#" + method.name + method.desc)
                    ? IntegerVm.compile(node, body, "verify_vm", 0, IntegerVm.Mode.STACK, stringSeed, null, hierarchy,
                        customDynamic).bridges()
                    : MethodCompiler.rebuildBridges(node, body, hierarchy, stringSeed, customDynamic);
                bindings.add(new Binding(method, "", "", bridges, constructor));
            } catch (MethodCompiler.Unsupported failure) {
                throw new IOException("Cannot reconstruct native rewrite for " + node.name + "#" + method.name + method.desc, failure);
            }
        }
        if (bindings.size() != methodSignatures.size())
            throw new IOException("Expected native method is absent from trusted class " + node.name);
        return rewrite(node, loader, index, bindings, serialization);
    }

    static byte[] runtime(String loader, String passphrase) throws IOException {
        try (InputStream input = NativeRuntime.class.getResourceAsStream("/" + RUNTIME + ".class")) {
            if (input == null) throw new IOException("Tool JAR is missing its runtime class");
            var writer = new ClassWriter(0);
            new ClassReader(input).accept(new ClassRemapper(writer, new SimpleRemapper(ASM9, Map.of(RUNTIME, loader))), 0);
            // Encrypt the loader's revealing string constants, keyed by its per-build name, so the
            // packaged bytecode does not spell out the resource scheme. Done after the rename so the
            // key matches the loader's run-time class name, and before the caller hashes these bytes
            // into the payload key, so the loader-binding check still passes.
            return LoaderObfuscation.encryptStrings(writer.toByteArray(), loader, passphrase);
        }
    }

    private static void appendRegistrations(StringBuilder source, StringBuilder dispatch,
                                            List<Binding> bindings, int index,
                                            RegistrationMetadata.Resource metadata, boolean bound) {
        for (Binding binding : bindings) source.append(binding.c);
        source.append("static void *const class_").append(index).append("[] = {\n");
        for (Binding binding : bindings) {
            source.append("    (void *)").append(binding.symbol).append(",\n");
        }
        source.append("};\n");
        String key = "";
        if (metadata.keyWords() != null) {
            String name = "registration_key_" + index;
            // Same key-material layout as string literals: NDBG_SK places it where the post-link seal
            // folds in the anti-debug code hash, so chacha_init's runtime fold cancels on an intact
            // build (and a patched detector garbles the registration table too).
            source.append("NDBG_SK static const volatile uint32_t ").append(name)
                .append("[] = {").append(metadata.keyWords()).append("};\n");
            key = ", " + name;
        }
        if (!bound) {
            var digest = HexFormat.ofDelimiter(", ").withPrefix("0x").formatHex(Archive.sha256().digest(metadata.bytes()));
            source.append("static const unsigned char class_digest_").append(index)
                .append("[] = {").append(digest).append("};\n\n");
        }
        String digestCheck = bound ? "check_registration_digest(index, actual_digest)"
            : "memcmp(actual_digest, class_digest_" + index + ", 32) == 0";
        dispatch.append("    case ").append(index).append(":\n")
            .append("        if (").append(digestCheck)
            .append(" && register_methods(env, owner, metadata, class_").append(index).append(", ")
            .append(bindings.size()).append(key).append(") == JNI_OK) return;\n")
            .append("        break;\n");
    }

    private static void appendStringShareInstaller(StringBuilder source, String loader, byte[] share) {
        String digest = HexFormat.ofDelimiter(", ").withPrefix("0x").formatHex(Archive.sha256().digest(share));
        source.append("""
            static int string_share_ready;

            JNIEXPORT void JNICALL %s(JNIEnv *env, jclass owner,
                                                                jbyteArray share, jbyteArray digest) {
                (void)owner;
                unsigned char data[32], actual_digest[32];
                static const unsigned char expected[] = {%s};
                if (string_share_ready || share == NULL || digest == NULL
                    || (*env)->GetArrayLength(env, share) != 32 || (*env)->GetArrayLength(env, digest) != 32)
                    goto invalid;
                (*env)->GetByteArrayRegion(env, digest, 0, 32, (jbyte *)actual_digest);
                if ((*env)->ExceptionCheck(env)) return;
                if (memcmp(actual_digest, expected, 32) != 0) goto invalid;
                (*env)->GetByteArrayRegion(env, share, 0, 32, (jbyte *)data);
                if ((*env)->ExceptionCheck(env)) return;
                for (int i = 0; i < 8; i++) {
                    const unsigned char *p = data + 4 * i;
                    chacha_archive_share[i] = (uint32_t)p[0] | (uint32_t)p[1] << 8
                        | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
                }
                chacha_clear(data, sizeof data);
                // The runtime class initializer publishes this before any class is registered.
                string_share_ready = 1;
                return;
            invalid: {
                    jclass error = (*env)->FindClass(env, "java/lang/UnsatisfiedLinkError");
                    if (error != NULL) (*env)->ThrowNew(env, error, "Invalid native string material");
                }
            }

            """.formatted(stringShareExport(loader), digest));
    }

    private static String registrationSupport(boolean masked) {
        String read = masked ? RegistrationMetadata.readMaskedInC() : """
            jsize length = (*env)->GetArrayLength(env, metadata);
            jbyte *data = (*env)->GetByteArrayElements(env, metadata, NULL);
            if (data == NULL) return JNI_ERR;
            unsigned char *cursor = (unsigned char *)data;
            """;
        String release = masked ? "chacha_clear(data, length); free(data);"
            : "(*env)->ReleaseByteArrayElements(env, metadata, data, JNI_ABORT);";
        return """
            #include <stdlib.h>

            static char *registration_string(unsigned char **cursor, const unsigned char *end) {
                unsigned char *field = *cursor;
                size_t remaining = (size_t)(end - field);
                if (remaining < 3) return NULL;
                size_t length = ((size_t)field[0] << 8) | field[1];
                if (length == 0 || length > remaining - 3 || field[2 + length] != 0
                        || memchr(field + 2, 0, length) != NULL) return NULL;
                *cursor = field + length + 3;
                return (char *)(field + 2);
            }

            static jint register_methods(JNIEnv *env, jclass owner, jbyteArray metadata,
                                         void *const *functions, jint count%s) {
            %s    const unsigned char *end = (unsigned char *)data + length;
                JNINativeMethod *methods = calloc((size_t)count, sizeof *methods);
                if (methods == NULL) {
                    %s
                    return JNI_ERR;
                }
                jint status = JNI_ERR;
                for (jint i = 0; i < count; ++i) {
                    methods[i].name = registration_string(&cursor, end);
                    methods[i].signature = registration_string(&cursor, end);
                    if (methods[i].name == NULL || methods[i].signature == NULL) goto cleanup;
                    methods[i].fnPtr = functions[i];
                }
                if (cursor == end) status = (*env)->RegisterNatives(env, owner, methods, count);
            cleanup:
                %s
                free(methods);
                return status;
            }

            """.formatted(masked ? ", const volatile uint32_t *key" : "", read.indent(4), release, release);
    }

    static String registrationExport(String loader, boolean bound) {
        return "Java_" + jniMangle(loader) + "_" + (bound ? AnalysisRuntime.REGISTER : "register0");
    }

    static String stringShareExport(String loader) {
        return "Java_" + jniMangle(loader) + "_installStringShare0";
    }

    private static String jniMangle(String name) {
        return name.replace("_", "_1").replace('/', '_');
    }
}
