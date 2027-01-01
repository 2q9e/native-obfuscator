package dev.nativeobfuscator;

import dev.nativeobfuscator.translate.NativeInitializer;
import dev.nativeobfuscator.translate.NativeConstructor;
import dev.nativeobfuscator.translate.NativeStrings;
import dev.nativeobfuscator.translate.ReferenceHierarchy;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.ClassNode;

import static org.objectweb.asm.Opcodes.ACC_NATIVE;
import static org.objectweb.asm.Opcodes.ACC_PUBLIC;
import static org.objectweb.asm.Opcodes.ACC_STATIC;
import static org.objectweb.asm.Opcodes.ASM9;
import static org.objectweb.asm.Opcodes.INVOKESTATIC;

final class Workflow {
    private static final Pattern NATIVE_LIBRARY = Pattern.compile(
        "^META-INF/(Runtime[0-9a-f]{32})/"
            + "((?:x86_64|aarch64)-(?:linux|windows|macos))/"
            + "(libprotected\\.(?:so|dylib)|protected\\.dll)$");
    // The registration directory segment is a per-build 16-hex token (derived from the loader class
    // name); captured as group(2) and checked against NativeStrings#registrationDirName below.
    private static final Pattern REGISTRATION = Pattern.compile(
        "^META-INF/(Runtime[0-9a-f]{32})/([0-9a-f]{16})/(0|[1-9][0-9]*)\\.bin$");
    private static final Pattern RESOURCE_NAMESPACE = Pattern.compile("^META-INF/Runtime[0-9a-f]{32}/");
    private static final int REGISTRATION_LIMIT = 16 * 1024 * 1024;

    private Workflow() {}

    record VerificationReport(boolean structurallyValid, boolean runtimeEquivalenceVerified,
                              String originalSha256, String stagedSha256,
                              int nativeLibraryCount, List<String> nativeTargets,
                              List<String> expectedMethods, List<String> verifiedMethods,
                              List<String> expectedGeneratedClasses, List<String> errors,
                              AnalysisVerification.Report analysis,
                              List<AnalysisNativeVerification.TargetEvidence> nativeHelpers) {
        VerificationReport {
            nativeHelpers = List.copyOf(nativeHelpers);
            nativeTargets = List.copyOf(nativeTargets);
            expectedMethods = List.copyOf(expectedMethods);
            verifiedMethods = List.copyOf(verifiedMethods);
            expectedGeneratedClasses = List.copyOf(expectedGeneratedClasses);
            errors = List.copyOf(errors);
        }
    }

    record PromotionResult(String status, String release, String sha256, String backup) {}

    static VerificationReport verify(Path originalJar, Path stagedJar,
                                     Set<String> expectedNativeMethods,
                                     Set<String> expectedTargets) throws IOException, InterruptedException {
        return verify(originalJar, stagedJar, expectedNativeMethods, expectedTargets, 0, 0);
    }

    static VerificationReport verify(Path originalJar, Path stagedJar,
                                     Set<String> expectedNativeMethods, Set<String> expectedTargets,
                                     int paddingCount, long paddingSeed) throws IOException, InterruptedException {
        return verify(originalJar, stagedJar, expectedNativeMethods, expectedTargets, paddingCount, paddingSeed, 0, 0);
    }

    static VerificationReport verify(Path originalJar, Path stagedJar,
                                     Set<String> expectedNativeMethods, Set<String> expectedTargets,
                                     int paddingCount, long paddingSeed, int markers, long markerSeed)
            throws IOException, InterruptedException {
        return verify(originalJar, stagedJar, expectedNativeMethods, expectedTargets, paddingCount, paddingSeed,
            markers, markerSeed, AnalysisConfig.OFF, null);
    }

    static VerificationReport verify(Path originalJar, Path stagedJar,
                                     Set<String> expectedNativeMethods,
                                     Set<String> expectedTargets,
                                     int paddingCount, long paddingSeed, int markers, long markerSeed,
                                     AnalysisConfig analysis, String clang) throws IOException, InterruptedException {
        return verify(originalJar, stagedJar, expectedNativeMethods, expectedTargets, paddingCount, paddingSeed,
            markers, markerSeed, analysis, clang, List.of());
    }

    static VerificationReport verify(Path originalJar, Path stagedJar,
                                     Set<String> expectedNativeMethods, Set<String> expectedTargets,
                                     int paddingCount, long paddingSeed, int markers, long markerSeed,
                                     AnalysisConfig analysis, String clang, List<Path> hierarchyJars)
            throws IOException, InterruptedException {
        return verify(originalJar, stagedJar, expectedNativeMethods, expectedTargets, paddingCount, paddingSeed,
            markers, markerSeed, analysis, clang, hierarchyJars, Map.of());
    }

    static VerificationReport verify(Path originalJar, Path stagedJar,
                                     Set<String> expectedNativeMethods, Set<String> expectedTargets,
                                     int paddingCount, long paddingSeed, int markers, long markerSeed,
                                     AnalysisConfig analysis, String clang, List<Path> hierarchyJars,
                                     Map<String, String> classPaths)
            throws IOException, InterruptedException {
        return verify(originalJar, stagedJar, expectedNativeMethods, expectedTargets, paddingCount, paddingSeed,
            markers, markerSeed, analysis, clang, hierarchyJars, classPaths, JvmTransforms.OFF);
    }

    static VerificationReport verify(Path originalJar, Path stagedJar,
                                     Set<String> expectedNativeMethods, Set<String> expectedTargets,
                                     int paddingCount, long paddingSeed, int markers, long markerSeed,
                                     AnalysisConfig analysis, String clang, List<Path> hierarchyJars,
                                     Map<String, String> classPaths, JvmTransforms jvmTransforms)
            throws IOException, InterruptedException {
        return verify(originalJar, stagedJar, expectedNativeMethods, expectedTargets, paddingCount, paddingSeed,
            markers, markerSeed, analysis, clang, hierarchyJars, classPaths, jvmTransforms, false, null);
    }

    static VerificationReport verify(Path originalJar, Path stagedJar, Set<String> expectedNativeMethods,
                                     Set<String> expectedTargets, int paddingCount, long paddingSeed,
                                     int markers, long markerSeed, AnalysisConfig analysis, String clang,
                                     List<Path> hierarchyJars, Map<String, String> classPaths,
                                     JvmTransforms jvmTransforms, boolean nativeBundle, Long nativeStringSeed)
            throws IOException, InterruptedException {
        return verify(originalJar, stagedJar, expectedNativeMethods, expectedTargets, paddingCount, paddingSeed,
            markers, markerSeed, analysis, clang, hierarchyJars, classPaths, jvmTransforms, nativeBundle,
            nativeStringSeed, false, null, false, null, Set.of(), false, ApplicationProfile.JAVA, false);
    }

    static VerificationReport verify(Path originalJar, Path stagedJar, Set<String> expectedNativeMethods,
                                     Set<String> expectedTargets, int paddingCount, long paddingSeed,
                                     int markers, long markerSeed, AnalysisConfig analysis, String clang,
                                     List<Path> hierarchyJars, Map<String, String> classPaths,
                                     JvmTransforms jvmTransforms, boolean nativeBundle, Long nativeStringSeed,
                                     boolean customDynamic, byte[] vmPolicy, boolean outlineConstructors, byte[] intrinsicPolicy,
                                     Set<String> expectedVmMethods, boolean pinDefaultSerialUid, ApplicationProfile applicationProfile,
                                     boolean minecraftKeepEntrypoints)
            throws IOException, InterruptedException {
        if (markers < 0 || markers > 1000) throw new IllegalArgumentException("markers must be between 0 and 1000");
        Path original = verificationFile(originalJar, "Original JAR");
        Path staged = verificationFile(stagedJar, "Staged JAR");
        if (original.equals(staged))
            throw new IOException("Original and staged JAR must be different files");

        String originalHash = sha256(original);
        String stagedHash = sha256(staged);
        var errors = new ArrayList<String>();
        ApplicationArchives.NativeLayout archiveLayout;
        Map<String, byte[]> outer;
        Map<String, byte[]> originalEntries;
        Map<String, byte[]> stagedEntries;
        Archive.Layout originalLayout;
        Archive.Layout stagedLayout;
        Map<String, String> fabric;
        JvmTransforms.Candidates jvmCandidates;
        byte[] watermark;
        Map<String, byte[]> metadataDecoys;
        ReferenceHierarchy hierarchy;
        try {
            var archive = Archive.readWithLayout(original);
            archiveLayout = ApplicationArchives.nativeLayout(archive.entries().keySet());
            outer = ClassPaths.remap(archive.entries(), classPaths, applicationProfile);
            originalEntries = archiveLayout.application(outer);
            originalLayout = archive.layout();
            fabric = FabricExclusions.effectiveNativeKeeps(applicationProfile.nativeKeeps(originalEntries),
                minecraftKeepEntrypoints);
            jvmCandidates = jvmTransforms.candidates(originalEntries, applicationProfile);
            watermark = JarWatermark.plan(outer, jvmTransforms.watermark());
            metadataDecoys = jvmTransforms.decoyResources(originalEntries.keySet());
            hierarchy = Protector.referenceHierarchy(originalEntries, hierarchyJars);
        } catch (IOException failure) {
            return verification(originalHash, stagedHash, expectedNativeMethods,
                List.of(), 0, List.of(), Set.of(), List.of("Original JAR: " + failure.getMessage()), null, List.of());
        }
        try {
            var limits = AnalysisVerification.archiveLimits(analysis);
            var archive = analysis.enabled() ? Archive.readWithLayout(staged, (entry, bytes) -> {
                if (archiveLayout.owns(entry)) limits.accept(entry.substring(archiveLayout.prefix().length()), bytes);
            })
                : Archive.readWithLayout(staged);
            archiveLayout.verifyOuter(outer, archive.entries(), errors);
            stagedEntries = archiveLayout.application(archive.entries());
            NativePayloadFormat.requireImages(stagedEntries.keySet());
            stagedLayout = archive.layout();
        } catch (IOException failure) {
            return verification(originalHash, stagedHash, expectedNativeMethods,
                List.of(), 0, List.of(), Set.of(), List.of("Staged JAR: " + failure.getMessage()), null, List.of());
        }
        var bundlePaths = stagedEntries.keySet().stream()
            .filter(name -> RESOURCE_NAMESPACE.matcher(name).find() && name.endsWith("/" + NativeBundle.NAME))
            .toList();
        if (bundlePaths.size() != (nativeBundle ? 1 : 0))
            errors.add("Unexpected native bundle count: " + bundlePaths.size());
        if (nativeBundle && bundlePaths.size() == 1) {
            String bundlePath = bundlePaths.getFirst();
            String root = bundlePath.substring(0, bundlePath.length() - NativeBundle.NAME.length());
            if (stagedEntries.keySet().stream().anyMatch(name -> NATIVE_LIBRARY.matcher(name).matches()))
                errors.add("Separate native libraries are present in a bundled archive");
            try {
                var expanded = NativeBundle.read(stagedEntries.get(bundlePath));
                stagedEntries = new LinkedHashMap<>(stagedEntries);
                for (var entry : expanded.entrySet()) {
                    String name = root + entry.getKey();
                    if (!NATIVE_LIBRARY.matcher(name).matches() || stagedEntries.putIfAbsent(name, entry.getValue()) != null)
                        errors.add("Unexpected native bundle entry " + name);
                }
            } catch (IOException failure) {
                errors.add("Invalid native bundle: " + failure.getMessage());
            }
        }
        if (!sha256(original).equals(originalHash))
            errors.add("Original JAR changed during verification");
        if (!sha256(staged).equals(stagedHash))
            errors.add("Staged JAR changed during verification");
        if (watermark != null && !Arrays.equals(watermark, stagedEntries.get(JarWatermark.ENTRY)))
            errors.add("Missing or unexpected release watermark");
        for (var decoy : metadataDecoys.entrySet()) {
            if (!Arrays.equals(decoy.getValue(), stagedEntries.get(decoy.getKey())))
                errors.add("Missing or unexpected metadata decoy resource: " + decoy.getKey());
        }
        var storedOriginalNestedJars = originalLayout.storedNestedJars();
        var storedStagedNestedJars = stagedLayout.storedNestedJars();
        var nestedJars = new TreeSet<>(storedOriginalNestedJars);
        nestedJars.addAll(storedStagedNestedJars);
        for (String name : nestedJars) {
            if (storedOriginalNestedJars.contains(name) != storedStagedNestedJars.contains(name))
                errors.add("Unexpected compression method for nested JAR " + name);
        }
        if (!originalLayout.unpackComments().equals(stagedLayout.unpackComments()))
            errors.add("Nested JAR unpack metadata differs from the input layout");

        var generation = FilePadding.generate(originalEntries, paddingCount, paddingSeed, expectedNativeMethods, hierarchy,
            customDynamic, outlineConstructors, nativeStringSeed, expectedVmMethods, pinDefaultSerialUid, fabric);
        var layout = analysis.enabled() ? AnalysisNames.from(originalEntries, analysis.seed()) : null;
        var utilities = AnalysisDecoys.generate(originalEntries, analysis.decoyMethods(), analysis.seed(),
            generation.classes().keySet(), layout, fabric.keySet());
        var generatedEntries = new LinkedHashMap<>(generation.classes());
        generatedEntries.putAll(utilities.classes());
        var generatedMethods = new HashSet<>(generation.nativeMethods().keySet());
        generatedMethods.addAll(utilities.nativeMethods().keySet());
        for (String name : generatedEntries.keySet()) {
            if (!stagedEntries.containsKey(name)) errors.add("Missing expected generated class " + name);
        }
        Set<String> originalNative = nativeMethods(originalEntries, errors, "Original");
        Set<String> stagedNative = nativeMethods(stagedEntries, errors, "Staged");
        var addedNative = new TreeSet<>(stagedNative);
        addedNative.removeAll(originalNative);
        var expected = new TreeSet<>(expectedNativeMethods);
        if (!expected.containsAll(generatedMethods))
            errors.add("Expected method plan omits required generated native methods");
        if (expected.isEmpty()) errors.add("No eligible methods were supplied for coverage verification");
        if (analysis.enabled() && generatedMethods.containsAll(expected))
            errors.add("Analysis resistance requires a supported application method");
        var expectedByClass = new LinkedHashMap<String, Set<String>>();
        for (String method : expected) {
            int separator = method.indexOf('#');
            if (separator <= 0) {
                errors.add("Invalid expected method signature: " + method);
            } else {
                String path = method.substring(0, separator) + ".class";
                expectedByClass.computeIfAbsent(path, ignored -> new TreeSet<>()).add(method.substring(separator + 1));
                if (generatedEntries.containsKey(path) && !generatedMethods.contains(method))
                    errors.add("Expected method plan includes an unplanned generated native method: " + method);
            }
        }
        var trustedEntries = new LinkedHashMap<>(originalEntries);
        trustedEntries.putAll(generatedEntries);
        var expectedIndices = new LinkedHashMap<String, Integer>();
        for (String entry : trustedEntries.keySet()) {
            if (expectedByClass.containsKey(entry)) expectedIndices.put(entry, expectedIndices.size());
        }
        var module = ModuleArchives.layout(originalEntries);
        for (var entry : originalEntries.entrySet()) {
            byte[] updated = stagedEntries.get(entry.getKey());
            if (DebugMetadata.isGradleCache(entry.getKey())) {
                if (updated != null) errors.add("Unexpected Gradle compiler cache: " + entry.getKey());
            } else if (updated == null) {
                errors.add("Missing original JAR entry " + entry.getKey());
            } else if (!expectedByClass.containsKey(entry.getKey())) {
                byte[] trusted = entry.getValue();
                if (entry.getKey().endsWith(".class")) {
                    if (module.descriptors().contains(entry.getKey())) continue;
                    try {
                        trusted = DebugMetadata.stripClass(entry.getKey(), trusted, fabric);
                        if (jvmCandidates.entries().contains(entry.getKey())) trusted = jvmTransforms.apply(entry.getKey(), trusted, jvmCandidates.archiveNames()).bytes();
                    } catch (IOException invalid) {
                        errors.add("Original JAR: " + invalid.getMessage());
                        continue;
                    }
                }
                if (!Arrays.equals(trusted, updated))
                    errors.add("Unexpected modification to original JAR entry " + entry.getKey());
            }
        }
        var expectedNative = new HashSet<String>();
        String initializer = "#" + NativeInitializer.NAME + NativeInitializer.DESCRIPTOR;
        String constructor = "#" + NativeConstructor.NAME + "(";
        for (String method : expected) {
            String nativeMethod = method.endsWith(initializer)
                ? method.substring(0, method.length() - initializer.length()) + "#"
                    + NativeInitializer.HELPER + NativeInitializer.DESCRIPTOR
                : outlineConstructors && method.contains(constructor)
                    ? method.replace(constructor, "#" + NativeConstructor.HELPER + "(") : method;
            expectedNative.add(nativeMethod);
            if (!stagedNative.contains(nativeMethod))
                errors.add("Selected method has no native implementation in staged JAR: " + method);
            if (!addedNative.contains(nativeMethod))
                errors.add("Selected method was already native or is absent from the staged JAR: " + method);
        }
        for (String method : addedNative) {
            if (!expectedNative.contains(method))
                errors.add("Unexpected method became native: " + method);
        }

        var runtimeIds = new TreeSet<String>();
        var registrationIds = new TreeSet<String>();
        var libraryRuntimeIds = new TreeSet<String>();
        var registrationResources = new LinkedHashMap<String, Map<Integer, byte[]>>();
        var librariesByTarget = new LinkedHashMap<String, String>();
        int registrationCount = 0;
        for (var entry : stagedEntries.entrySet()) {
            Matcher runtime = ModuleArchives.RUNTIME_CLASS.matcher(entry.getKey());
            if (runtime.matches()) {
                String id = runtime.group(1);
                if (module.isGeneratedLoader(entry.getKey(), id)) runtimeIds.add(id);
                // A class that merely shares the Runtime<hash> simple name in another package is an
                // application class, not the generated loader. Only flag one the tool did not carry over
                // from the original input, so an ordinary app class with such a name is preserved (#15).
                else if (!originalEntries.containsKey(entry.getKey()))
                    errors.add("Generated runtime has an unexpected module package: " + entry.getKey());
            }

            Matcher registration = REGISTRATION.matcher(entry.getKey());
            if (registration.matches()) {
                String runtimeId = registration.group(1);
                if (!registration.group(2).equals(NativeStrings.registrationDirName(runtimeId))) {
                    errors.add("Unexpected resource in generated runtime namespace: " + entry.getKey());
                } else {
                    registrationIds.add(runtimeId);
                    registrationCount++;
                    if (entry.getValue().length == 0 || entry.getValue().length > REGISTRATION_LIMIT)
                        errors.add("Invalid registration resource size: " + entry.getKey());
                    try {
                        int index = Integer.parseInt(registration.group(3));
                        Map<Integer, byte[]> resources =
                            registrationResources.computeIfAbsent(runtimeId, ignored -> new LinkedHashMap<>());
                        if (resources.putIfAbsent(index, entry.getValue()) != null)
                            errors.add("Duplicate registration index " + index + " for " + runtimeId);
                    } catch (NumberFormatException failure) {
                        errors.add("Invalid registration index in " + entry.getKey());
                    }
                }
            }

            Matcher library = NATIVE_LIBRARY.matcher(entry.getKey());
            if (!library.matches()) {
                if (RESOURCE_NAMESPACE.matcher(entry.getKey()).find()
                    && (entry.getKey().endsWith(".so") || entry.getKey().endsWith(".dll")
                        || entry.getKey().endsWith(".dylib")))
                    errors.add("Unrecognized native library path: " + entry.getKey());
                continue;
            }
            String runtimeId = library.group(1);
            libraryRuntimeIds.add(runtimeId);
            String target = library.group(2);
            String filename = library.group(3);
            NativeTarget nativeTarget = NativeTarget.parse(target);
            if (!nativeTarget.file.equals(filename))
                errors.add("Native library name does not match target " + target);
            try {
                NativeImage.executableBytes(entry.getValue(), nativeTarget);
                String loader = module.loader(runtimeId);
                if (nativeStringSeed != null)
                    NativeExports.requireFunction(entry.getValue(), nativeTarget, Protector.stringShareExport(loader));
                if (!analysis.enabled()) {
                    NativeExports.requireFunction(entry.getValue(), nativeTarget, Protector.registrationExport(loader, false));
                }
            } catch (IOException invalid) {
                errors.add("Invalid native library for " + target + ": " + invalid.getMessage());
            }
            if (librariesByTarget.putIfAbsent(target, entry.getKey()) != null)
                errors.add("Duplicate native library target " + target);
            byte[] sidecar = stagedEntries.get(entry.getKey() + ".sha256");
            if (sidecar == null || sidecar.length != 64) {
                errors.add("Missing or invalid SHA-256 sidecar for " + entry.getKey());
            } else {
                String recorded = new String(sidecar, StandardCharsets.US_ASCII);
                String actual = sha256(entry.getValue());
                if (!recorded.matches("[0-9a-f]{64}") || !recorded.equals(actual))
                    errors.add("Native library checksum mismatch for " + entry.getKey());
            }
            if (!runtimeId.matches("Runtime[0-9a-f]{32}"))
                errors.add("Invalid generated runtime id for " + entry.getKey());
        }

        if (runtimeIds.size() != 1)
            errors.add("Expected exactly one generated native runtime class, found " + runtimeIds.size());
        if (registrationCount == 0)
            errors.add("No native registration resources were found");
        if (librariesByTarget.isEmpty())
            errors.add("No packaged native libraries were found");
        for (String runtimeId : registrationIds) {
            if (!runtimeIds.contains(runtimeId))
                errors.add("Registration resources do not match a generated runtime class");
        }
        for (String runtimeId : libraryRuntimeIds) {
            if (!runtimeIds.contains(runtimeId))
                errors.add("Native libraries do not match a generated runtime class");
        }
        for (String target : expectedTargets) {
            if (!librariesByTarget.containsKey(target))
                errors.add("Missing native library for target " + target);
        }
        for (String target : librariesByTarget.keySet()) {
            if (!expectedTargets.isEmpty() && !expectedTargets.contains(target))
                errors.add("Unexpected packaged native target " + target);
        }

        AnalysisVerification.Report analysisReport = null;
        List<AnalysisNativeVerification.TargetEvidence> nativeHelpers = List.of();
        if (runtimeIds.size() == 1) {
            String runtimeId = runtimeIds.first();
            String loader = module.loader(runtimeId);
            String runtimePath = loader + ".class";
            var packages = ModuleArchives.newPackages(loader, generatedEntries.keySet());
            for (String path : module.descriptors()) {
                byte[] trusted = module.addPackages(path, originalEntries.get(path), packages);
                if (!Arrays.equals(DebugMetadata.stripClass(path, trusted, fabric), stagedEntries.get(path)))
                    errors.add("Module descriptor does not match trusted build inputs: " + path);
            }
            byte[] runtimeBytes = stagedEntries.get(runtimePath);
            if (runtimeBytes == null) {
                errors.add("Generated runtime class is missing: " + runtimePath);
            } else {
                verifyRuntimeClass(runtimeBytes, loader, analysis.enabled(), errors);
                // Staging accepts only self-contained components. Keep the trusted byte comparison strict.
                byte[] trustedRuntime = analysis.enabled() ? AnalysisRuntime.loader(loader) : Protector.runtime(loader, null);
                if (!sameClass(DebugMetadata.stripClass(runtimePath, trustedRuntime, fabric), runtimeBytes))
                    errors.add("Generated runtime class does not match trusted implementation");
                verifyRegistrations(stagedEntries, runtimeId, loader, addedNative,
                    registrationResources, nativeStringSeed, errors);
            }
            String resourceRoot = "META-INF/" + runtimeId + "/";
            String vmOptionsPath = resourceRoot + Protector.VM_OPTIONS;
            if (!Arrays.equals(stagedEntries.get(vmOptionsPath), vmPolicy))
                errors.add("Missing, unexpected or mismatched staged VM options");
            String intrinsicOptionsPath = resourceRoot + Protector.INTRINSIC_OPTIONS;
            if (!Arrays.equals(stagedEntries.get(intrinsicOptionsPath), intrinsicPolicy))
                errors.add("Missing, unexpected or mismatched staged intrinsic options");
            String sharePath = resourceRoot + NativeStrings.shareResourceName(runtimeId);
            if (nativeStringSeed != null && !Arrays.equals(stagedEntries.get(sharePath),
                    NativeStrings.archiveShare(runtimeId, nativeStringSeed)))
                errors.add("Missing or mismatched native string material");
            String manifestClass = AnalysisRuntime.manifestClass(loader) + ".class";
            Set<String> allowedAnalysisResources = Set.of();
            if (analysis.enabled()) {
                var utilitySections = AnalysisUtilitySections.names(utilities, layout);
                byte[] actualManifestClass = stagedEntries.get(manifestClass);
                if (originalEntries.containsKey(manifestClass) || actualManifestClass == null
                    || !sameClass(DebugMetadata.stripClass(manifestClass, AnalysisRuntime.manifest(loader), fabric),
                        actualManifestClass))
                    errors.add("Generated analysis manifest class does not match trusted implementation");
                var verified = AnalysisVerification.verify(analysis, loader, resourceRoot, stagedEntries, librariesByTarget,
                    registrationResources.getOrDefault(runtimeId, Map.of()), utilitySections, layout, errors);
                analysisReport = verified.report();
                allowedAnalysisResources = verified.allowedEntries();
                nativeHelpers = AnalysisNativeVerification.verify(analysis, layout, originalEntries, expected, runtimeId,
                    stagedEntries, librariesByTarget, errors, clang);
            }
            String markerPath = resourceRoot + "markers.txt";
            byte[] actualMarkers = stagedEntries.get(markerPath);
            if (markers > 0) {
                if (actualMarkers == null) errors.add("Missing expected marker resource " + markerPath);
                else if (!Arrays.equals(actualMarkers, Protector.markers(runtimeId, markers, markerSeed)))
                    errors.add("Marker resource does not match trusted build inputs: " + markerPath);
            }
            for (var ownerPlan : expectedByClass.entrySet()) {
                String classEntry = ownerPlan.getKey();
                byte[] trusted = trustedEntries.get(classEntry);
                if (trusted == null) {
                    errors.add("Expected native owner is absent from trusted build inputs: " + classEntry);
                    continue;
                }
                byte[] actual = stagedEntries.get(classEntry);
                if (actual == null) continue;
                try {
                    byte[] rewritten = Protector.rewriteExpected(trusted,
                        loader, expectedIndices.get(classEntry), ownerPlan.getValue(), hierarchy,
                        nativeStringSeed, customDynamic, outlineConstructors, expectedVmMethods, pinDefaultSerialUid);
                    byte[] expectedClass = DebugMetadata.stripClass(classEntry, rewritten, fabric);
                    if (jvmCandidates.entries().contains(classEntry)) expectedClass = jvmTransforms.apply(classEntry, expectedClass, jvmCandidates.archiveNames()).bytes();
                    if (!sameClass(expectedClass, actual))
                        errors.add("Selected class does not match trusted build inputs: " + classEntry);
                } catch (IOException | RuntimeException invalid) {
                    errors.add("Selected class does not match trusted build inputs: " + classEntry);
                }
            }
            for (String name : stagedEntries.keySet()) {
                if (originalEntries.containsKey(name) || generatedEntries.containsKey(name)
                        || metadataDecoys.containsKey(name)) continue;
                if (watermark != null && name.equals(JarWatermark.ENTRY)) continue;
                if (name.equals(runtimePath)) continue;
                if (analysis.enabled() && name.equals(manifestClass)) continue;
                boolean knownResource = REGISTRATION.matcher(name).matches()
                    || NATIVE_LIBRARY.matcher(name).matches()
                    || name.endsWith(".sha256") && stagedEntries.containsKey(name.substring(0, name.length() - 7))
                        && NATIVE_LIBRARY.matcher(name.substring(0, name.length() - 7)).matches()
                    || nativeBundle && name.equals(resourceRoot + NativeBundle.NAME)
                    || nativeStringSeed != null && name.equals(sharePath)
                    || vmPolicy != null && name.equals(vmOptionsPath)
                    || intrinsicPolicy != null && name.equals(intrinsicOptionsPath)
                    || markers > 0 && name.equals(markerPath)
                    || allowedAnalysisResources.contains(name);
                if (!name.startsWith(resourceRoot) || !knownResource)
                    errors.add("Unexpected added JAR entry " + name);
            }
        }

        return verification(originalHash, stagedHash, expected,
            new ArrayList<>(addedNative), librariesByTarget.size(),
            new ArrayList<>(librariesByTarget.keySet()), generatedEntries.keySet(), errors, analysisReport, nativeHelpers);
    }

    private static boolean sameClass(byte[] expected, byte[] actual) {
        try {
            byte[] canonical = canonicalClass(expected);
            // Equal bytes already passed the same parse and canonicalization above.
            return Arrays.equals(expected, actual) || Arrays.equals(canonical, canonicalClass(actual));
        } catch (RuntimeException malformed) {
            return false;
        }
    }

    private static byte[] canonicalClass(byte[] bytes) {
        var node = new ClassNode();
        new ClassReader(bytes).accept(node, 0);
        var writer = new org.objectweb.asm.ClassWriter(0);
        node.accept(writer);
        return writer.toByteArray();
    }

    static void publishStage(Path candidate, Path staged, VerificationReport verification) throws IOException {
        if (!verification.structurallyValid())
            throw new IllegalArgumentException("Staged verification did not pass");
        if (!sha256(candidate).equals(verification.stagedSha256()))
            throw new IOException("Candidate JAR changed after staged verification");
        atomicMove(candidate, staged);
    }

    @FunctionalInterface
    interface TemporaryFile {
        Path create(Path directory, String prefix, String suffix) throws IOException;
    }

    static PromotionResult apply(Path stagedJar, Path releaseJar, Path stateRoot,
                                 boolean confirmed, String verifiedSha256) throws IOException {
        return apply(stagedJar, releaseJar, stateRoot, confirmed, verifiedSha256, Files::createTempFile);
    }

    // Within this JVM, use only one channel at a time for a promotion lock file.
    static synchronized PromotionResult apply(Path stagedJar, Path releaseJar, Path stateRoot,
            boolean confirmed, String verifiedSha256, TemporaryFile temporaryFile) throws IOException {
        Path staged = regularFile(stagedJar, "Staged JAR");
        Path release = releaseLocation(releaseJar);
        if (staged.equals(release) || Files.exists(release) && Files.isSameFile(staged, release))
            throw new IOException("Staged and release JAR must be different files");

        Path state = stateRoot.toAbsolutePath().normalize();
        Files.createDirectories(state);
        if (Files.isSymbolicLink(state) || !Files.isDirectory(state, LinkOption.NOFOLLOW_LINKS))
            throw new IOException("State directory must be a regular, non-symlink directory");
        restrictPermissions(state, true);
        return withPromotionLock(state, release, (current, file) ->
            applyLocked(staged, current, state, file, confirmed, verifiedSha256, temporaryFile));
    }

    private static PromotionResult applyLocked(Path staged, Path release, Path state, Path stateFile,
            boolean confirmed, String verifiedSha256, TemporaryFile temporaryFile) throws IOException {
        boolean existed = Files.exists(release, LinkOption.NOFOLLOW_LINKS);
        if (existed && (Files.isSymbolicLink(release)
            || !Files.isRegularFile(release, LinkOption.NOFOLLOW_LINKS)))
            throw new IOException("Release target must be a regular, non-symlink file");
        if (existed && !confirmed)
            return new PromotionResult("confirmation-required", release.toString(), null, null);

        Properties prior = null;
        if (Files.exists(stateFile, LinkOption.NOFOLLOW_LINKS)) {
            if (Files.isSymbolicLink(stateFile) || !Files.isRegularFile(stateFile, LinkOption.NOFOLLOW_LINKS))
                throw new IOException("Promotion state is not a regular file");
            prior = loadState(stateFile);
            validateRecord(prior, release);
            String status = prior.getProperty("status", "");
            if (!status.equals("restored"))
                throw new IOException("A previous promotion is still active; restore it first");
            if (Boolean.parseBoolean(prior.getProperty("previousExists"))) {
                if ("2".equals(prior.getProperty("version"))) ReleaseAccess.read(prior, release);
                backupPath(state, prior.getProperty("backup"));
            }
        }

        String stagedHash = sha256(staged);
        if (verifiedSha256 == null || !verifiedSha256.matches("[0-9a-f]{64}")
            || !stagedHash.equals(verifiedSha256))
            throw new IOException("Staged JAR changed after verification");
        String priorHash = existed ? sha256(release) : "";
        ReleaseAccess access = existed ? ReleaseAccess.capture(release) : null;
        Properties record = new Properties();
        String backupName = existed ? access.store(record) : "";
        record.setProperty("version", "2");
        record.setProperty("release", release.toString());
        // Keep the original spelling of a reused legacy record's slot.
        record.setProperty("releaseKey", prior == null ? release.toString() : recordedKey(prior));
        record.setProperty("stagedSha256", stagedHash);
        record.setProperty("previousExists", Boolean.toString(existed));
        record.setProperty("previousSha256", priorHash);
        record.setProperty("backup", backupName);
        record.setProperty("status", "prepared");
        boolean prepared = false;
        boolean promoted = false;
        Path backup = null;
        Path temporary = null;
        try {
            if (existed) {
                // Record ownership only after exclusive creation. Never clean up another attempt's file.
                backup = Files.createFile(state.resolve(backupName));
                restrictPermissions(backup, false);
                copyIntoPrivateFile(release, backup);
                if (!sha256(backup).equals(priorHash))
                    throw new IOException("Could not create a consistent release backup");
            }
            temporary = temporaryFile.create(release.getParent(), ".native-obfuscator-apply-", ".tmp");
            if (existed) {
                access.requireCompatible(temporary);
                copyIntoPrivateFile(staged, temporary);
            } else {
                Files.copy(staged, temporary, StandardCopyOption.REPLACE_EXISTING);
            }
            if (!sha256(temporary).equals(stagedHash))
                throw new IOException("Staged JAR changed while it was being copied");
            // Retire the completed transaction only after the new copies are ready.
            // If the old backup is in use, its record and the release are still intact.
            if (prior != null) {
                deleteBackup(state, prior.getProperty("backup", ""));
                Files.delete(stateFile);
            }
            writeState(state, stateFile, record, temporaryFile);
            prepared = true;

            if (existed) {
                if (!Files.isRegularFile(release, LinkOption.NOFOLLOW_LINKS)
                    || !sha256(release).equals(priorHash) || !access.matches(release))
                    throw new IOException("Release JAR changed while preparing promotion");
                access.applyTo(temporary, stateFile, backup);
            } else if (Files.exists(release, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Release JAR appeared while preparing promotion");
            }
            atomicMove(temporary, release);
            promoted = true;
            record.setProperty("status", "applied");
            writeState(state, stateFile, record, temporaryFile);
            return new PromotionResult("applied", release.toString(), stagedHash, backupName);
        } catch (IOException | RuntimeException | Error failure) {
            // After the move, even a "prepared" record and its backup are needed for recovery.
            if (!promoted) {
                deleteOnFailure(temporary, failure);
                if (prepared) {
                    try {
                        Files.deleteIfExists(stateFile);
                    } catch (IOException | RuntimeException cleanup) {
                        failure.addSuppressed(cleanup);
                        throw failure; // A prepared record may still refer to the backup.
                    }
                }
                deleteOnFailure(backup, failure);
            }
            throw failure;
        }
    }

    private static void deleteOnFailure(Path path, Throwable failure) {
        if (path == null) return;
        try {
            Files.deleteIfExists(path);
        } catch (IOException | RuntimeException cleanup) {
            failure.addSuppressed(cleanup);
        }
    }

    static synchronized PromotionResult restore(Path releaseJar, Path stateRoot) throws IOException {
        Path release = releaseLocation(releaseJar);
        Path state = stateRoot.toAbsolutePath().normalize();
        if (Files.isSymbolicLink(state) || !Files.isDirectory(state, LinkOption.NOFOLLOW_LINKS))
            throw new IOException("No promotion state directory exists");
        restrictPermissions(state, true);
        return withPromotionLock(state, release, (current, file) -> restoreLocked(current, state, file));
    }

    private static PromotionResult restoreLocked(Path release, Path state, Path stateFile) throws IOException {
        if (Files.isSymbolicLink(stateFile) || !Files.isRegularFile(stateFile, LinkOption.NOFOLLOW_LINKS))
            throw new IOException("No promotion record exists for " + release);
        Properties record = loadState(stateFile);
        validateRecord(record, release);
        String status = record.getProperty("status", "");
        if (status.equals("restored"))
            throw new IOException("The last promotion has already been restored");

        boolean previousExists = Boolean.parseBoolean(record.getProperty("previousExists", "false"));
        ReleaseAccess access = previousExists ? ReleaseAccess.read(record, release) : null;
        String appliedHash = record.getProperty("stagedSha256", "");
        String previousHash = record.getProperty("previousSha256", "");
        boolean releaseExists = Files.exists(release, LinkOption.NOFOLLOW_LINKS);
        if (releaseExists && (Files.isSymbolicLink(release)
            || !Files.isRegularFile(release, LinkOption.NOFOLLOW_LINKS)))
            throw new IOException("Release target is not a regular, non-symlink file");

        if (status.equals("restoring")) {
            boolean alreadyRestored = previousExists
                ? releaseExists && sha256(release).equals(previousHash) && access.matches(release)
                : !releaseExists;
            if (alreadyRestored) {
                record.setProperty("status", "restored");
                writeState(state, stateFile, record);
                return new PromotionResult("restored", release.toString(), appliedHash,
                    record.getProperty("backup", ""));
            }
        } else if (!status.equals("applied") && !status.equals("prepared")) {
            throw new IOException("Invalid promotion state");
        }

        if (status.equals("prepared")) {
            boolean promotionNeverStarted = previousExists
                ? releaseExists && !previousHash.isEmpty() && sha256(release).equals(previousHash) && access.matches(release)
                : !releaseExists;
            if (promotionNeverStarted) {
                record.setProperty("status", "restored");
                writeState(state, stateFile, record);
                return new PromotionResult("restored", release.toString(), appliedHash,
                    record.getProperty("backup", ""));
            }
        }
        if (!releaseExists || !sha256(release).equals(appliedHash))
            throw new IOException("Release JAR changed after promotion; refusing to overwrite it");
        Path backup = null;
        if (previousExists) {
            backup = backupPath(state, record.getProperty("backup", ""));
            if (!Files.isRegularFile(backup, LinkOption.NOFOLLOW_LINKS)
                || Files.isSymbolicLink(backup) || !sha256(backup).equals(previousHash))
                throw new IOException("Promotion backup is missing or changed");
            access.checkState(stateFile, backup);
        }
        record.setProperty("status", "restoring");
        writeState(state, stateFile, record);

        if (previousExists) {
            Path temporary = Files.createTempFile(release.getParent(), ".native-obfuscator-restore-", ".tmp");
            try {
                copyIntoPrivateFile(backup, temporary);
                if (!sha256(temporary).equals(previousHash))
                    throw new IOException("Promotion backup changed while restoring");
                access.applyTo(temporary, stateFile, backup);
                atomicMove(temporary, release);
            } catch (IOException | RuntimeException | Error failure) {
                deleteOnFailure(temporary, failure);
                throw failure;
            }
        } else {
            Files.delete(release);
        }
        record.setProperty("status", "restored");
        writeState(state, stateFile, record);
        return new PromotionResult("restored", release.toString(), appliedHash,
            record.getProperty("backup", ""));
    }

    private static VerificationReport verification(String originalHash, String stagedHash,
            Set<String> expectedMethods, List<String> verifiedMethods, int libraryCount,
            List<String> targets, Set<String> generatedClasses, List<String> errors,
            AnalysisVerification.Report analysis, List<AnalysisNativeVerification.TargetEvidence> nativeHelpers) {
        return new VerificationReport(errors.isEmpty(), false, originalHash, stagedHash,
            libraryCount, targets, new ArrayList<>(new TreeSet<>(expectedMethods)),
            verifiedMethods, generatedClasses.stream().sorted().toList(), errors, analysis, nativeHelpers);
    }

    private static void verifyRuntimeClass(byte[] bytes, String expectedName, boolean analysis,
                                           List<String> errors) {
        ClassNode node = new ClassNode();
        try {
            new ClassReader(bytes).accept(node, 0);
        } catch (RuntimeException failure) {
            errors.add("Generated runtime class is invalid");
            return;
        }
        if (!node.name.equals(expectedName))
            errors.add("Generated runtime class name does not match its JAR path");
        boolean register = node.methods.stream().anyMatch(method ->
            method.name.equals("register") && method.desc.equals("(Ljava/lang/Class;I)V")
                && (method.access & (ACC_PUBLIC | ACC_STATIC)) == (ACC_PUBLIC | ACC_STATIC));
        String nativeName = analysis ? AnalysisRuntime.REGISTER : "register0";
        String descriptor = analysis ? AnalysisRuntime.BOUND_DESCRIPTOR : "(Ljava/lang/Class;I[B[B)V";
        boolean register0 = node.methods.stream().anyMatch(method ->
            method.name.equals(nativeName) && method.desc.equals(descriptor)
                && (method.access & (ACC_STATIC | ACC_NATIVE)) == (ACC_STATIC | ACC_NATIVE));
        if (!register) errors.add("Generated runtime is missing register(Class, int)");
        if (!register0) errors.add("Generated runtime is missing native " + nativeName);
    }

    private static void verifyRegistrations(Map<String, byte[]> entries, String runtimeId, String loader,
            Set<String> addedNative, Map<String, Map<Integer, byte[]>> resources,
            Long nativeStringSeed, List<String> errors) {
        Map<String, Set<String>> methodsByClass = new TreeMap<>();
        for (String method : addedNative) {
            int separator = method.indexOf('#');
            if (separator <= 0) {
                errors.add("Invalid newly native method signature: " + method);
                continue;
            }
            methodsByClass.computeIfAbsent(method.substring(0, separator),
                ignored -> new TreeSet<>()).add(method.substring(separator + 1));
        }

        Map<Integer, byte[]> runtimeResources = resources.getOrDefault(runtimeId, Map.of());
        Set<Integer> usedIndices = new HashSet<>();
        for (var classEntry : methodsByClass.entrySet()) {
            String owner = classEntry.getKey();
            String classPath = owner + ".class";
            byte[] classBytes = entries.get(classPath);
            if (classBytes == null) continue;
            var node = new ClassNode();
            try {
                new ClassReader(classBytes).accept(node, 0);
            } catch (RuntimeException failure) {
                errors.add("Invalid selected class " + owner);
                continue;
            }
            Integer index = registrationIndex(node, owner, loader, errors);
            if (index == null) continue;
            if (!usedIndices.add(index))
                errors.add("Multiple classes use registration index " + index);
            byte[] metadata = runtimeResources.get(index);
            if (metadata == null) {
                errors.add("Missing registration metadata for " + owner + " at index " + index);
                continue;
            }
            try {
                boolean masked = RegistrationMetadata.isMasked(metadata);
                if (masked && nativeStringSeed == null)
                    throw new IOException("Masked registration requires --native-string-seed");
                var classOrder = nativeMethodOrder(node, owner,
                    classEntry.getValue(), errors);
                byte[] expected = RegistrationMetadata.encode(classOrder, runtimeId, index,
                    masked ? nativeStringSeed : null).bytes();
                if (!Arrays.equals(metadata, expected))
                    errors.add("Registration metadata does not match native method order in " + owner);
            } catch (IOException failure) {
                errors.add("Invalid registration metadata for " + owner + ": " + failure.getMessage());
            }
        }

        for (var runtimeEntry : resources.entrySet()) {
            if (!runtimeEntry.getKey().equals(runtimeId))
                errors.add("Registration resources do not match the generated runtime class");
            for (int index : runtimeEntry.getValue().keySet()) {
                if (runtimeEntry.getKey().equals(runtimeId) && !usedIndices.contains(index))
                    errors.add("Unused native registration resource at index " + index);
            }
        }
    }

    private static List<RegistrationMetadata.Method> nativeMethodOrder(ClassNode node, String owner,
            Set<String> expected, List<String> errors) throws IOException {
        var ordered = new ArrayList<RegistrationMetadata.Method>();
        var found = new HashSet<String>();
        for (MethodNode method : node.methods) {
            String signature = method.name + method.desc;
            if (!expected.contains(signature)) continue;
            if ((method.access & ACC_NATIVE) == 0)
                errors.add("Registered method is not native in " + owner + ": " + signature);
            if (method.name.isEmpty() || method.desc.isEmpty() || !found.add(signature))
                throw new IOException("Empty or duplicate method registration");
            ordered.add(new RegistrationMetadata.Method(method.name, method.desc));
        }
        if (!found.equals(expected))
            errors.add("New native methods do not match classfile methods in " + owner);
        return ordered;
    }

    private static Integer registrationIndex(ClassNode node, String owner, String loader,
                                             List<String> errors) {
        MethodNode initializer = node.methods.stream()
            .filter(method -> method.name.equals("<clinit>") && method.desc.equals("()V"))
            .findFirst().orElse(null);
        if (initializer == null) {
            errors.add("Selected class has no registration initializer: " + owner);
            return null;
        }

        int matches = 0;
        Integer result = null;
        for (AbstractInsnNode instruction : initializer.instructions) {
            if (!(instruction instanceof MethodInsnNode call)
                || call.getOpcode() != INVOKESTATIC || !call.owner.equals(loader)
                || !call.name.equals("register")
                || !call.desc.equals("(Ljava/lang/Class;I)V")) continue;
            matches++;
            AbstractInsnNode indexInstruction = previousReal(instruction.getPrevious());
            AbstractInsnNode ownerInstruction = indexInstruction == null ? null
                : previousReal(indexInstruction.getPrevious());
            if (!(indexInstruction instanceof LdcInsnNode indexConstant)
                || !(indexConstant.cst instanceof Integer index)
                || !(ownerInstruction instanceof LdcInsnNode ownerConstant)
                || !(ownerConstant.cst instanceof Type ownerType)
                || ownerType.getSort() != Type.OBJECT
                || !ownerType.getInternalName().equals(owner)) {
                errors.add("Invalid native registration arguments in " + owner);
                continue;
            }
            result = index;
        }
        if (matches != 1) {
            errors.add("Expected exactly one native registration call in " + owner);
            return null;
        }
        return result;
    }

    private static AbstractInsnNode previousReal(AbstractInsnNode instruction) {
        while (instruction != null && instruction.getOpcode() < 0)
            instruction = instruction.getPrevious();
        return instruction;
    }

    private static void copyIntoPrivateFile(Path source, Path destination) throws IOException {
        try (var in = Files.newInputStream(source, LinkOption.NOFOLLOW_LINKS);
             var out = Files.newOutputStream(destination, StandardOpenOption.WRITE,
                 StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS)) {
            in.transferTo(out);
        }
    }

    private static void restrictPermissions(Path path, boolean directory) throws IOException {
        try {
            Files.setPosixFilePermissions(path,
                PosixFilePermissions.fromString(directory ? "rwx------" : "rw-------"));
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX filesystems enforce their native permission model.
        }
    }

    private static Set<String> nativeMethods(Map<String, byte[]> entries,
                                             List<String> errors, String label) {
        var methods = new TreeSet<String>();
        for (var entry : entries.entrySet()) {
            String name = entry.getKey();
            if (!name.endsWith(".class") || name.startsWith("META-INF/")
                || name.equals("module-info.class") || ModuleArchives.RUNTIME_CLASS.matcher(name).matches()) continue;
            try {
                var reader = ClassEntry.matching(name, name, entry.getValue());
                if (reader == null) continue;
                String owner = reader.getClassName();
                var declared = new ArrayList<String>();
                // Selected code is checked against the trusted rewrite. This scan only inventories native declarations.
                reader.accept(new ClassVisitor(ASM9) {
                    @Override
                    public MethodVisitor visitMethod(int access, String name, String descriptor, String signature,
                                                     String[] exceptions) {
                        if ((access & ACC_NATIVE) != 0) declared.add(owner + "#" + name + descriptor);
                        return null;
                    }
                }, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
                methods.addAll(declared);
            } catch (IOException | RuntimeException failure) {
                errors.add(label + " JAR has an invalid class " + name);
            }
        }
        return methods;
    }

    private static Path regularFile(Path path, String label) throws IOException {
        Path absolute = path.toAbsolutePath().normalize();
        if (Files.isSymbolicLink(absolute) || !Files.isRegularFile(absolute, LinkOption.NOFOLLOW_LINKS))
            throw new IOException(label + " must be a regular, non-symlink file: " + absolute);
        return absolute;
    }

    private static Path verificationFile(Path path, String label) throws IOException {
        Path absolute = regularFile(path, label);
        try {
            Archive.checkFileSize(Files.size(absolute));
        } catch (IOException failure) {
            throw new IOException(label + " cannot be verified: " + failure.getMessage(), failure);
        }
        return absolute;
    }

    private static String sha256(Path path) throws IOException {
        MessageDigest digest = Archive.sha256();
        try (InputStream input = Files.newInputStream(path)) {
            byte[] buffer = new byte[16384];
            for (int count; (count = input.read(buffer)) != -1;) digest.update(buffer, 0, count);
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    private static String sha256(byte[] bytes) {
        return HexFormat.of().formatHex(Archive.sha256().digest(bytes));
    }

    private static Path releaseLocation(Path input) throws IOException {
        Path release = input.toAbsolutePath().normalize();
        Path parent = release.getParent();
        if (parent == null || !Files.isDirectory(parent, LinkOption.NOFOLLOW_LINKS))
            throw new IOException("Release directory must already exist");
        if (Files.isSymbolicLink(release))
            throw new IOException("Release target must be a regular, non-symlink file");
        // Resolve actual names, including parent components, without following a leaf symlink.
        if (Files.notExists(release, LinkOption.NOFOLLOW_LINKS))
            return parent.toRealPath().resolve(release.getFileName());
        return release.toRealPath();
    }

    private static boolean matchesRelease(String recorded, Path release) throws IOException {
        String actual = release.toString();
        if (actual.equals(recorded)) return true;
        if (!actual.equalsIgnoreCase(recorded)) return false;
        Path candidate = release.getFileSystem().getPath(recorded);
        // Path.equals itself can fold case even inside a case-sensitive Windows directory.
        return Files.exists(candidate, LinkOption.NOFOLLOW_LINKS)
            && !Files.isSymbolicLink(candidate)
            && candidate.toRealPath().toString().equals(actual);
    }

    private static String recordedKey(Properties record) {
        return record.getProperty("releaseKey", record.getProperty("release", ""));
    }

    private static String recordName(String spelling) {
        return sha256(spelling.getBytes(StandardCharsets.UTF_8)) + ".properties";
    }

    private static Path stateFile(Path state, Path release) throws IOException {
        Path canonical = state.resolve(recordName(release.toString()));
        // Older releases hashed the caller's spelling. A restored record under
        // today's spelling must not shadow another spelling's live transaction.
        Path live = null;
        Path retired = null;
        try (var files = Files.newDirectoryStream(state, "*.properties")) {
            for (Path file : files) {
                String name = file.getFileName().toString();
                if (!name.matches("[0-9a-f]{64}[.]properties")) continue;
                if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || Files.size(file) > 1024 * 1024) {
                    if (file.equals(canonical)) throw new IOException("Invalid promotion state file");
                    continue;
                }
                Properties record;
                try {
                    record = loadState(file);
                } catch (IllegalArgumentException malformed) {
                    if (file.equals(canonical)) throw new IOException("Invalid promotion state file", malformed);
                    continue;
                }
                String recorded = recordedKey(record);
                if (!name.equals(recordName(recorded)) || !matchesRelease(recorded, release)) {
                    if (file.equals(canonical)) throw new IOException("Promotion record does not match the requested release path");
                    continue;
                }
                if ("restored".equals(record.getProperty("status"))) {
                    if (retired == null || file.equals(canonical)) retired = file;
                } else {
                    if (live != null) throw new IOException("Multiple active promotion records match the requested release");
                    live = file;
                }
            }
        }
        return live != null ? live : retired != null ? retired : canonical;
    }

    @FunctionalInterface
    private interface LockedPromotion {
        PromotionResult run(Path release, Path stateFile) throws IOException;
    }

    @SuppressWarnings("try") // Both locks must remain held until publication and record updates finish.
    private static PromotionResult withPromotionLock(Path state, Path release, LockedPromotion operation)
            throws IOException {
        // The leaf may not exist yet. Serialize competing spellings during creation,
        // but let the filesystem determine identity for records on case-sensitive volumes.
        String guardName = ".location-" + sha256(release.toString().toUpperCase(java.util.Locale.ROOT)
            .getBytes(StandardCharsets.UTF_8));
        try (var guard = openPromotionLock(state.resolve(guardName)); var held = lockPromotion(guard, release)) {
            Path current = releaseLocation(release);
            Path file = stateFile(state, current);
            try (var channel = openPromotionLock(file); var lock = lockPromotion(channel, current)) {
                return operation.run(current, file);
            }
        }
    }

    private static FileChannel openPromotionLock(Path stateFile) throws IOException {
        // Keep the lock file in place across updates to the promotion record.
        Path lock = stateFile.resolveSibling(stateFile.getFileName() + ".lock");
        return FileChannel.open(lock, StandardOpenOption.CREATE, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
    }

    private static FileLock lockPromotion(FileChannel channel, Path release) throws IOException {
        try {
            FileLock lock = channel.tryLock();
            if (lock != null) return lock;
        } catch (OverlappingFileLockException ignored) {
            // Treat a lock acquired by another caller in this JVM like a competing process.
        }
        throw new IOException("A promotion or restore is already running for " + release);
    }

    private static void writeState(Path state, Path stateFile, Properties record) throws IOException {
        writeState(state, stateFile, record, Files::createTempFile);
    }

    private static void writeState(Path state, Path stateFile, Properties record, TemporaryFile temporaryFile)
            throws IOException {
        Path temporary = temporaryFile.create(state, ".promotion-state-", ".tmp");
        try {
            restrictPermissions(temporary, false);
            try (OutputStream output = Files.newOutputStream(temporary)) {
                record.store(output, "Native Obfuscator artifact promotion");
            }
            atomicMove(temporary, stateFile);
        } catch (IOException | RuntimeException | Error failure) {
            deleteOnFailure(temporary, failure);
            throw failure;
        }
    }

    private static Properties loadState(Path stateFile) throws IOException {
        var record = new Properties();
        try (InputStream input = Files.newInputStream(stateFile, LinkOption.NOFOLLOW_LINKS)) {
            byte[] data = input.readNBytes(1024 * 1024 + 1);
            if (data.length > 1024 * 1024) throw new IOException("Promotion record exceeds the size limit");
            record.load(new java.io.ByteArrayInputStream(data));
        }
        return record;
    }

    private static void validateRecord(Properties record, Path release) throws IOException {
        if (!Set.of("1", "2").contains(record.getProperty("version", ""))
                || !matchesRelease(recordedKey(record), release))
            throw new IOException("Promotion record does not match the requested release path");
        String existed = record.getProperty("previousExists", "");
        String hash = record.getProperty("previousSha256", "");
        String backup = record.getProperty("backup", "");
        if (!record.getProperty("stagedSha256", "").matches("[0-9a-f]{64}")
                || !(existed.equals("true") && hash.matches("[0-9a-f]{64}") && !backup.isEmpty()
                || existed.equals("false") && hash.isEmpty() && backup.isEmpty()))
            throw new IOException("Invalid promotion record");
    }

    private static Path backupPath(Path state, String name) throws IOException {
        if (!name.matches("backup-[0-9a-fA-F-]{36}\\.jar"))
            throw new IOException("Invalid promotion backup path");
        Path backup = state.resolve(name).normalize();
        if (!backup.getParent().equals(state)) throw new IOException("Invalid promotion backup path");
        return backup;
    }

    private static void deleteBackup(Path state, String name) throws IOException {
        if (name.isEmpty()) return;
        Path backup = backupPath(state, name);
        if (Files.notExists(backup, LinkOption.NOFOLLOW_LINKS)) return;
        if (!Files.isRegularFile(backup, LinkOption.NOFOLLOW_LINKS))
            throw new IOException("Previous backup is not a regular file");
        Files.delete(backup);
    }

    private static void atomicMove(Path source, Path target) throws IOException {
        Files.move(source, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }
}
