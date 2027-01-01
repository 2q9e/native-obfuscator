package dev.nativeobfuscator;

import dev.nativeobfuscator.runtime.AnalysisManifest;
import dev.nativeobfuscator.runtime.NativeRuntime;
import dev.nativeobfuscator.translate.NativeStrings;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;
import org.objectweb.asm.ClassReader;

final class TargetArchives {
    private static final String RESOURCE_ROOT = "META-INF/";
    private static final String CHECKSUM = ".sha256";
    private static final Pattern RUNTIME = Pattern.compile("Runtime[0-9a-f]{32}");
    // The registration directory segment is randomized per build (a 16-hex token derived from the
    // loader's class name), so match a generic token here and verify it against the derived name below.
    private static final Pattern REGISTRATION = Pattern.compile("([0-9a-f]{16})/(0|[1-9][0-9]{0,8})\\.bin");

    private TargetArchives() {}

    static Path repack(Path input, Path output, Map<NativeTarget, Path> replacements) throws IOException {
        Path destination = output.toAbsolutePath().normalize();
        if (destination.equals(input.toAbsolutePath().normalize()))
            throw new IOException("Repack output must differ from the input JAR");
        if (!Files.notExists(destination, LinkOption.NOFOLLOW_LINKS))
            throw new IOException("Repack output already exists or cannot be checked: " + destination);
        Path parent = destination.getParent();
        if (parent == null || !Files.isDirectory(parent))
            throw new IOException("Repack output parent must be an existing directory: " + parent);
        if (replacements.isEmpty()) throw new IOException("Repack requires at least one replacement native library");
        if (!Files.isRegularFile(input)) throw new IOException("Repack input must be a regular JAR: " + input);

        var archive = Archive.readWithLayout(input);
        var original = inspect(archive.entries());
        var attributes = checkReplacementSizes(archive.entries(), original, replacements);
        var libraries = new EnumMap<>(original.libraries());
        var outputEntries = new LinkedHashMap<>(archive.entries());
        boolean changed = false;
        for (var replacement : replacements.entrySet()) {
            NativeTarget target = replacement.getKey();
            byte[] binary;
            try {
                binary = readReplacement(replacement.getValue(), attributes.get(target));
                verifyLibrary(binary, target, original.requirements());
            } catch (IOException invalid) {
                throw new IOException("Invalid replacement library for " + target.key + ": " + invalid.getMessage(), invalid);
            }
            if (Arrays.equals(libraries.get(target), binary)) continue;
            changed = true;
            libraries.put(target, binary);
            String path = original.root() + libraryPath(target);
            outputEntries.put(path + CHECKSUM, checksum(binary));
            if (!original.bundled()) outputEntries.put(path, binary);
        }
        if (changed && original.bundled()) outputEntries.put(original.root() + NativeBundle.NAME, NativeBundle.write(libraries));

        Path staging = Files.createTempFile(parent, ".native-obfuscator-repack-", ".jar");
        try {
            Archive.write(outputEntries, staging, false, archive.layout());
            // Publishing a link fails if the destination appears after the initial availability check.
            Files.createLink(destination, staging);
            return destination;
        } catch (FileAlreadyExistsException failure) {
            throw new IOException("Repack output already exists: " + destination, failure);
        } catch (UnsupportedOperationException failure) {
            throw new IOException("Repack output filesystem does not support publication with a hard link", failure);
        } finally {
            Files.deleteIfExists(staging);
        }
    }

    private static Map<NativeTarget, BasicFileAttributes> checkReplacementSizes(Map<String, byte[]> entries,
            Payloads original, Map<NativeTarget, Path> replacements) throws IOException {
        var attributes = new EnumMap<NativeTarget, BasicFileAttributes>(NativeTarget.class);
        long nativeBytes = original.libraries().values().stream().mapToLong(binary -> binary.length).sum();
        long originalNativeBytes = nativeBytes;
        for (var entry : replacements.entrySet()) {
            NativeTarget target = entry.getKey();
            byte[] prior = original.libraries().get(target);
            if (prior == null) throw new IOException("Repack input does not contain target " + target.key);
            Path path = entry.getValue();
            var input = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (!input.isRegularFile() || input.size() == 0)
                throw new IOException("Replacement must be a nonempty regular file: " + path);
            Archive.checkExpandedSize(path.toString(), input.size(), 0);
            attributes.put(target, input);
            nativeBytes += input.size() - prior.length;
        }
        long expanded = entries.values().stream().mapToLong(bytes -> bytes.length).sum();
        if (original.bundled()) {
            String bundle = original.root() + NativeBundle.NAME;
            // The ZIP writer checks layout overhead after the payload sizes are known.
            Archive.checkExpandedSize(bundle, nativeBytes, expanded - entries.get(bundle).length);
        } else {
            Archive.checkExpandedSize("repacked native archive", 0, expanded - originalNativeBytes + nativeBytes);
        }
        return attributes;
    }

    private static byte[] readReplacement(Path path, BasicFileAttributes before) throws IOException {
        byte[] binary;
        try (var stream = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            binary = stream.readNBytes((int) before.size() + 1);
        }
        var after = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!after.isRegularFile() || binary.length != before.size() || after.size() != before.size()
                || !before.lastModifiedTime().equals(after.lastModifiedTime())
                || !Objects.equals(before.fileKey(), after.fileKey()))
            throw new IOException("Replacement library changed while reading: " + path);
        return binary;
    }

    static Map<String, Path> split(Path input, Path outputDirectory) throws IOException {
        Path destination = outputDirectory.toAbsolutePath().normalize();
        Path parent = requireOutputParent(destination);
        if (!Files.isRegularFile(input)) throw new IOException("Split input must be a regular JAR: " + input);

        var archive = Archive.readWithLayout(input);
        var payloads = inspect(archive.entries());
        Path staging = Files.createTempDirectory(parent, ".native-obfuscator-targets-");
        try {
            var outputs = writeVariants(archive, payloads, staging, destination);
            publish(staging, destination);
            return outputs;
        } catch (IOException | RuntimeException failure) {
            discard(staging, failure);
            throw failure;
        }
    }

    static Map<String, Path> extract(Path input, Path outputDirectory) throws IOException {
        Path destination = outputDirectory.toAbsolutePath().normalize();
        Path parent = requireOutputParent(destination);
        if (!Files.isRegularFile(input)) throw new IOException("Extraction input must be a regular JAR: " + input);

        var payloads = inspect(Archive.read(input));
        Path staging = Files.createTempDirectory(parent, ".native-obfuscator-targets-");
        try {
            var outputs = new LinkedHashMap<String, Path>();
            for (var library : payloads.libraries().entrySet()) {
                NativeTarget target = library.getKey();
                Path targetDirectory = Files.createDirectory(staging.resolve(target.key));
                Files.write(targetDirectory.resolve(target.file), library.getValue());
                outputs.put(target.key, destination.resolve(target.key).resolve(target.file));
            }
            publish(staging, destination);
            return Collections.unmodifiableMap(outputs);
        } catch (IOException | RuntimeException failure) {
            discard(staging, failure);
            throw failure;
        }
    }

    @FunctionalInterface
    interface CombinedBuild {
        int write(Path combined) throws IOException, InterruptedException;
    }

    record ArchiveSet(Path combined, Map<String, Path> targets, int generatedMethods) {}

    static ArchiveSet buildSet(Path destination, CombinedBuild build) throws IOException, InterruptedException {
        Path parent = requireOutputParent(destination);
        Path staging = Files.createTempDirectory(parent, ".native-obfuscator-targets-");
        try {
            String filename = "combined.jar";
            Path combined = staging.resolve(filename);
            int generated = build.write(combined);
            var archive = Archive.readWithLayout(combined);
            var payloads = inspect(archive.entries());
            String published = "combined" + payloads.suffix();
            if (!filename.equals(published)) Files.move(combined, staging.resolve(published));
            var targets = writeVariants(archive, payloads, staging, destination);
            var result = new ArchiveSet(destination.resolve(published), targets, generated);
            publish(staging, destination);
            return result;
        } catch (IOException | InterruptedException | RuntimeException failure) {
            discard(staging, failure);
            throw failure;
        }
    }

    private static Map<String, Path> writeVariants(Archive.ReadJar archive, Payloads payloads, Path staging, Path destination)
            throws IOException {
        var outputs = new LinkedHashMap<String, Path>();
        for (NativeTarget target : payloads.libraries().keySet()) {
            String filename = target.key + payloads.suffix();
            Archive.write(variant(archive.entries(), payloads, target), staging.resolve(filename), false,
                archive.layout());
            outputs.put(target.key, destination.resolve(filename));
        }
        return Collections.unmodifiableMap(outputs);
    }

    private static Path requireOutputParent(Path destination) throws IOException {
        requireUnused(destination);
        Path parent = destination.getParent();
        if (parent == null || !Files.isDirectory(parent))
            throw new IOException("Output parent must be an existing directory: " + parent);
        return parent;
    }

    private static void publish(Path staging, Path destination) throws IOException {
        requireUnused(destination);
        Files.move(staging, destination, StandardCopyOption.ATOMIC_MOVE);
    }

    private static void discard(Path staging, Exception failure) {
        try {
            List<Path> entries;
            try (var files = Files.walk(staging)) {
                entries = files.sorted(Comparator.reverseOrder()).toList();
            }
            for (Path path : entries) Files.deleteIfExists(path);
        } catch (IOException | UncheckedIOException cleanupFailure) {
            failure.addSuppressed(cleanupFailure);
        }
    }

    private static void requireUnused(Path directory) throws IOException {
        if (!Files.notExists(directory, LinkOption.NOFOLLOW_LINKS))
            throw new IOException("Output directory already exists or cannot be checked: " + directory);
    }

    private record Payloads(String root, String suffix, boolean bundled, Map<NativeTarget, byte[]> libraries, Set<String> entries,
            LibraryRequirements requirements) {}
    private record AnalysisResources(Set<String> paths, byte[] binding) {}
    private record LibraryRequirements(String loader, boolean stringShare, byte[] analysisBinding, byte[] registrationBinding) {}
    private record RuntimeEntry(String id, String loader) {}

    private static Payloads inspect(Map<String, byte[]> entries) throws IOException {
        var archiveLayout = ApplicationArchives.nativeLayout(entries.keySet());
        entries = archiveLayout.application(entries);
        var runtime = requireRuntime(entries, ModuleArchives.layout(entries));
        String root = RESOURCE_ROOT + runtime.id() + "/";
        String loader = runtime.loader();
        var analysis = readAnalysis(entries, root, loader);

        String bundlePath = root + NativeBundle.NAME;
        boolean bundled = entries.containsKey(bundlePath);
        Map<String, byte[]> bundledLibraries = bundled ? NativeBundle.read(entries.get(bundlePath)) : Map.of();
        var libraries = new EnumMap<NativeTarget, byte[]>(NativeTarget.class);
        var payloadEntries = new HashSet<String>();
        if (bundled) payloadEntries.add(bundlePath);
        byte[] stringShare = entries.get(root + NativeStrings.shareResourceName(runtime.id()));
        if (stringShare != null && stringShare.length != NativeStrings.SHARE_BYTES)
            throw new IOException("Invalid native string material in input JAR");

        for (NativeTarget target : NativeTarget.values()) {
            String relative = libraryPath(target);
            String path = root + relative;
            byte[] separateLibrary = entries.get(path);
            if (bundled && separateLibrary != null)
                throw new IOException("Input JAR combines bundled and separate native libraries");
            byte[] library = bundled ? bundledLibraries.get(relative) : separateLibrary;
            byte[] recorded = entries.get(path + CHECKSUM);
            if (library == null && recorded == null) continue;
            if (library == null || recorded == null)
                throw new IOException("Native library or its SHA-256 sidecar is missing for " + target.key);
            if (!Arrays.equals(checksum(library), recorded)) throw new IOException("Native library checksum mismatch for " + target.key);
            libraries.put(target, library);
            if (!bundled) payloadEntries.add(path);
            payloadEntries.add(path + CHECKSUM);
        }
        if (libraries.isEmpty()) throw new IOException("Input JAR contains no packaged native libraries");
        var registrations = requireKnownResources(entries, root, payloadEntries, analysis.paths(), stringShare != null);
        byte[] registrationBinding = analysis.binding() == null ? null : AnalysisBinding.registrationPayload(registrations);
        var requirements = new LibraryRequirements(loader, stringShare != null, analysis.binding(), registrationBinding);
        for (var item : libraries.entrySet()) {
            var target = item.getKey();
            try {
                verifyLibrary(item.getValue(), target, requirements);
            } catch (IOException failure) {
                throw new IOException("Invalid input library for " + target.key + ": " + failure.getMessage(), failure);
            }
        }
        var physicalEntries = new HashSet<String>();
        payloadEntries.forEach(entry -> physicalEntries.add(archiveLayout.path(entry)));
        return new Payloads(archiveLayout.path(root), archiveLayout.suffix(), bundled, libraries, physicalEntries, requirements);
    }

    private static byte[] checksum(byte[] library) {
        return HexFormat.of().formatHex(Archive.sha256().digest(library)).getBytes(StandardCharsets.US_ASCII);
    }

    private static void verifyLibrary(byte[] library, NativeTarget target, LibraryRequirements requirements) throws IOException {
        NativeImage.executableBytes(library, target);
        if (requirements.analysisBinding() == null) {
            NativeExports.requireFunction(library, target, Protector.registrationExport(requirements.loader(), false));
        } else {
            AnalysisBinding.require(library, target, requirements.analysisBinding(), requirements.loader());
            AnalysisBinding.requireRegistrations(library, target, requirements.registrationBinding());
        }
        if (requirements.stringShare())
            NativeExports.requireFunction(library, target, Protector.stringShareExport(requirements.loader()));
    }

    private static AnalysisResources readAnalysis(Map<String, byte[]> entries, String root, String loader) throws IOException {
        String manifestPath = root + AnalysisManifest.PATH;
        String manifestClass = AnalysisRuntime.manifestClass(loader);
        byte[] rawClass = entries.get(manifestClass + ".class");
        boolean hasResources = entries.keySet().stream().anyMatch(name -> name.startsWith(root + AnalysisManifest.PREFIX));
        if (rawClass == null && !hasResources) return new AnalysisResources(Set.of(), null);
        if (rawClass == null || !entries.containsKey(manifestPath))
            throw new IOException("Incomplete analysis resources in input JAR");
        requireClassName(rawClass, manifestClass);
        var paths = new HashSet<String>();
        paths.add(manifestPath);
        byte[] digest = AnalysisManifest.validate(new ByteArrayInputStream(entries.get(manifestPath)), relative -> {
            String path = root + relative;
            byte[] content = entries.get(path);
            paths.add(path);
            return content == null ? null : new ByteArrayInputStream(content);
        });
        return new AnalysisResources(paths, AnalysisBinding.payload(digest));
    }

    private static RuntimeEntry requireRuntime(Map<String, byte[]> entries, ModuleArchives.Layout module) throws IOException {
        RuntimeEntry runtime = null;
        for (String name : entries.keySet()) {
            var match = ModuleArchives.RUNTIME_CLASS.matcher(name);
            if (!match.matches()) continue;
            String id = match.group(1);
            // A class sharing the Runtime<hash> simple name in another package cannot be the generated
            // loader (which lives in its per-build package), so treat it as an ordinary application class
            // rather than a second or misplaced runtime (#15).
            if (!module.isGeneratedLoader(name, id)) continue;
            if (runtime != null) throw new IOException("Input JAR contains multiple generated native runtimes");
            String loader = name.substring(0, name.length() - ".class".length());
            requireClassName(entries.get(name), loader);
            runtime = new RuntimeEntry(id, loader);
        }
        if (runtime == null) throw new IOException("Input JAR has no generated native runtime");
        return runtime;
    }

    private static void requireClassName(byte[] contents, String name) throws IOException {
        try {
            if (!name.equals(new ClassReader(contents).getClassName()))
                throw new IOException("Generated native runtime has the wrong class name: " + name);
        } catch (IllegalArgumentException | IndexOutOfBoundsException failure) {
            throw new IOException("Invalid input runtime class: " + name, failure);
        }
    }

    private static List<byte[]> requireKnownResources(Map<String, byte[]> entries, String root, Set<String> payloads,
            Set<String> analysis, boolean masked) throws IOException {
        String loaderId = root.substring(RESOURCE_ROOT.length(), root.length() - 1);
        String shareName = NativeStrings.shareResourceName(loaderId);
        String regDirName = NativeStrings.registrationDirName(loaderId);
        var registration = new HashMap<Integer, byte[]>();
        for (var entry : entries.entrySet()) {
            String name = entry.getKey();
            if (!name.startsWith(RESOURCE_ROOT) || name.endsWith("/")) continue;
            if (!name.startsWith(root)) {
                String afterPrefix = name.substring(RESOURCE_ROOT.length());
                int slash = afterPrefix.indexOf('/');
                if (slash > 0 && RUNTIME.matcher(afterPrefix.substring(0, slash)).matches())
                    throw new IOException("Input JAR contains resources for another generated runtime");
                continue;
            }
            String relative = name.substring(root.length());
            if (relative.equals(Protector.VM_OPTIONS) || relative.equals(Protector.INTRINSIC_OPTIONS)) {
                if (!new String(entry.getValue(), StandardCharsets.US_ASCII).matches("[0-9a-f]{64}"))
                    throw new IOException("Invalid staged options digest in native archive: " + relative);
                continue;
            }
            if (payloads.contains(name) || analysis.contains(name) || relative.equals("markers.txt")
                    || relative.equals(shareName)) continue;
            var index = REGISTRATION.matcher(relative);
            if (!index.matches() || !index.group(1).equals(regDirName))
                throw new IOException("Unrecognized resource in generated runtime: " + relative);
            byte[] metadata = entry.getValue();
            if (metadata.length == 0 || metadata.length > NativeRuntime.MAX_REGISTRATION_BYTES
                    || RegistrationMetadata.isMasked(metadata) != masked)
                throw new IOException("Invalid native registration resource: " + relative);
            registration.put(Integer.parseInt(index.group(2)), metadata);
        }
        if (registration.isEmpty()) throw new IOException("Input JAR contains no native registration resources");
        var ordered = new ArrayList<byte[]>(registration.size());
        for (int index = 0; index < registration.size(); index++) {
            byte[] metadata = registration.get(index);
            if (metadata == null) throw new IOException("Input JAR has missing native registration indices");
            ordered.add(metadata);
        }
        return ordered;
    }

    private static Map<String, byte[]> variant(Map<String, byte[]> entries, Payloads payloads, NativeTarget target)
            throws IOException {
        var output = new LinkedHashMap<String, byte[]>();
        var removed = new HashSet<String>();
        String binary = payloads.root() + libraryPath(target);
        String bundle = payloads.root() + NativeBundle.NAME;
        for (var entry : entries.entrySet()) {
            String name = entry.getKey();
            if (payloads.bundled() && name.equals(bundle)) {
                output.put(name, NativeBundle.write(Map.of(target, payloads.libraries().get(target))));
            } else if (!payloads.entries().contains(name) || name.equals(binary) || name.equals(binary + CHECKSUM)) {
                output.put(name, entry.getValue());
            } else {
                removed.add(name);
            }
        }
        if (!removed.isEmpty() && !payloads.root().startsWith(RESOURCE_ROOT)) {
            for (String path : SpringBootLayers.paths(entries))
                output.put(path, SpringBootLayers.remove(output.get(path), removed));
        }
        return output;
    }

    private static String libraryPath(NativeTarget target) {
        return target.key + "/" + target.file;
    }
}
