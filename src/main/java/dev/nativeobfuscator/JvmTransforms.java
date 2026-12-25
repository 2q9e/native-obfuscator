package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

record JvmTransforms(Long layoutSeed, Long integerSeed, Long stringSeed, Long privateMethodSeed,
                     Long privateFieldSeed, Long branchSeed, Long flattenSeed, Set<String> keep, String watermark,
                     Long metadataDecoySeed, int metadataDecoyCount) {
    static final JvmTransforms OFF = new JvmTransforms(null, null, null, null, null, null, null, Set.of(), null, null, 0);
    static final int DEFAULT_METADATA_DECOYS = 128;
    private static final int KEEP_FILE_LIMIT = 64 * 1024;

    JvmTransforms {
        keep = Set.copyOf(keep);
        if (!keep.isEmpty() && layoutSeed == null && integerSeed == null && stringSeed == null
                && privateMethodSeed == null && privateFieldSeed == null && branchSeed == null
                && flattenSeed == null && metadataDecoySeed == null)
            throw new IllegalArgumentException("--jvm-keep requires a JVM transformation seed");
        if (metadataDecoyCount < 0 || metadataDecoyCount > DecoyResources.MAX_COUNT)
            throw new IllegalArgumentException("--metadata-decoy-count must be between 0 and " + DecoyResources.MAX_COUNT);
        if (metadataDecoySeed == null && metadataDecoyCount != 0)
            throw new IllegalArgumentException("--metadata-decoy-count requires --metadata-decoy-seed");
    }

    /** Keep the pre-remap names too, so --jvm-keep still applies next to --class-map. */
    static Set<String> mapKeep(Set<String> keep, Map<String, String> aliases) {
        if (aliases.isEmpty() || keep.isEmpty()) return keep;
        var mapped = new HashSet<String>();
        for (String name : keep) {
            mapped.add(name);
            String replacement = aliases.get(name);
            if (replacement != null) mapped.add(replacement);
        }
        return Set.copyOf(mapped);
    }

    static Set<String> readKeep(Path path) throws IOException {
        String content;
        try (var input = Files.newInputStream(path)) {
            byte[] data = input.readNBytes(KEEP_FILE_LIMIT + 1);
            if (data.length > KEEP_FILE_LIMIT) throw new IOException("JVM keep file exceeds size limit");
            content = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(data)).toString();
        }
        var names = new HashSet<String>();
        int line = 0;
        for (String row : content.split("\\R")) {
            line++;
            String name = row.strip();
            if (name.isEmpty() || name.startsWith("#")) continue;
            if (name.startsWith("/") || name.endsWith("/") || name.contains("//")
                || name.chars().anyMatch(c -> c == '.' || c == '\\' || c == ':' || c == '[' || c == ';'
                    || Character.isWhitespace(c) || Character.isISOControl(c)))
                throw new IOException("Expected a slash-separated JVM class name on keep file line " + line);
            names.add(name);
        }
        return Set.copyOf(names);
    }

    record Applied(byte[] bytes, boolean layout, boolean integers, boolean strings, boolean privateMethods,
                   boolean privateFields, boolean branches, boolean flattened, boolean metadataDecoys) {}

    record Report(int candidateClasses, Integer layoutClasses, Integer integerClasses, Integer stringClasses,
                  Integer privateMethodClasses, Integer privateFieldClasses, Integer branchClasses,
                  Integer flattenClasses, Integer metadataDecoyClasses, Integer metadataDecoyResources) {}

    boolean enabled() {
        return layoutSeed != null || integerSeed != null || stringSeed != null
            || privateMethodSeed != null || privateFieldSeed != null || branchSeed != null
            || flattenSeed != null || metadataDecoySeed != null;
    }

    Map<String, byte[]> decoyResources(Set<String> occupied) throws IOException {
        return metadataDecoyCount == 0 ? Map.of()
            : DecoyResources.generate(occupied, metadataDecoySeed, metadataDecoyCount);
    }

    record Candidates(Set<String> entries, Set<String> archiveNames) {}

    Candidates candidates(Map<String, byte[]> files, ApplicationProfile profile) throws IOException {
        if (!enabled()) return new Candidates(Set.of(), Set.of());
        var kept = new HashSet<>(profile.classKeeps(files).keySet());
        kept.addAll(keep);
        boolean multiRelease = MultiReleaseArchive.enabled(MultiReleaseArchive.manifest(files));
        boolean nested = ApplicationArchives.hasNestedLayout(files.keySet());
        var candidates = new HashSet<String>();
        for (String entry : files.keySet()) {
            if (!entry.endsWith(".class")) continue;
            String path = nested ? ApplicationArchives.nestedClassPath(entry)
                : MultiReleaseArchive.logicalPath(entry, multiRelease);
            if (path == null || path.equals("module-info.class") || path.startsWith("META-INF/")
                    || path.startsWith("BOOT-INF/") || path.startsWith("WEB-INF/"))
                continue;
            String name = path.substring(0, path.length() - ".class".length());
            if (!kept.contains(name) && ClassEntry.matching(entry, path, files.get(entry)) != null) candidates.add(entry);
        }
        return new Candidates(Set.copyOf(candidates), privateMethodSeed == null && privateFieldSeed == null
            ? Set.of() : JvmPrivateNames.archiveNames(files));
    }

    Applied apply(String entry, byte[] bytes, Set<String> archiveNames) throws IOException {
        byte[] named = privateMethodSeed == null ? bytes : JvmPrivateNames.apply(entry, bytes, privateMethodSeed, archiveNames);
        byte[] fields = privateFieldSeed == null ? named : JvmPrivateNames.applyFields(entry, named, privateFieldSeed, archiveNames);
        byte[] branches = branchSeed == null ? fields : JvmBranchLayout.apply(entry, fields, branchSeed);
        byte[] flat = flattenSeed == null ? branches : JvmControlFlow.apply(entry, branches, flattenSeed);
        byte[] masked = integerSeed == null ? flat : JvmConstantMask.apply(entry, flat, integerSeed);
        byte[] strings = stringSeed == null ? masked : JvmStringMask.apply(entry, masked, stringSeed);
        byte[] presented = layoutSeed == null ? strings : MetadataPresentation.presentClass(entry, strings, layoutSeed);
        byte[] decoys = metadataDecoySeed == null ? presented : MetadataDecoys.apply(entry, presented, metadataDecoySeed);
        return new Applied(decoys, presented != strings, masked != flat, strings != masked, named != bytes,
            fields != named, branches != fields, flat != branches, decoys != presented);
    }

    Report applyTo(Map<String, byte[]> packaged, Candidates candidates) throws IOException {
        int layout = 0;
        int integers = 0;
        int strings = 0;
        int privateMethods = 0;
        int privateFields = 0;
        int branches = 0;
        int flattened = 0;
        int metadataDecoys = 0;
        for (String entry : candidates.entries()) {
            byte[] bytes = packaged.get(entry);
            var applied = apply(entry, bytes, candidates.archiveNames());
            if (applied.bytes() != bytes) packaged.put(entry, applied.bytes());
            if (applied.layout()) layout++;
            if (applied.integers()) integers++;
            if (applied.strings()) strings++;
            if (applied.privateMethods()) privateMethods++;
            if (applied.privateFields()) privateFields++;
            if (applied.branches()) branches++;
            if (applied.flattened()) flattened++;
            if (applied.metadataDecoys()) metadataDecoys++;
        }
        return new Report(candidates.entries().size(), layoutSeed == null ? null : layout,
            integerSeed == null ? null : integers, stringSeed == null ? null : strings,
            privateMethodSeed == null ? null : privateMethods, privateFieldSeed == null ? null : privateFields,
            branchSeed == null ? null : branches, flattenSeed == null ? null : flattened,
            metadataDecoySeed == null ? null : metadataDecoys, metadataDecoySeed == null ? null : metadataDecoyCount);
    }
}
