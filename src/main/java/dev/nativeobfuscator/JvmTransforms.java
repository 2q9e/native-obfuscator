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
                     Long privateFieldSeed, Long branchSeed, Set<String> keep, String watermark) {
    static final JvmTransforms OFF = new JvmTransforms(null, null, null, null, null, null, Set.of(), null);
    private static final int KEEP_FILE_LIMIT = 64 * 1024;

    JvmTransforms {
        keep = Set.copyOf(keep);
        if (!keep.isEmpty() && layoutSeed == null && integerSeed == null && stringSeed == null
                && privateMethodSeed == null && privateFieldSeed == null && branchSeed == null)
            throw new IllegalArgumentException("--jvm-keep requires a JVM transformation seed");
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
                   boolean privateFields, boolean branches) {}

    record Report(int candidateClasses, Integer layoutClasses, Integer integerClasses, Integer stringClasses,
                  Integer privateMethodClasses, Integer privateFieldClasses, Integer branchClasses) {}

    boolean enabled() {
        return layoutSeed != null || integerSeed != null || stringSeed != null
            || privateMethodSeed != null || privateFieldSeed != null || branchSeed != null;
    }

    Set<String> candidates(Map<String, byte[]> files) throws IOException {
        if (!enabled()) return Set.of();
        var kept = new HashSet<>(FabricExclusions.forClassMapping(files).keySet());
        kept.addAll(keep);
        var versioned = Protector.versionedClasses(files.keySet());
        var candidates = new HashSet<String>();
        for (String entry : files.keySet()) {
            if (!entry.endsWith(".class") || entry.equals("module-info.class")
                    || entry.startsWith("META-INF/") || entry.startsWith("BOOT-INF/") || entry.startsWith("WEB-INF/"))
                continue;
            String name = entry.substring(0, entry.length() - ".class".length());
            if (!kept.contains(name) && !versioned.contains(name)) candidates.add(entry);
        }
        return Set.copyOf(candidates);
    }

    Applied apply(String entry, byte[] bytes) throws IOException {
        byte[] named = privateMethodSeed == null ? bytes : JvmPrivateNames.apply(entry, bytes, privateMethodSeed);
        byte[] fields = privateFieldSeed == null ? named : JvmPrivateNames.applyFields(entry, named, privateFieldSeed);
        byte[] branches = branchSeed == null ? fields : JvmBranchLayout.apply(entry, fields, branchSeed);
        byte[] masked = integerSeed == null ? branches : JvmConstantMask.apply(entry, branches, integerSeed);
        byte[] strings = stringSeed == null ? masked : JvmStringMask.apply(entry, masked, stringSeed);
        byte[] presented = layoutSeed == null ? strings : MetadataPresentation.presentClass(entry, strings, layoutSeed);
        return new Applied(presented, presented != strings, masked != branches, strings != masked, named != bytes,
            fields != named, branches != fields);
    }

    Report applyTo(Map<String, byte[]> packaged, Set<String> candidates) throws IOException {
        int layout = 0;
        int integers = 0;
        int strings = 0;
        int privateMethods = 0;
        int privateFields = 0;
        int branches = 0;
        for (String entry : candidates) {
            byte[] bytes = packaged.get(entry);
            var applied = apply(entry, bytes);
            if (applied.bytes() != bytes) packaged.put(entry, applied.bytes());
            if (applied.layout()) layout++;
            if (applied.integers()) integers++;
            if (applied.strings()) strings++;
            if (applied.privateMethods()) privateMethods++;
            if (applied.privateFields()) privateFields++;
            if (applied.branches()) branches++;
        }
        return new Report(candidates.size(), layoutSeed == null ? null : layout,
            integerSeed == null ? null : integers, stringSeed == null ? null : strings,
            privateMethodSeed == null ? null : privateMethods, privateFieldSeed == null ? null : privateFields,
            branchSeed == null ? null : branches);
    }
}
