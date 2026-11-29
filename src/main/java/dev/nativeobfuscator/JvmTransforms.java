package dev.nativeobfuscator;

import java.io.IOException;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

record JvmTransforms(Long layoutSeed, Long integerSeed, Long stringSeed) {
    static final JvmTransforms OFF = new JvmTransforms(null, null, null);

    record Applied(byte[] bytes, boolean layout, boolean integers, boolean strings) {}

    record Report(int candidateClasses, Integer layoutClasses, Integer integerClasses, Integer stringClasses) {}

    boolean enabled() {
        return layoutSeed != null || integerSeed != null || stringSeed != null;
    }

    Set<String> candidates(Map<String, byte[]> files) throws IOException {
        if (!enabled()) return Set.of();
        var kept = FabricExclusions.forClassMapping(files).keySet();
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
        byte[] masked = integerSeed == null ? bytes : JvmConstantMask.apply(entry, bytes, integerSeed);
        byte[] strings = stringSeed == null ? masked : JvmStringMask.apply(entry, masked, stringSeed);
        byte[] presented = layoutSeed == null ? strings : MetadataPresentation.presentClass(entry, strings, layoutSeed);
        return new Applied(presented, presented != strings, masked != bytes, strings != masked);
    }

    Report applyTo(Map<String, byte[]> packaged, Set<String> candidates) throws IOException {
        int layout = 0;
        int integers = 0;
        int strings = 0;
        for (String entry : candidates) {
            byte[] bytes = packaged.get(entry);
            var applied = apply(entry, bytes);
            if (applied.bytes() != bytes) packaged.put(entry, applied.bytes());
            if (applied.layout()) layout++;
            if (applied.integers()) integers++;
            if (applied.strings()) strings++;
        }
        return new Report(candidates.size(), layoutSeed == null ? null : layout,
            integerSeed == null ? null : integers, stringSeed == null ? null : strings);
    }
}
