package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

final class JvmArchive {
    record Result(JvmTransforms.Report transformations, List<String> differences) {
        boolean verified() {
            return differences.isEmpty();
        }
    }

    private record Plan(Map<String, byte[]> entries, Archive.Layout layout, JvmTransforms.Report report) {}

    private JvmArchive() {}

    static Result protect(Path input, Path output, Map<String, String> aliases, JvmTransforms transforms, ApplicationProfile profile)
            throws IOException {
        distinct(input, output);
        var plan = prepare(input, aliases, transforms, profile);
        Archive.write(plan.entries(), output, false, plan.layout());
        return new Result(plan.report(), List.of());
    }

    static Result verify(Path input, Path staged, Map<String, String> aliases, JvmTransforms transforms, ApplicationProfile profile)
            throws IOException {
        distinct(input, staged);
        var plan = prepare(input, aliases, transforms, profile);
        var output = Archive.readWithLayout(staged);
        var differences = new TreeSet<String>();
        for (var entry : plan.entries().entrySet()) {
            byte[] actual = output.entries().get(entry.getKey());
            if (actual == null) differences.add("Missing entry: " + entry.getKey());
            else if (!Arrays.equals(entry.getValue(), actual))
                differences.add("Unexpected bytes: " + entry.getKey());
        }
        for (String entry : output.entries().keySet()) {
            if (!plan.entries().containsKey(entry)) differences.add("Unexpected entry: " + entry);
        }
        if (!plan.layout().storedNestedJars().equals(output.layout().storedNestedJars()))
            differences.add("Nested JAR compression differs from the input layout");
        if (!plan.layout().unpackComments().equals(output.layout().unpackComments()))
            differences.add("Nested JAR unpack metadata differs from the input layout");
        if (!ApplicationArchives.nestedLibraries(plan.entries()).equals(ApplicationArchives.nestedLibraries(output.entries())))
            differences.add("Nested application library order differs from the input layout");
        return new Result(plan.report(), List.copyOf(differences));
    }

    private static Plan prepare(Path input, Map<String, String> aliases, JvmTransforms transforms, ApplicationProfile profile)
            throws IOException {
        var archive = Archive.readWithLayout(input);
        var entries = ClassPaths.remap(archive.entries(), aliases, profile);
        byte[] watermark = JarWatermark.plan(entries, transforms.watermark());
        boolean nested = ApplicationArchives.hasNestedLayout(entries.keySet());
        var packaged = DebugMetadata.strip(entries, false, entry -> !nested || ApplicationArchives.nestedClassPath(entry) != null,
            profile.nativeKeeps(entries));
        var report = transforms.applyTo(packaged, transforms.candidates(entries, profile));
        if (watermark != null) packaged.put(JarWatermark.ENTRY, watermark);
        packaged.putAll(transforms.decoyResources(entries.keySet()));
        return new Plan(packaged, archive.layout(), report);
    }

    private static void distinct(Path input, Path output) throws IOException {
        if (input.equals(output) || Files.exists(output) && Files.isSameFile(input, output))
            throw new IOException("Input and output must be different files");
    }
}
