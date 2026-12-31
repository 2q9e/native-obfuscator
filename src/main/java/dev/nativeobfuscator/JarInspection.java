package dev.nativeobfuscator;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.jar.Attributes;
import java.util.jar.Manifest;
import java.util.regex.Pattern;

final class JarInspection {
    private static final Pattern SIGNATURE = Pattern.compile("META-INF/([^/]+\\.(SF|RSA|DSA|EC)|SIG-[^/]+)",
        Pattern.CASE_INSENSITIVE);
    private static final List<String> MOD_DESCRIPTORS = List.of("fabric.mod.json", "quilt.mod.json",
        "mcmod.info", "META-INF/mods.toml", "META-INF/neoforge.mods.toml");

    record Report(int entries, long expandedBytes, Map<Integer, Integer> classFileVersions,
                  int versionedClasses, int classResources, int nestedJars, boolean bootLayout, boolean warLayout,
                  boolean multiRelease, boolean moduleDescriptor, boolean signatureEntries,
                  List<String> manifestEntryPoints, List<String> modDescriptors,
                  Map<String, String> minecraftNativeKeeps, Map<String, String> minecraftClassKeeps,
                  Map<String, String> minecraftEffectiveNativeExclusions) {}

    private JarInspection() {}

    static Report inspect(Path path, ApplicationProfile profile, boolean keepEntrypoints) throws IOException {
        var files = Archive.readLibrary(path);
        var classVersions = new TreeMap<Integer, Integer>();
        int nested = 0;
        int versioned = 0;
        int classResources = 0;
        long expandedBytes = 0;
        boolean boot = false;
        boolean war = false;
        boolean modular = false;
        boolean signed = false;
        for (var file : files.entrySet()) {
            String name = file.getKey();
            byte[] data = file.getValue();
            expandedBytes += data.length;
            boot |= ApplicationArchives.bootEntry(name);
            war |= ApplicationArchives.webEntry(name);
            signed |= SIGNATURE.matcher(name).matches()
                && !ApplicationArchives.emptyBootSignatureMarker(name, data.length, files::containsKey);
            if (name.toLowerCase(java.util.Locale.ROOT).endsWith(".jar")) nested++;
            if (!name.endsWith(".class")) continue;
            var reader = ClassEntry.matching(name, ClassEntry.logicalPath(name), data);
            if (reader == null) {
                classResources++;
                continue;
            }
            if (name.startsWith("META-INF/versions/")) versioned++;
            modular |= name.equals("module-info.class")
                || name.startsWith("META-INF/versions/") && name.endsWith("/module-info.class");
            classVersions.merge(reader.readUnsignedShort(6), 1, Integer::sum);
        }
        byte[] manifest = files.get("META-INF/MANIFEST.MF");
        var attributes = manifest == null ? new Attributes()
            : new Manifest(new ByteArrayInputStream(manifest)).getMainAttributes();
        var entryPoints = List.of("Main-Class", "Start-Class", "Premain-Class", "Agent-Class",
            "Launcher-Agent-Class", "Bundle-Activator").stream().filter(name -> attributes.getValue(name) != null).toList();
        var detected = profile.nativeKeeps(files);
        // minecraftNativeKeeps reports the raw detected registrations (compatible with existing clients).
        // minecraftEffectiveNativeExclusions applies the same policy as method selection, so a single
        // Fabric/Quilt entrypoint is reported as a preserved class name (minecraftClassKeeps) without
        // implying a whole-class JNI exclusion the default would not make (#8).
        var nativeKeeps = new TreeMap<>(detected);
        var classKeeps = new TreeMap<>(profile.classKeeps(files));
        var effective = new TreeMap<>(FabricExclusions.effectiveNativeKeeps(detected, keepEntrypoints));
        return new Report(files.size(), expandedBytes, classVersions, versioned, classResources, nested, boot, war,
            "true".equalsIgnoreCase(attributes.getValue(Attributes.Name.MULTI_RELEASE)), modular, signed,
            entryPoints, MOD_DESCRIPTORS.stream().filter(files::containsKey).toList(), nativeKeeps, classKeeps,
            effective);
    }

}
