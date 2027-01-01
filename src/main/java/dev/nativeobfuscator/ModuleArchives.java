package dev.nativeobfuscator;

import java.io.IOException;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.jar.Attributes;
import java.util.regex.Pattern;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.tree.ClassNode;

final class ModuleArchives {
    private static final String DESCRIPTOR = "module-info.class";
    // Template package of the runtime class before it is remapped into a per-build package.
    static final String RUNTIME_ROOT = "dev/nativeobfuscator/runtime/";
    // The loader lives in a per-build package, so discover it by the Runtime<hash> class name
    // at any depth; callers confirm the full path against module.loader(id).
    static final Pattern RUNTIME_CLASS = Pattern.compile(
        "^(?:[^/]+/)+(Runtime[0-9a-f]{32})\\.class$");
    private static final Pattern RUNTIME_RESOURCE = Pattern.compile("^META-INF/(Runtime[0-9a-f]{32})/");
    private static final String RUNTIME_PREFIX = "Runtime";
    // Pronounceable CVCVCV segments derived from the build id. Alternating consonant/vowel
    // syllables are never Java keywords, and the package differs for every distinct build.
    private static final char[] PKG_CONSONANTS = "bcdfghjklmnprstv".toCharArray();
    private static final char[] PKG_VOWELS = "aeiou".toCharArray();

    static String runtimePackage(String id) {
        String hex = id.substring(RUNTIME_PREFIX.length());
        var pkg = new StringBuilder();
        int cursor = 0;
        for (int segment = 0; segment < 2; segment++) {
            if (segment > 0) pkg.append('/');
            for (int syllable = 0; syllable < 3; syllable++) {
                pkg.append(PKG_CONSONANTS[Character.digit(hex.charAt(cursor++), 16)]);
                pkg.append(PKG_VOWELS[Character.digit(hex.charAt(cursor++), 16) % PKG_VOWELS.length]);
            }
        }
        return pkg.append('/').toString();
    }

    private ModuleArchives() {}

    record Layout(Set<String> descriptors, boolean named, boolean multiRelease) {
        String loader(String id) {
            // Distinct protected named modules must be able to share one class loader.
            return runtimePackage(id) + (named ? "m" + id.substring(RUNTIME_PREFIX.length()) + "/" : "") + id;
        }

        // True only when a class entry is exactly the generated loader for this build's layout. The
        // Runtime<hash> simple name can also occur on an ordinary application class in another package,
        // which can never equal the generated per-build loader path, so it must not be treated as the
        // loader by either the staging verifier or the per-target reader (#15).
        boolean isGeneratedLoader(String classEntry, String id) {
            return classEntry.equals(loader(id) + ".class");
        }

        Set<String> runtimeIds(Set<String> entries, Set<String> originals) {
            var candidates = new LinkedHashSet<String>();
            for (String path : entries) {
                var resource = RUNTIME_RESOURCE.matcher(path);
                if (resource.find()) candidates.add(resource.group(1));
            }
            candidates.removeIf(id -> {
                String path = loader(id) + ".class";
                return originals.contains(path) || !entries.contains(path);
            });
            return candidates;
        }

        byte[] addPackages(String path, byte[] original, Set<String> packages) throws IOException {
            if (!descriptors.contains(path)) return original;
            try {
                var reader = new ClassReader(original);
                var descriptor = new ClassNode();
                reader.accept(descriptor, 0);
                if (!DESCRIPTOR.equals(descriptor.name + ".class") || descriptor.module == null)
                    throw new IOException("Invalid module descriptor " + path);
                // If ModulePackages is absent, the module finder discovers packages from the JAR.
                if (descriptor.module.packages == null) return original;
                for (String name : packages) {
                    if (!descriptor.module.packages.contains(name)) descriptor.module.packages.add(name);
                }
                var writer = new ClassWriter(reader, 0);
                descriptor.accept(writer);
                return writer.toByteArray();
            } catch (RuntimeException invalid) {
                throw new IOException("Invalid module descriptor " + path, invalid);
            }
        }
    }

    static Layout layout(Map<String, byte[]> entries) throws IOException {
        var manifest = MultiReleaseArchive.manifest(entries);
        boolean multiRelease = MultiReleaseArchive.enabled(manifest);
        var descriptors = new LinkedHashSet<String>();
        if (entries.containsKey(DESCRIPTOR)) descriptors.add(DESCRIPTOR);
        if (multiRelease) {
            for (String name : entries.keySet()) {
                var version = MultiReleaseArchive.versioned(name);
                if (version != null && version.path().equals(DESCRIPTOR)) descriptors.add(name);
            }
        }
        boolean named = !descriptors.isEmpty()
            || manifest != null && manifest.getMainAttributes().getValue(new Attributes.Name("Automatic-Module-Name")) != null;
        return new Layout(Set.copyOf(descriptors), named, multiRelease);
    }

    static byte[] relocatePackages(String path, byte[] original, Map<String, String> relocated) throws IOException {
        if (relocated.containsValue("")) throw new IOException("Named modules require a named destination package");
        try {
            var reader = new ClassReader(original);
            var descriptor = new ClassNode();
            reader.accept(descriptor, 0);
            if (descriptor.attrs != null)
                throw new IOException("Package relocation cannot rewrite custom attributes in " + path);
            // If ModulePackages is absent, the module finder discovers packages from the JAR.
            if (descriptor.module.packages == null) return original;
            var packages = new LinkedHashSet<String>();
            for (String name : descriptor.module.packages) {
                String replacement = relocated.get(name + "/");
                String value = replacement == null ? name : replacement.substring(0, replacement.length() - 1);
                if (!packages.add(value)) throw new IOException("Package relocation collides with a module package: " + value);
            }
            descriptor.module.packages.clear();
            descriptor.module.packages.addAll(packages);
            // Rebuild the pool so the former package names do not remain as unused constants.
            var writer = new ClassWriter(0);
            descriptor.accept(writer);
            return writer.toByteArray();
        } catch (RuntimeException invalid) {
            throw new IOException("Invalid module descriptor " + path, invalid);
        }
    }

    static Set<String> newPackages(String loader, Set<String> generatedClasses) {
        var packages = new LinkedHashSet<String>();
        packages.add(loader.substring(0, loader.lastIndexOf('/')));
        for (String entry : generatedClasses) {
            int separator = entry.lastIndexOf('/');
            if (separator > 0) packages.add(entry.substring(0, separator));
        }
        return packages;
    }
}
