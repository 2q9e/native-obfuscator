package dev.nativeobfuscator.translate;

import java.io.IOException;
import java.lang.module.ModuleFinder;
import java.lang.module.ModuleReference;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Type;

/** Nominal relationships from selected archive and trusted platform headers. */
public final class ReferenceHierarchy {
    public static final ReferenceHierarchy EMPTY = new ReferenceHierarchy(Map.of());
    private static final String OBJECT = "java/lang/Object";
    private static final ModuleLayer BOOT_LAYER = ModuleLayer.boot();
    private static final ModuleFinder SYSTEM_MODULES = ModuleFinder.ofSystem();
    private static final Set<String> JAVA_BASE_PACKAGES = Object.class.getModule().getPackages();
    private static final PlatformModule JAVA_BASE_IMAGE = systemModule(Object.class.getModule());
    private static final Map<String, PlatformModule> EXPORTED_PLATFORM_PACKAGES = exportedPlatformPackages();
    private static final int ANCESTOR_LIMIT = 4096;
    private static final int CACHED_PLATFORM_LIMIT = 4096;
    private static final int CACHED_RELATION_LIMIT = 4096;

    private record Assignment(String actual, String expected) {}
    private record Merge(String left, String right) {}
    private record PlatformModule(ModuleReference configured, ModuleReference image) {}

    private final Map<String, List<String>> parents;
    private final Map<Assignment, Boolean> answers = new ConcurrentHashMap<>();
    private final Map<Merge, String> commonSuperclasses = new ConcurrentHashMap<>();
    private final Map<String, List<String>> platformParents = new ConcurrentHashMap<>();

    public ReferenceHierarchy(Map<String, List<String>> parents) {
        var copy = new HashMap<String, List<String>>();
        parents.forEach((type, supers) -> copy.put(type, List.copyOf(supers)));
        this.parents = Map.copyOf(copy);
    }

    public void updateDigest(MessageDigest digest) {
        digest.update("dependency hierarchy".getBytes(StandardCharsets.US_ASCII));
        var length = ByteBuffer.allocate(Integer.BYTES);
        digest.update(length.putInt(0, parents.size()).array());
        for (var definition : new TreeMap<>(parents).entrySet()) {
            updateString(digest, length, definition.getKey());
            var supers = definition.getValue();
            digest.update(length.putInt(0, supers.size()).array());
            for (String parent : supers) updateString(digest, length, parent);
        }
    }

    private static void updateString(MessageDigest digest, ByteBuffer length, String value) {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        digest.update(length.putInt(0, bytes.length).array());
        digest.update(bytes);
    }

    public enum Serialization { SERIALIZABLE, NON_SERIALIZABLE, UNKNOWN }

    public Serialization serialization(String superName, List<String> interfaces) {
        var pending = new ArrayDeque<>(interfaces);
        var visited = new HashSet<String>();
        if (superName != null) pending.addFirst(superName);
        boolean incomplete = false;
        while (!pending.isEmpty()) {
            String ancestor = pending.removeFirst();
            if (ancestor.equals("java/io/Serializable") || ancestor.equals("java/io/Externalizable"))
                return Serialization.SERIALIZABLE;
            if (ancestor.equals(OBJECT) || visited.contains(ancestor)) continue;
            if (visited.size() >= ANCESTOR_LIMIT) {
                incomplete = true;
                continue;
            }
            visited.add(ancestor);
            var supers = ancestor.startsWith("java/") ? null : parents.get(ancestor);
            if (supers == null) {
                supers = platformParents(ancestor, false);
                if (supers.isEmpty()) incomplete = true;
            }
            pending.addAll(supers);
        }
        return incomplete ? Serialization.UNKNOWN : Serialization.NON_SERIALIZABLE;
    }

    private static Map<String, PlatformModule> exportedPlatformPackages() {
        var packages = new HashMap<String, PlatformModule>();
        for (Module module : BOOT_LAYER.modules()) {
            PlatformModule source = systemModule(module);
            if (source == null) continue;
            for (var exported : module.getDescriptor().exports())
                if (!exported.isQualified() && exported.source().startsWith("java.")) packages.put(exported.source(), source);
        }
        return Map.copyOf(packages);
    }

    private static PlatformModule systemModule(Module module) {
        var loader = module.getClassLoader();
        if (loader != null && loader != ClassLoader.getPlatformClassLoader()) return null;
        String name = module.getName();
        var image = SYSTEM_MODULES.find(name).orElse(null);
        var resolved = BOOT_LAYER.configuration().findModule(name).orElse(null);
        URI location = URI.create("jrt:/" + name);
        if (image == null || resolved == null || image.location().filter(location::equals).isEmpty()
            || resolved.reference().location().filter(location::equals).isEmpty()) return null;
        return new PlatformModule(resolved.reference(), image);
    }

    private List<String> platformParents(String name, boolean referenceProof) {
        int slash = name.lastIndexOf('/');
        if (slash < 0) return List.of();
        String packageName = name.substring(0, slash).replace('/', '.');
        // The VM reserves java.* for platform classes. Names outside that namespace can
        // resolve to an application definition, including when archive headers are ambiguous.
        PlatformModule exported = EXPORTED_PLATFORM_PACKAGES.get(packageName);
        PlatformModule module = !referenceProof && JAVA_BASE_PACKAGES.contains(packageName) ? JAVA_BASE_IMAGE : exported;
        if (module == null) return List.of();
        if (platformParents.size() < CACHED_PLATFORM_LIMIT)
            return platformParents.computeIfAbsent(name, key -> readPlatformParents(key, module));
        List<String> cached = platformParents.get(name);
        return cached != null ? cached : readPlatformParents(name, module);
    }

    private static List<String> readPlatformParents(String name, PlatformModule module) {
        String resource = name + ".class";
        try (var configured = module.configured.open()) {
            // A patched system module may keep its original module location. Verify the
            // individual class location, then read only from the immutable system image.
            URI source = configured.find(resource).orElse(null);
            String imagePath = "/" + module.image.descriptor().name() + "/" + resource;
            if (source == null || !"jrt".equals(source.getScheme()) || !imagePath.equals(source.getPath())) return List.of();
            try (var image = module.image.open(); var input = image.open(resource).orElse(null)) {
                if (input == null) return List.of();
                var header = new ClassReader(input);
                if (!name.equals(header.getClassName())) return List.of();
                var supers = new ArrayList<>(List.of(header.getInterfaces()));
                if (header.getSuperName() != null) supers.addFirst(header.getSuperName());
                return List.copyOf(supers);
            }
        } catch (IOException | IllegalArgumentException unavailable) {
            return List.of();
        }
    }

    boolean proves(Type actual, Type expected) {
        if (actual.getSort() == Type.ARRAY && expected.getSort() == Type.ARRAY)
            return proves(Type.getType(actual.getDescriptor().substring(1)), Type.getType(expected.getDescriptor().substring(1)));
        if (actual.getSort() != Type.OBJECT || expected.getSort() != Type.OBJECT) return false;
        var query = new Assignment(actual.getInternalName(), expected.getInternalName());
        if (answers.size() < CACHED_RELATION_LIMIT) return answers.computeIfAbsent(query, this::search);
        Boolean cached = answers.get(query);
        return cached != null ? cached : search(query);
    }

    boolean provesSuperclass(String direct, String expected) {
        if (direct == null) return false;
        if (expected.equals(OBJECT)) return true;
        var visited = new HashSet<String>();
        for (String current = direct; current != null && visited.add(current); current = directSuperclass(current)) {
            if (current.equals(expected)) return true;
        }
        return false;
    }

    String commonSuperclass(String left, String right) {
        if (left.equals(OBJECT) || right.equals(OBJECT)) return OBJECT;
        var query = left.compareTo(right) < 0 ? new Merge(left, right) : new Merge(right, left);
        if (commonSuperclasses.size() < CACHED_RELATION_LIMIT)
            return commonSuperclasses.computeIfAbsent(query, this::findCommonSuperclass);
        String cached = commonSuperclasses.get(query);
        return cached != null ? cached : findCommonSuperclass(query);
    }

    private String findCommonSuperclass(Merge query) {
        var leftAncestors = new HashSet<String>();
        String type = query.left;
        while (type != null && leftAncestors.size() < ANCESTOR_LIMIT && leftAncestors.add(type))
            type = directSuperclass(type);

        var visited = new HashSet<String>();
        for (type = query.right; type != null && visited.size() < ANCESTOR_LIMIT && visited.add(type);
             type = directSuperclass(type)) {
            if (leftAncestors.contains(type)) return type;
        }
        return OBJECT;
    }

    private String directSuperclass(String type) {
        // Archive headers put the superclass last. Platform headers put it first.
        boolean platform = type.startsWith("java/");
        var supers = referenceParents(type);
        return supers.isEmpty() ? null : platform ? supers.getFirst() : supers.getLast();
    }

    private List<String> referenceParents(String type) {
        return type.startsWith("java/") ? platformParents(type, true) : parents.getOrDefault(type, List.of());
    }

    private boolean search(Assignment query) {
        var visited = new HashSet<String>();
        var pending = new ArrayDeque<String>();
        pending.add(query.actual);
        while (!pending.isEmpty()) {
            String current = pending.removeFirst();
            if (current.equals(query.expected)) return true;
            if (visited.add(current)) pending.addAll(referenceParents(current));
        }
        return false;
    }
}
