package dev.nativeobfuscator.translate;

import java.io.IOException;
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
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Type;

/** Nominal relationships from selected archive and trusted platform headers. */
public final class ReferenceHierarchy {
    public static final ReferenceHierarchy EMPTY = new ReferenceHierarchy(Map.of());
    private static final Module JAVA_BASE = Object.class.getModule();
    private static final Set<String> JAVA_BASE_PACKAGES = JAVA_BASE.getPackages();
    private static final int SERIALIZATION_ANCESTOR_LIMIT = 4096;
    private static final int CACHED_PLATFORM_LIMIT = 4096;
    private static final int CACHED_ASSIGNMENT_LIMIT = 4096;

    private record Assignment(String actual, String expected) {}

    private final Map<String, List<String>> parents;
    private final Map<Assignment, Boolean> answers = new HashMap<>();
    private final Map<String, List<String>> platformParents = new HashMap<>();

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
            if (ancestor.equals("java/lang/Object") || visited.contains(ancestor)) continue;
            if (visited.size() >= SERIALIZATION_ANCESTOR_LIMIT) {
                incomplete = true;
                continue;
            }
            visited.add(ancestor);
            var supers = parents.get(ancestor);
            if (supers == null) {
                supers = platformParents(ancestor, false);
                if (supers.isEmpty()) incomplete = true;
            }
            pending.addAll(supers);
        }
        return incomplete ? Serialization.UNKNOWN : Serialization.NON_SERIALIZABLE;
    }

    private List<String> platformParents(String name, boolean referenceProof) {
        int slash = name.lastIndexOf('/');
        if (slash < 0) return List.of();
        String packageName = name.substring(0, slash).replace('/', '.');
        // The VM reserves java.* for platform classes. Names outside that namespace can
        // resolve to an application definition, including when archive headers are ambiguous.
        if (referenceProof ? !name.startsWith("java/") || !JAVA_BASE.isExported(packageName)
                           : !JAVA_BASE_PACKAGES.contains(packageName)) return List.of();
        if (platformParents.size() < CACHED_PLATFORM_LIMIT)
            return platformParents.computeIfAbsent(name, ReferenceHierarchy::readPlatformParents);
        List<String> cached = platformParents.get(name);
        return cached != null ? cached : readPlatformParents(name);
    }

    private static List<String> readPlatformParents(String name) {
        // Read the tool JVM's java.base classfile without loading an application class.
        // The platform hierarchy can change across JDK versions.
        try (var input = JAVA_BASE.getResourceAsStream(name + ".class")) {
            if (input == null) return List.of();
            var header = new ClassReader(input);
            if (!name.equals(header.getClassName())) return List.of();
            var supers = new ArrayList<>(List.of(header.getInterfaces()));
            if (header.getSuperName() != null) supers.addFirst(header.getSuperName());
            return List.copyOf(supers);
        } catch (IOException | IllegalArgumentException unavailable) {
            return List.of();
        }
    }

    boolean proves(Type actual, Type expected) {
        if (actual.getSort() == Type.ARRAY && expected.getSort() == Type.ARRAY)
            return proves(Type.getType(actual.getDescriptor().substring(1)), Type.getType(expected.getDescriptor().substring(1)));
        if (actual.getSort() != Type.OBJECT || expected.getSort() != Type.OBJECT) return false;
        var query = new Assignment(actual.getInternalName(), expected.getInternalName());
        if (answers.size() < CACHED_ASSIGNMENT_LIMIT) return answers.computeIfAbsent(query, this::search);
        Boolean cached = answers.get(query);
        return cached != null ? cached : search(query);
    }

    boolean provesSuperclass(String direct, String expected) {
        if (direct == null) return false;
        if (expected.equals("java/lang/Object")) return true;
        var visited = new HashSet<String>();
        for (String current = direct; visited.add(current); ) {
            if (current.equals(expected)) return true;
            var supers = parents.get(current);
            // Archive headers put the superclass last. Platform headers put it first.
            if (supers != null) {
                if (supers.isEmpty()) return false;
                current = supers.getLast();
            } else {
                supers = platformParents(current, true);
                if (supers.isEmpty()) return false;
                current = supers.getFirst();
            }
        }
        return false;
    }

    private boolean search(Assignment query) {
        var visited = new HashSet<String>();
        var pending = new ArrayDeque<String>();
        pending.add(query.actual);
        while (!pending.isEmpty()) {
            String current = pending.removeFirst();
            if (current.equals(query.expected)) return true;
            if (visited.add(current)) {
                var supers = parents.get(current);
                pending.addAll(supers != null ? supers : platformParents(current, true));
            }
        }
        return false;
    }
}
