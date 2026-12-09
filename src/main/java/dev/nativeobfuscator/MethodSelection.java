package dev.nativeobfuscator;

import java.util.List;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

record MethodSelection(String includeAnnotation, String excludeAnnotation) {
    static final MethodSelection NONE = new MethodSelection(null, null);

    boolean includes(ClassNode owner, MethodNode method) {
        if (includeAnnotation == null) return false;
        if (contains(method.visibleAnnotations, includeAnnotation)
            || contains(method.invisibleAnnotations, includeAnnotation)) return true;
        return !method.name.startsWith("<") && (method.access & (Opcodes.ACC_NATIVE | Opcodes.ACC_ABSTRACT)) == 0
            && (contains(owner.visibleAnnotations, includeAnnotation)
                || contains(owner.invisibleAnnotations, includeAnnotation));
    }

    boolean excludes(ClassNode owner, MethodNode method) {
        return has(owner, method, excludeAnnotation);
    }

    static String descriptor(String name) {
        if (name == null) return null;
        String internal = name.replace('.', '/');
        if (!internal.matches("[^/;\\[\\s#:]+(?:/[^/;\\[\\s#:]+)*"))
            throw new IllegalArgumentException("Expected a binary class name for the selection annotation");
        return "L" + internal + ";";
    }

    private static boolean has(ClassNode owner, MethodNode method, String descriptor) {
        return descriptor != null && (contains(owner.visibleAnnotations, descriptor)
            || contains(owner.invisibleAnnotations, descriptor) || contains(method.visibleAnnotations, descriptor)
            || contains(method.invisibleAnnotations, descriptor));
    }

    private static boolean contains(List<AnnotationNode> annotations, String descriptor) {
        return annotations != null && annotations.stream().anyMatch(annotation -> annotation.desc.equals(descriptor));
    }
}
