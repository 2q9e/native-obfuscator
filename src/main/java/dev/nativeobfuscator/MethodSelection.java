package dev.nativeobfuscator;

import java.util.List;
import java.util.Set;
import javax.lang.model.SourceVersion;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

record MethodSelection(String includeAnnotation, String excludeAnnotation, boolean simpleNames) {
    enum Choice {
        OUTSIDE(null), INCLUDED(null), EXCLUDED("matched --exclude"), ANNOTATION("matched --exclude-annotation"),
        XML_PATTERN("matched JNIC exclude"), XML_ANNOTATION("matched JNIC excludeAnnotation");

        final String reason;

        Choice(String reason) {
            this.reason = reason;
        }
    }

    static final MethodSelection NONE = new MethodSelection(null, null);
    private static final Set<String> RESTRICTED_TYPE_NAMES = Set.of("permits", "record", "sealed", "var", "yield");

    MethodSelection {
        if (includeAnnotation == null && excludeAnnotation == null) simpleNames = false;
    }

    MethodSelection(String includeAnnotation, String excludeAnnotation) {
        this(includeAnnotation, excludeAnnotation, false);
    }

    static MethodSelection parse(String include, String exclude, String match, String option) {
        return switch (match) {
            case "full" -> new MethodSelection(descriptor(include), descriptor(exclude));
            case "simple" -> new MethodSelection(simpleName(include), simpleName(exclude), true);
            default -> throw new IllegalArgumentException("Expected " + option + " full or simple");
        };
    }

    boolean includes(ClassNode owner, MethodNode method) {
        if (includeAnnotation == null) return false;
        if (onMethod(method, includeAnnotation)) return true;
        return !method.name.startsWith("<") && (method.access & (Opcodes.ACC_NATIVE | Opcodes.ACC_ABSTRACT)) == 0
            && onClass(owner, includeAnnotation);
    }

    boolean excludes(ClassNode owner, MethodNode method) {
        return onClass(owner, excludeAnnotation) || onMethod(method, excludeAnnotation);
    }

    boolean onClass(ClassNode owner, String annotation) {
        return annotation != null && (contains(owner.visibleAnnotations, annotation)
            || contains(owner.invisibleAnnotations, annotation));
    }

    boolean onMethod(MethodNode method, String annotation) {
        return annotation != null && (contains(method.visibleAnnotations, annotation)
            || contains(method.invisibleAnnotations, annotation));
    }

    static String descriptor(String name) {
        if (name == null) return null;
        String internal = name.replace('.', '/');
        if (!internal.matches("[^/;\\[\\s#:]+(?:/[^/;\\[\\s#:]+)*"))
            throw new IllegalArgumentException("Expected a binary class name for the selection annotation");
        return "L" + internal + ";";
    }

    static String simpleName(String name) {
        if (name == null) return null;
        if (!SourceVersion.isIdentifier(name) || SourceVersion.isKeyword(name)
                || RESTRICTED_TYPE_NAMES.contains(name) || name.codePoints().anyMatch(Character::isIdentifierIgnorable))
            throw new IllegalArgumentException("Expected a simple Java type name for the selection annotation");
        return name;
    }

    private boolean contains(List<AnnotationNode> annotations, String name) {
        return annotations != null && annotations.stream().anyMatch(annotation -> matches(annotation.desc, name));
    }

    private boolean matches(String descriptor, String name) {
        if (!simpleNames) return name.equals(descriptor);
        if (descriptor == null || descriptor.length() < 3 || descriptor.charAt(0) != 'L'
                || descriptor.charAt(descriptor.length() - 1) != ';') return false;
        int start = Math.max(1, descriptor.lastIndexOf('/') + 1);
        return descriptor.length() - start - 1 == name.length() && descriptor.startsWith(name, start);
    }

    @Override
    public String toString() {
        // Full-name selections contribute this existing spelling to the runtime identity.
        return "MethodSelection[includeAnnotation=" + includeAnnotation + ", excludeAnnotation=" + excludeAnnotation
            + (simpleNames ? ", simpleNames=true]" : "]");
    }
}
