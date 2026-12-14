package dev.nativeobfuscator;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.objectweb.asm.AnnotationVisitor;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

final class MixinTargets {
    private static final String MIXIN = "Lorg/spongepowered/asm/mixin/Mixin;";
    private static final Pattern SELECTOR_TYPE = Pattern.compile("L([^;()\\[\\s]+);");
    private static final List<String> INJECTION_PACKAGES = List.of(
        "Lorg/spongepowered/asm/mixin/injection/", "Lcom/llamalad7/mixinextras/injector/"
    );

    private MixinTargets() {}

    static void collect(Map<String, byte[]> jar, Map<String, String> classes, boolean classMapping) throws IOException {
        for (var entry : jar.entrySet()) {
            if (!entry.getKey().endsWith(".class")) continue;
            var reader = ClassEntry.matching(entry.getKey(), ClassEntry.logicalPath(entry.getKey()), entry.getValue());
            if (reader == null) continue;
            try {
                reader.accept(new MixinVisitor(classes, classMapping),
                    ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            } catch (RuntimeException failure) {
                throw new IOException("Invalid class while checking Mixin targets: " + entry.getKey(), failure);
            }
        }
    }

    static void keepSelectorTypes(Map<String, String> classes, String selector, String reason) {
        var matcher = SELECTOR_TYPE.matcher(selector);
        while (matcher.find()) classes.putIfAbsent(matcher.group(1).replace('.', '/'), reason);
    }

    private static final class MixinVisitor extends ClassVisitor {
        private final Map<String, String> classes;
        private final boolean classMapping;
        private String owner;
        private boolean mixin;

        MixinVisitor(Map<String, String> classes, boolean classMapping) {
            super(Opcodes.ASM9);
            this.classes = classes;
            this.classMapping = classMapping;
        }

        @Override
        public void visit(int version, int access, String name, String signature, String superName, String[] interfaces) {
            owner = name;
        }

        @Override
        public AnnotationVisitor visitAnnotation(String descriptor, boolean visible) {
            if (!descriptor.equals(MIXIN)) return null;
            mixin = true;
            classes.put(owner, "Mixin class");
            return new AnnotationVisitor(Opcodes.ASM9) {
                @Override
                public AnnotationVisitor visitArray(String name) {
                    if (!name.equals("value") && !name.equals("targets")) return null;
                    return new AnnotationVisitor(Opcodes.ASM9) {
                        @Override
                        public void visit(String ignored, Object value) {
                            if (value instanceof Type type && type.getSort() == Type.OBJECT)
                                keepTarget(type.getInternalName());
                            else if (value instanceof String target) keepTarget(target);
                        }
                    };
                }
            };
        }

        private void keepTarget(String name) {
            if (name.isBlank()) return;
            String internal = name.replace('.', '/');
            if (!"Mixin class".equals(classes.get(internal))) classes.put(internal, "Mixin target");
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor, String signature,
                                         String[] exceptions) {
            if (!mixin || !classMapping) return null;
            return new MethodVisitor(Opcodes.ASM9) {
                @Override
                public AnnotationVisitor visitAnnotation(String annotation, boolean visible) {
                    return INJECTION_PACKAGES.stream().anyMatch(annotation::startsWith)
                        ? new SelectorVisitor(classes, null) : null;
                }
            };
        }
    }

    private static final class SelectorVisitor extends AnnotationVisitor {
        private final Map<String, String> classes;
        private final String arrayName;

        SelectorVisitor(Map<String, String> classes, String arrayName) {
            super(Opcodes.ASM9);
            this.classes = classes;
            this.arrayName = arrayName;
        }

        @Override
        public void visit(String name, Object value) {
            String key = name == null ? arrayName : name;
            if (value instanceof String selector && ("method".equals(key) || "target".equals(key)))
                keepSelectorTypes(classes, selector, "Mixin selector type");
        }

        @Override
        public AnnotationVisitor visitArray(String name) {
            return new SelectorVisitor(classes, name);
        }

        @Override
        public AnnotationVisitor visitAnnotation(String name, String descriptor) {
            return new SelectorVisitor(classes, null);
        }
    }
}
