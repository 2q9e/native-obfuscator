package dev.nativeobfuscator;

import java.util.ArrayDeque;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Map;
import java.util.Set;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.FieldVisitor;
import org.objectweb.asm.Handle;
import org.objectweb.asm.MethodVisitor;
import static org.objectweb.asm.Opcodes.ASM9;

/** Counts literal uses still represented in JVM class structures after rewriting. */
final class NativeStringCoverage extends ClassVisitor {
    private long loads;
    private long constants;
    private long bootstrapArguments;
    private final Set<ConstantDynamic> countedDynamics = Collections.newSetFromMap(new IdentityHashMap<>());

    private NativeStringCoverage() {
        super(ASM9);
    }

    static String inspect(Map<String, byte[]> entries, Set<String> runtimeClasses) {
        var count = new NativeStringCoverage();
        entries.forEach((name, bytes) -> {
            if (name.endsWith(".class") && !runtimeClasses.contains(name)) {
                count.countedDynamics.clear();
                new ClassReader(bytes).accept(count, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            }
        });
        return count.loads + " JVM string loads (including bridges), "
            + count.constants + " field ConstantValue strings, "
            + count.bootstrapArguments + " string bootstrap arguments; metadata and resources are outside native string protection";
    }

    @Override
    public FieldVisitor visitField(int access, String name, String descriptor, String signature, Object value) {
        if (value instanceof String) constants++;
        return null;
    }

    @Override
    public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
        return new MethodVisitor(ASM9) {
            @Override
            public void visitLdcInsn(Object value) {
                if (value instanceof String) loads++;
                else bootstrapArgument(value);
            }

            @Override
            public void visitInvokeDynamicInsn(String name, String descriptor, Handle bootstrap, Object... arguments) {
                for (Object value : arguments) bootstrapArgument(value);
            }
        };
    }

    private void bootstrapArgument(Object value) {
        if (value instanceof String) {
            bootstrapArguments++;
        } else if (value instanceof ConstantDynamic root && countedDynamics.add(root)) {
            var pending = new ArrayDeque<ConstantDynamic>();
            pending.push(root);
            while (!pending.isEmpty()) {
                var constant = pending.pop();
                for (int i = 0; i < constant.getBootstrapMethodArgumentCount(); i++) {
                    Object argument = constant.getBootstrapMethodArgument(i);
                    if (argument instanceof String) bootstrapArguments++;
                    else if (argument instanceof ConstantDynamic nested && countedDynamics.add(nested))
                        pending.push(nested);
                }
            }
        }
    }
}
