package dev.nativeobfuscator;

import java.io.IOException;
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
    private long bridgeLoads;
    private long constants;
    private long bootstrapArguments;
    private long concatRecipes;
    private String owner;
    private final Set<String> generatedBridges;
    private final Set<ConstantDynamic> countedDynamics = Collections.newSetFromMap(new IdentityHashMap<>());

    private NativeStringCoverage(Set<String> generatedBridges) {
        super(ASM9);
        this.generatedBridges = generatedBridges;
    }

    static String inspect(Map<String, byte[]> entries, Set<String> runtimeClasses, Set<String> generatedBridges) throws IOException {
        var count = new NativeStringCoverage(generatedBridges);
        for (var entry : entries.entrySet()) {
            String name = entry.getKey();
            if (name.endsWith(".class") && !runtimeClasses.contains(name)) {
                var reader = ClassEntry.matching(name, ClassEntry.logicalPath(name), entry.getValue());
                if (reader == null) continue;
                count.countedDynamics.clear();
                reader.accept(count, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            }
        }
        return count.loads + " retained JVM string loads, " + count.bridgeLoads
            + " generated JVM bridge string loads (including constructor arguments), "
            + count.constants + " field ConstantValue strings, "
            + count.bootstrapArguments + " string bootstrap arguments (" + count.concatRecipes
            + " concatenation recipes); counts before optional JVM string protection; metadata and resources excluded";
    }

    @Override
    public void visit(int version, int access, String name, String signature, String parent, String[] interfaces) {
        owner = name;
    }

    @Override
    public FieldVisitor visitField(int access, String name, String descriptor, String signature, Object value) {
        if (value instanceof String) constants++;
        return null;
    }

    @Override
    public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
        boolean bridge = generatedBridges.contains(owner + "#" + name + descriptor);
        return new MethodVisitor(ASM9) {
            @Override
            public void visitLdcInsn(Object value) {
                if (value instanceof String) {
                    if (bridge) bridgeLoads++;
                    else loads++;
                } else bootstrapArgument(value);
            }

            @Override
            public void visitInvokeDynamicInsn(String name, String descriptor, Handle bootstrap, Object... arguments) {
                if (bootstrap.getOwner().equals("java/lang/invoke/StringConcatFactory")
                    && bootstrap.getName().equals("makeConcatWithConstants")
                    && arguments.length > 0) concatRecipes++;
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
