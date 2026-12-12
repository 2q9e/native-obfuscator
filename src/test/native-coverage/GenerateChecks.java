import dev.nativeobfuscator.translate.MethodCompiler;
import java.lang.invoke.LambdaMetafactory;
import java.nio.file.Files;
import java.nio.file.Path;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;
import static org.objectweb.asm.Opcodes.*;

/** Generates legal raw narrowing bytecode and tests malformed operand rejection. */
public final class GenerateChecks {
    private static void reject(ClassNode owner, MethodNode method) throws Exception {
        try { MethodCompiler.compile(owner, method, "invalid"); }
        catch (MethodCompiler.Unsupported expected) {
            if (expected.getMessage().isEmpty()) throw new AssertionError("Missing diagnostic");
            return;
        }
        throw new AssertionError("Malformed operand shape accepted: " + method.name);
    }

    private static void rejectSuper(ClassNode owner, MethodNode method, String diagnostic) throws Exception {
        try { MethodCompiler.compileWithBridges(owner, method, "invalid", "", null); }
        catch (MethodCompiler.Unsupported expected) {
            if (expected.getMessage().contains(diagnostic)) return;
            throw new AssertionError("Unexpected super call diagnostic", expected);
        }
        throw new AssertionError("Malformed super call accepted: " + method.name);
    }

    private static void referenceConstant(ClassWriter writer, String name, String type, Object constant) {
        var literal = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, name, "()L" + type + ";", null, null);
        literal.visitCode();
        literal.visitLdcInsn(constant);
        literal.visitInsn(ARETURN);
        literal.visitMaxs(0, 0);
        literal.visitEnd();
    }

    private static void literalFixtures(ClassWriter writer) {
        referenceConstant(writer, "covMethodTypeLiteral", "java/lang/invoke/MethodType",
            Type.getMethodType("(J[Ljava/lang/String;)I"));
        referenceConstant(writer, "covHandleLiteral", "java/lang/invoke/MethodHandle",
            new Handle(H_INVOKESTATIC, "RawOps", "lambdaTarget", "(I)I", false));
        referenceConstant(writer, "covMissingHandle", "java/lang/invoke/MethodHandle",
            new Handle(H_INVOKESTATIC, "RawOps", "undefinedMethod", "(I)I", false));

        var missing = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covMissingLiteral", "(Z)I", null, null);
        var resolve = new Label();
        var end = new Label();
        var handler = new Label();
        missing.visitCode();
        missing.visitTryCatchBlock(resolve, end, handler, "java/lang/NoClassDefFoundError");
        missing.visitVarInsn(ILOAD, 0);
        missing.visitJumpInsn(IFNE, resolve);
        missing.visitInsn(ICONST_0);
        missing.visitInsn(IRETURN);
        missing.visitLabel(resolve);
        missing.visitLdcInsn(Type.getObjectType("MissingLiteralTarget"));
        missing.visitLabel(end);
        missing.visitInsn(POP);
        missing.visitInsn(ICONST_1);
        missing.visitInsn(IRETURN);
        missing.visitLabel(handler);
        missing.visitInsn(POP);
        missing.visitInsn(ICONST_2);
        missing.visitInsn(IRETURN);
        missing.visitMaxs(0, 0);
        missing.visitEnd();
    }

    private static void constructorFixtures(ClassWriter writer) {
        String allocation = "Coverage$LiteralConstruction";
        var missing = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covMissingConstructorLiteral",
            "(Z)Ljava/lang/Object;", null, null);
        var allocate = new Label();
        missing.visitCode();
        missing.visitVarInsn(ILOAD, 0);
        missing.visitJumpInsn(IFNE, allocate);
        missing.visitInsn(ACONST_NULL);
        missing.visitInsn(ARETURN);
        missing.visitLabel(allocate);
        missing.visitTypeInsn(NEW, allocation);
        missing.visitInsn(DUP);
        missing.visitLdcInsn(Type.getObjectType("MissingConstructorArgument"));
        missing.visitMethodInsn(INVOKESPECIAL, allocation, "<init>", "(Ljava/lang/Class;)V", false);
        missing.visitInsn(ARETURN);
        missing.visitMaxs(0, 0);
        missing.visitEnd();

        allocation = "java/lang/StringBuilder";
        var split = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "rejectSplitAllocation",
            "(I)Ljava/lang/StringBuilder;", null, null);
        var start = new Label();
        var end = new Label();
        var handler = new Label();
        split.visitCode();
        split.visitTryCatchBlock(start, end, handler, "java/lang/RuntimeException");
        split.visitTypeInsn(NEW, allocation);
        split.visitInsn(DUP);
        split.visitLabel(start);
        split.visitVarInsn(ILOAD, 0);
        split.visitMethodInsn(INVOKESTATIC, "java/lang/Math", "abs", "(I)I", false);
        split.visitLabel(end);
        split.visitMethodInsn(INVOKESPECIAL, allocation, "<init>", "(I)V", false);
        split.visitInsn(ARETURN);
        split.visitLabel(handler);
        split.visitInsn(POP);
        split.visitInsn(ACONST_NULL);
        split.visitInsn(ARETURN);
        split.visitMaxs(0, 0);
        split.visitEnd();

        var oversized = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "rejectLongAllocation",
            "()Ljava/lang/StringBuilder;", null, null);
        oversized.visitCode();
        oversized.visitTypeInsn(NEW, allocation);
        oversized.visitInsn(DUP);
        oversized.visitInsn(ICONST_0);
        for (int i = 0; i < 64; i++) {
            oversized.visitInsn(ICONST_1);
            oversized.visitInsn(IADD);
        }
        oversized.visitMethodInsn(INVOKESPECIAL, allocation, "<init>", "(I)V", false);
        oversized.visitInsn(ARETURN);
        oversized.visitMaxs(0, 0);
        oversized.visitEnd();
    }

    private static void widenedConstructorFixture(Path classes) throws Exception {
        var writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        writer.visit(V21, ACC_PUBLIC | ACC_FINAL, "RawConstructorFrame", null, "java/lang/Object", null);
        var method = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covWidenedConstructorStack",
            "(ZLjava/util/ArrayList;Ljava/util/LinkedList;)Ljava/lang/Object;", null, null);
        String reference = "java/util/concurrent/atomic/AtomicReference";
        Object[] locals = {INTEGER, "java/util/ArrayList", "java/util/LinkedList"};
        var allocation = new Label();
        var second = new Label();
        var joined = new Label();
        method.visitCode();
        method.visitLabel(allocation);
        method.visitTypeInsn(NEW, reference);
        method.visitInsn(DUP);
        method.visitVarInsn(ILOAD, 0);
        method.visitJumpInsn(IFEQ, second);
        method.visitVarInsn(ALOAD, 1);
        method.visitJumpInsn(GOTO, joined);
        method.visitLabel(second);
        method.visitFrame(F_FULL, locals.length, locals, 2, new Object[]{allocation, allocation});
        method.visitVarInsn(ALOAD, 2);
        method.visitLabel(joined);
        // The common superclass is AbstractList. The original frame legally widens it to Object.
        method.visitFrame(F_FULL, locals.length, locals, 3, new Object[]{allocation, allocation, "java/lang/Object"});
        method.visitMethodInsn(INVOKESPECIAL, reference, "<init>", "(Ljava/lang/Object;)V", false);
        method.visitMethodInsn(INVOKEVIRTUAL, reference, "get", "()Ljava/lang/Object;", false);
        method.visitInsn(ARETURN);
        method.visitMaxs(0, 0);
        method.visitEnd();
        crossedConstructorFixture(writer);
        writer.visitEnd();
        Files.write(classes.resolve("RawConstructorFrame.class"), writer.toByteArray());
    }

    private static void crossedConstructorFixture(ClassWriter writer) {
        String reference = "java/util/concurrent/atomic/AtomicReference";
        var method = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "rejectCrossedNestedAllocation",
            "(ZLjava/lang/Object;)Ljava/lang/Object;", null, null);
        Object[] locals = {INTEGER, "java/lang/Object"};
        var outer = new Label();
        var inner = new Label();
        var alternate = new Label();
        var joined = new Label();
        method.visitCode();
        method.visitLabel(outer);
        method.visitTypeInsn(NEW, reference);
        method.visitInsn(DUP);
        method.visitLabel(inner);
        method.visitTypeInsn(NEW, reference);
        method.visitInsn(DUP);
        method.visitVarInsn(ILOAD, 0);
        method.visitJumpInsn(IFEQ, alternate);
        method.visitInsn(ACONST_NULL);
        method.visitMethodInsn(INVOKESPECIAL, reference, "<init>", "(Ljava/lang/Object;)V", false);
        method.visitJumpInsn(GOTO, joined);
        method.visitLabel(alternate);
        // This path still holds both uninitialized allocations after the first inner constructor site.
        method.visitFrame(F_FULL, locals.length, locals, 4, new Object[]{outer, outer, inner, inner});
        method.visitVarInsn(ALOAD, 1);
        method.visitMethodInsn(INVOKESPECIAL, reference, "<init>", "(Ljava/lang/Object;)V", false);
        method.visitLabel(joined);
        method.visitFrame(F_FULL, locals.length, locals, 3, new Object[]{outer, outer, reference});
        method.visitMethodInsn(INVOKESPECIAL, reference, "<init>", "(Ljava/lang/Object;)V", false);
        method.visitMethodInsn(INVOKEVIRTUAL, reference, "get", "()Ljava/lang/Object;", false);
        method.visitTypeInsn(CHECKCAST, reference);
        method.visitMethodInsn(INVOKEVIRTUAL, reference, "get", "()Ljava/lang/Object;", false);
        method.visitInsn(ARETURN);
        method.visitMaxs(0, 0);
        method.visitEnd();
    }

    private static void lambdaLayoutFixtures(ClassWriter writer) {
        String typed = "(Ljava/lang/String;)Ljava/lang/String;";
        String erased = "(Ljava/lang/Object;)Ljava/lang/Object;";
        String factory = "()Ljava/util/function/Function;";
        var target = writer.visitMethod(ACC_PRIVATE | ACC_STATIC, "lambdaStringTarget", typed, null, null);
        target.visitCode();
        target.visitVarInsn(ALOAD, 0);
        target.visitInsn(ARETURN);
        target.visitMaxs(0, 0);
        target.visitEnd();
        var bootstrap = new Handle(H_INVOKESTATIC, "java/lang/invoke/LambdaMetafactory", "altMetafactory",
            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;"
                + "[Ljava/lang/Object;)Ljava/lang/invoke/CallSite;", false);
        var implementation = new Handle(H_INVOKESTATIC, "RawOps", "lambdaStringTarget", typed, false);
        var bridge = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covLambdaBridge", factory, null, null);
        bridge.visitCode();
        bridge.visitInvokeDynamicInsn("apply", factory, bootstrap, Type.getMethodType(erased), implementation,
            Type.getMethodType(typed), LambdaMetafactory.FLAG_MARKERS | LambdaMetafactory.FLAG_BRIDGES,
            1, Type.getObjectType("Coverage$StringFunction"), 1, Type.getMethodType(typed));
        bridge.visitInsn(ARETURN);
        bridge.visitMaxs(0, 0);
        bridge.visitEnd();

        var malformed = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "rejectMalformedLambdaLayout", factory, null, null);
        malformed.visitCode();
        malformed.visitInvokeDynamicInsn("apply", factory, bootstrap, Type.getMethodType(erased), implementation,
            Type.getMethodType(typed), LambdaMetafactory.FLAG_MARKERS, 1);
        malformed.visitInsn(ARETURN);
        malformed.visitMaxs(0, 0);
        malformed.visitEnd();
    }

    private static void superFixtures(ClassWriter raw, Path classes) throws Exception {
        String parent = "java/lang/Object";
        for (int multiplier = 2; multiplier <= 3; multiplier++) {
            String name = multiplier == 2 ? "RawSpecialBase" : "RawSpecialMiddle";
            var writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
            writer.visit(V21, ACC_SUPER, name, null, parent, null);
            var constructor = writer.visitMethod(0, "<init>", "()V", null, null);
            constructor.visitCode();
            constructor.visitVarInsn(ALOAD, 0);
            constructor.visitMethodInsn(INVOKESPECIAL, parent, "<init>", "()V", false);
            constructor.visitInsn(RETURN);
            constructor.visitMaxs(0, 0);
            constructor.visitEnd();
            var score = writer.visitMethod(ACC_PROTECTED, "score", "(I)I", null, null);
            score.visitCode();
            score.visitVarInsn(ILOAD, 1);
            score.visitIntInsn(BIPUSH, multiplier);
            score.visitInsn(IMUL);
            score.visitInsn(IRETURN);
            score.visitMaxs(0, 0);
            score.visitEnd();
            if (multiplier == 3) {
                writer.visitField(ACC_STATIC | ACC_FINAL, "inheritedFinal", "I", null, 23).visitEnd();
                var staticTarget = writer.visitMethod(ACC_STATIC, "inheritedStatic", "()I", null, null);
                staticTarget.visitCode();
                staticTarget.visitInsn(ICONST_1);
                staticTarget.visitInsn(IRETURN);
                staticTarget.visitMaxs(0, 0);
                staticTarget.visitEnd();
            }
            writer.visitEnd();
            Files.write(classes.resolve(name + ".class"), writer.toByteArray());
            parent = name;
        }
        var ancestor = raw.visitMethod(ACC_PUBLIC, "covAncestorSuper", "(I)I", null, null);
        ancestor.visitCode();
        ancestor.visitVarInsn(ALOAD, 0);
        ancestor.visitVarInsn(ILOAD, 1);
        ancestor.visitMethodInsn(INVOKESPECIAL, "RawSpecialBase", "score", "(I)I", false);
        ancestor.visitInsn(IRETURN);
        ancestor.visitMaxs(0, 0);
        ancestor.visitEnd();
        for (boolean missing : new boolean[]{false, true}) {
            var method = raw.visitMethod(ACC_PUBLIC | ACC_STATIC, missing ? "covMissingSuper" : "covNullSuper",
                "(LRawOps;)I", null, null);
            method.visitCode();
            method.visitVarInsn(ALOAD, 0);
            method.visitInsn(ICONST_1);
            method.visitMethodInsn(INVOKESPECIAL, "RawSpecialMiddle", missing ? "missing" : "score", "(I)I", false);
            method.visitInsn(IRETURN);
            method.visitMaxs(0, 0);
            method.visitEnd();
        }
    }

    private static void ownLinkageFixtures(ClassWriter writer) {
        var special = writer.visitMethod(ACC_PUBLIC, "covOwnInheritedSpecial", "(I)I", null, null);
        special.visitCode();
        special.visitVarInsn(ALOAD, 0);
        special.visitVarInsn(ILOAD, 1);
        special.visitMethodInsn(INVOKESPECIAL, "RawOps", "score", "(I)I", false);
        special.visitInsn(IRETURN);
        special.visitMaxs(0, 0);
        special.visitEnd();

        for (boolean missing : new boolean[]{true, false}) {
            var call = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, missing ? "covOwnMissingMethod" : "covOwnInheritedWrongCall",
                "()I", null, null);
            call.visitCode();
            call.visitInsn(ACONST_NULL);
            call.visitMethodInsn(INVOKEVIRTUAL, "RawOps", missing ? "missing" : "inheritedStatic", "()I", false);
            call.visitInsn(IRETURN);
            call.visitMaxs(0, 0);
            call.visitEnd();

            var field = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, missing ? "covOwnMissingField" : "covOwnInheritedWrongField",
                "()I", null, null);
            field.visitCode();
            field.visitInsn(ACONST_NULL);
            field.visitFieldInsn(GETFIELD, "RawOps", missing ? "missing" : "inheritedFinal", "I");
            field.visitInsn(IRETURN);
            field.visitMaxs(0, 0);
            field.visitEnd();
        }

        var write = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covOwnInheritedFinalWrite", "()V", null, null);
        write.visitCode();
        write.visitInsn(ICONST_0);
        write.visitFieldInsn(PUTSTATIC, "RawOps", "inheritedFinal", "I");
        write.visitInsn(RETURN);
        write.visitMaxs(0, 0);
        write.visitEnd();
    }

    private static MethodNode method(String name, String descriptor, AbstractInsnNode... instructions) {
        var method = new MethodNode(ACC_PUBLIC | ACC_STATIC, name, descriptor, null, null);
        for (var instruction : instructions) method.instructions.add(instruction);
        method.maxStack = 8;
        method.maxLocals = 8;
        return method;
    }

    private static void checkMethodLookupCache(ClassNode owner) throws Exception {
        owner.methods.add(method("lookupTarget", "(I)I", new VarInsnNode(ILOAD, 0), new InsnNode(IRETURN)));
        var call = new MethodInsnNode(INVOKESTATIC, owner.name, "lookupTarget", "(I)I", false);
        var once = method("lookupOnce", "(I)I", new VarInsnNode(ILOAD, 0), call.clone(null), new InsnNode(IRETURN));
        if (MethodCompiler.compile(owner, once, "once").contains("cached_method_"))
            throw new AssertionError("Acyclic call should use a direct lookup");

        var header = new LabelNode();
        var loop = method("lookupLoop", "(I)I", header, new VarInsnNode(ILOAD, 0), call,
            new VarInsnNode(ISTORE, 0), new IincInsnNode(0, -1), new VarInsnNode(ILOAD, 0),
            new JumpInsnNode(IFGT, header), new VarInsnNode(ILOAD, 0), new InsnNode(IRETURN));
        String compiled = MethodCompiler.compile(owner, loop, "loop");
        int declaration = compiled.indexOf("jmethodID cached_method_2 = NULL;");
        int reuse = compiled.indexOf("jmethodID member = cached_method_2;");
        int successful = compiled.indexOf("cached_method_2 = member;");
        if (declaration < 0 || reuse <= declaration || successful <= reuse)
            throw new AssertionError("Expected invocation-local storage and reuse for a loop lookup");
    }
    private static void exceptionFixtures(ClassWriter writer) {
        var order = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covCatchTableOrder", "(I)I", null, null);
        var start = new Label();
        var end = new Label();
        var first = new Label();
        var second = new Label();
        order.visitCode();
        order.visitTryCatchBlock(start, end, first, "java/lang/RuntimeException");
        order.visitTryCatchBlock(start, end, second, "java/lang/ArithmeticException");
        order.visitLabel(start);
        order.visitIntInsn(BIPUSH, 45);
        order.visitVarInsn(ILOAD, 0);
        order.visitInsn(IDIV);
        order.visitLabel(end);
        order.visitInsn(IRETURN);
        order.visitLabel(first);
        order.visitInsn(POP);
        order.visitInsn(ICONST_1);
        order.visitInsn(IRETURN);
        order.visitLabel(second);
        order.visitInsn(POP);
        order.visitInsn(ICONST_2);
        order.visitInsn(IRETURN);
        order.visitMaxs(0, 0);
        order.visitEnd();

        var capacity = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covCatchCapacity", "(I)I", null, null);
        capacity.visitCode();
        capacity.visitInsn(ICONST_0);
        capacity.visitVarInsn(ISTORE, 1);
        for (int i = 0; i < 64; i++) {
            var begin = new Label();
            var finish = new Label();
            var catchTarget = new Label();
            var next = new Label();
            capacity.visitTryCatchBlock(begin, finish, catchTarget, "java/lang/ArithmeticException");
            capacity.visitLabel(begin);
            capacity.visitInsn(ICONST_1);
            capacity.visitVarInsn(ILOAD, 0);
            capacity.visitInsn(IDIV);
            capacity.visitInsn(POP);
            capacity.visitLabel(finish);
            capacity.visitJumpInsn(GOTO, next);
            capacity.visitLabel(catchTarget);
            capacity.visitVarInsn(ASTORE, 2);
            capacity.visitVarInsn(ALOAD, 2);
            capacity.visitInsn(POP);
            capacity.visitIincInsn(1, 1);
            capacity.visitLabel(next);
        }
        capacity.visitVarInsn(ILOAD, 1);
        capacity.visitInsn(IRETURN);
        capacity.visitMaxs(0, 0);
        capacity.visitEnd();

        var backward = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covBackwardHandler", "(I)I", null, null);
        var entry = new Label();
        var exit = new Label();
        var handler = new Label();
        backward.visitCode();
        backward.visitTryCatchBlock(entry, exit, handler, "java/lang/ArithmeticException");
        backward.visitJumpInsn(GOTO, entry);
        backward.visitLabel(handler);
        backward.visitInsn(POP);
        backward.visitInsn(ICONST_M1);
        backward.visitInsn(IRETURN);
        backward.visitLabel(entry);
        backward.visitInsn(ICONST_1);
        backward.visitVarInsn(ILOAD, 0);
        backward.visitInsn(IDIV);
        backward.visitLabel(exit);
        backward.visitInsn(IRETURN);
        backward.visitMaxs(0, 0);
        backward.visitEnd();

        var retry = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covBackwardThrowable",
            "(Ljava/lang/Throwable;I)Ljava/lang/Throwable;", null, null);
        var raise = new Label();
        var raised = new Label();
        var again = new Label();
        retry.visitCode();
        retry.visitTryCatchBlock(raise, raised, again, "java/lang/Throwable");
        retry.visitJumpInsn(GOTO, raise);
        retry.visitLabel(again);
        retry.visitVarInsn(ASTORE, 2);
        retry.visitIincInsn(1, -1);
        retry.visitVarInsn(ILOAD, 1);
        retry.visitJumpInsn(IFGT, raise);
        retry.visitVarInsn(ALOAD, 2);
        retry.visitInsn(ARETURN);
        retry.visitLabel(raise);
        retry.visitVarInsn(ALOAD, 0);
        retry.visitInsn(ATHROW);
        retry.visitLabel(raised);
        retry.visitMaxs(0, 0);
        retry.visitEnd();

        var carry = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covStackCarry",
            "([Ljava/lang/Object;Ljava/lang/Object;I)Ljava/lang/Object;", null, null);
        var loop = new Label();
        var keep = new Label();
        var joined = new Label();
        var done = new Label();
        carry.visitCode();
        carry.visitVarInsn(ALOAD, 1);
        carry.visitLabel(loop);
        carry.visitVarInsn(ALOAD, 0);
        carry.visitInsn(ICONST_0);
        carry.visitInsn(AALOAD);
        carry.visitInsn(DUP);
        carry.visitJumpInsn(IFNULL, keep);
        carry.visitInsn(SWAP);
        carry.visitInsn(POP);
        carry.visitJumpInsn(GOTO, joined);
        carry.visitLabel(keep);
        carry.visitInsn(POP);
        carry.visitLabel(joined);
        carry.visitIincInsn(2, -1);
        carry.visitVarInsn(ILOAD, 2);
        carry.visitLookupSwitchInsn(loop, new int[]{0}, new Label[]{done});
        carry.visitLabel(done);
        carry.visitInsn(ARETURN);
        carry.visitMaxs(0, 0);
        carry.visitEnd();
    }

    public static void main(String[] args) throws Exception {
        var owner = new ClassNode();
        owner.version = V21;
        owner.access = ACC_PUBLIC;
        owner.name = "Malformed";
        owner.superName = "java/lang/Object";
        owner.fields.add(new FieldNode(ACC_PRIVATE, "count", "I", null, null));
        owner.fields.add(new FieldNode(ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "constant", "I", null, 1));
        MethodNode instanceTarget = method("target", "()I", new InsnNode(ICONST_0), new InsnNode(IRETURN));
        instanceTarget.access = ACC_PUBLIC;
        owner.methods.add(instanceTarget);
        reject(owner, method("wrongArrayLoad", "([B)I", new VarInsnNode(ALOAD, 0), new InsnNode(ICONST_0), new InsnNode(IALOAD), new InsnNode(IRETURN)));
        reject(owner, method("wrongArrayStore", "([I)V", new VarInsnNode(ALOAD, 0), new InsnNode(ICONST_0), new InsnNode(ACONST_NULL), new InsnNode(IASTORE), new InsnNode(RETURN)));
        reject(owner, method("wrongWideDup", "()J", new InsnNode(LCONST_0), new InsnNode(DUP), new InsnNode(LRETURN)));
        reject(owner, method("wrongReceiver", "()I", new InsnNode(ICONST_0), new FieldInsnNode(GETFIELD, owner.name, "count", "I"), new InsnNode(IRETURN)));
        reject(owner, method("wrongStaticField", "()I", new FieldInsnNode(GETSTATIC, owner.name, "count", "I"), new InsnNode(IRETURN)));
        reject(owner, method("finalWrite", "()V", new InsnNode(ICONST_0), new FieldInsnNode(PUTSTATIC, owner.name, "constant", "I"), new InsnNode(RETURN)));
        reject(owner, method("wrongStaticCall", "()I", new MethodInsnNode(INVOKESTATIC, owner.name, "target", "()I", false), new InsnNode(IRETURN)));
        reject(owner, method("wrongArrayLength", "(Ljava/lang/Object;)I", new VarInsnNode(ALOAD, 0), new InsnNode(ARRAYLENGTH), new InsnNode(IRETURN)));
        reject(owner, method("wrongObjectReturn", "(Ljava/lang/Object;)Ljava/lang/String;",
            new VarInsnNode(ALOAD, 0), new InsnNode(ARETURN)));
        reject(owner, method("wrongArrayReturn", "([I)[J", new VarInsnNode(ALOAD, 0), new InsnNode(ARETURN)));
        reject(owner, method("wrongCloneableReturn", "(Ljava/lang/Object;)Ljava/lang/Cloneable;",
            new VarInsnNode(ALOAD, 0), new InsnNode(ARETURN)));
        reject(owner, method("wrongSerializableComponent", "([Ljava/lang/Object;)[Ljava/io/Serializable;",
            new VarInsnNode(ALOAD, 0), new InsnNode(ARETURN)));
        var chooseInteger = new LabelNode();
        var joined = new LabelNode();
        reject(owner, method("wrongJoinedReference", "(ZLjava/lang/String;Ljava/lang/Integer;)Ljava/lang/String;",
            new VarInsnNode(ILOAD, 0), new JumpInsnNode(IFEQ, chooseInteger), new VarInsnNode(ALOAD, 1),
            new JumpInsnNode(GOTO, joined), chooseInteger, new VarInsnNode(ALOAD, 2), joined,
            new FrameNode(F_SAME1, 0, null, 1, new Object[]{"java/lang/String"}), new InsnNode(ARETURN)));
        var chooseObjectArray = new LabelNode();
        var joinedArray = new LabelNode();
        reject(owner, method("wrongJoinedInterfaceArray", "(Z[Ljava/lang/String;[Ljava/lang/Object;)[Ljava/lang/CharSequence;",
            new VarInsnNode(ILOAD, 0), new JumpInsnNode(IFEQ, chooseObjectArray), new VarInsnNode(ALOAD, 1),
            new JumpInsnNode(GOTO, joinedArray), chooseObjectArray, new VarInsnNode(ALOAD, 2), joinedArray,
            new FrameNode(F_SAME1, 0, null, 1, new Object[]{"[Ljava/lang/CharSequence;"}), new InsnNode(ARETURN)));
        reject(owner, method("wrongPrimitiveCloneReceiver", "([J)Ljava/lang/Object;", new VarInsnNode(ALOAD, 0),
            new MethodInsnNode(INVOKEVIRTUAL, "[I", "clone", "()Ljava/lang/Object;", false), new InsnNode(ARETURN)));
        reject(owner, method("wrongThrow", "(Ljava/lang/Object;)V", new VarInsnNode(ALOAD, 0), new InsnNode(ATHROW)));
        rejectSuper(owner, method("wrongSuperReceiver", "(Ljava/lang/Object;)I", new VarInsnNode(ALOAD, 0),
            new MethodInsnNode(INVOKESPECIAL, "java/lang/Object", "hashCode", "()I", false), new InsnNode(IRETURN)),
            "invokespecial receiver is not assignable to the caller class");
        rejectSuper(owner, method("wrongSuperTarget", "(LMalformed;)I", new VarInsnNode(ALOAD, 0),
            new MethodInsnNode(INVOKESPECIAL, "Unrelated", "score", "()I", false), new InsnNode(IRETURN)),
            "invokespecial target is not a proven superclass or direct superinterface");
        checkMethodLookupCache(owner);
        widenedConstructorFixture(Path.of(args[0]));
        var writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        writer.visit(V21, ACC_PUBLIC | ACC_FINAL | ACC_SUPER, "RawOps", null, "RawSpecialMiddle",
            new String[]{"java/lang/Cloneable"});
        superFixtures(writer, Path.of(args[0]));
        ownLinkageFixtures(writer);
        for (int i = 0; i < 4; i++) {
            char arrayType = "ZBCS".charAt(i);
            int store = new int[]{BASTORE, BASTORE, CASTORE, SASTORE}[i];
            int load = new int[]{BALOAD, BALOAD, CALOAD, SALOAD}[i];
            MethodVisitor method = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covRaw" + arrayType, "([" + arrayType + "II)I", null, null);
            method.visitCode();
            method.visitVarInsn(ALOAD, 0);
            method.visitVarInsn(ILOAD, 1);
            method.visitVarInsn(ILOAD, 2);
            method.visitInsn(store);
            method.visitVarInsn(ALOAD, 0);
            method.visitVarInsn(ILOAD, 1);
            method.visitInsn(load);
            method.visitInsn(IRETURN);
            method.visitMaxs(0, 0);
            method.visitEnd();
        }
        MethodVisitor capacity = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covReferenceCapacity", "([Ljava/lang/Object;)I", null, null);
        capacity.visitCode();
        for (int i = 0; i < 64; i++) {
            capacity.visitVarInsn(ALOAD, 0);
            capacity.visitInsn(ICONST_0);
            capacity.visitInsn(AALOAD);
            capacity.visitInsn(POP);
        }
        capacity.visitVarInsn(ALOAD, 0);
        capacity.visitInsn(ARRAYLENGTH);
        capacity.visitInsn(IRETURN);
        capacity.visitMaxs(0, 0);
        capacity.visitEnd();
        MethodVisitor constructor = writer.visitMethod(ACC_PUBLIC, "<init>", "()V", null, null);
        constructor.visitCode();
        constructor.visitVarInsn(ALOAD, 0);
        constructor.visitMethodInsn(INVOKESPECIAL, "RawSpecialMiddle", "<init>", "()V", false);
        constructor.visitInsn(RETURN);
        constructor.visitMaxs(0, 0);
        constructor.visitEnd();
        MethodVisitor local = writer.visitMethod(ACC_PRIVATE, "local", "(I)I", null, null);
        local.visitCode();
        local.visitVarInsn(ILOAD, 1);
        local.visitInsn(INEG);
        local.visitInsn(IRETURN);
        local.visitMaxs(0, 0);
        local.visitEnd();
        MethodVisitor special = writer.visitMethod(ACC_PUBLIC, "covSpecial", "(I)I", null, null);
        special.visitCode();
        special.visitVarInsn(ALOAD, 0);
        special.visitVarInsn(ILOAD, 1);
        special.visitMethodInsn(INVOKESPECIAL, "RawOps", "local", "(I)I", false);
        special.visitInsn(IRETURN);
        special.visitMaxs(0, 0);
        special.visitEnd();
        MethodVisitor increment = writer.visitMethod(ACC_PUBLIC, "increment", "(I)I", null, null);
        increment.visitCode();
        increment.visitVarInsn(ILOAD, 1);
        increment.visitInsn(ICONST_1);
        increment.visitInsn(IADD);
        increment.visitInsn(IRETURN);
        increment.visitMaxs(0, 0);
        increment.visitEnd();
        MethodVisitor ownSpecial = writer.visitMethod(ACC_PUBLIC, "covOwnNonPrivateSpecial", "(I)I", null, null);
        ownSpecial.visitCode();
        ownSpecial.visitVarInsn(ALOAD, 0);
        ownSpecial.visitVarInsn(ILOAD, 1);
        ownSpecial.visitMethodInsn(INVOKESPECIAL, "RawOps", "increment", "(I)I", false);
        ownSpecial.visitInsn(IRETURN);
        ownSpecial.visitMaxs(0, 0);
        ownSpecial.visitEnd();
        MethodVisitor discarded = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covDiscardedAllocation", "(I)V", null, null);
        discarded.visitCode();
        discarded.visitTypeInsn(NEW, "java/lang/StringBuilder");
        discarded.visitVarInsn(ILOAD, 0);
        discarded.visitMethodInsn(INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(I)V", false);
        discarded.visitInsn(RETURN);
        discarded.visitMaxs(0, 0);
        discarded.visitEnd();
        var byteAsInt = writer.visitMethod(ACC_PRIVATE | ACC_STATIC, "byteAsInt", "(B)I", null, null);
        byteAsInt.visitCode();
        byteAsInt.visitVarInsn(ILOAD, 0);
        byteAsInt.visitInsn(IRETURN);
        byteAsInt.visitMaxs(0, 0);
        byteAsInt.visitEnd();
        var rawCall = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covRawCall", "(I)I", null, null);
        rawCall.visitCode();
        rawCall.visitVarInsn(ILOAD, 0);
        rawCall.visitMethodInsn(INVOKESTATIC, "RawOps", "byteAsInt", "(B)I", false);
        rawCall.visitInsn(IRETURN);
        rawCall.visitMaxs(0, 0);
        rawCall.visitEnd();
        var external = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covLinkageRaw", "(I)I", null, null);
        external.visitCode();
        external.visitVarInsn(ILOAD, 0);
        external.visitMethodInsn(INVOKESTATIC, "RawStaticTarget", "byteAsInt", "(B)I", false);
        external.visitInsn(IRETURN);
        external.visitMaxs(0, 0);
        external.visitEnd();
        var missing = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covLinkageMissing", "()I", null, null);
        missing.visitCode();
        missing.visitMethodInsn(INVOKESTATIC, "RawStaticTarget", "missing", "()I", false);
        missing.visitInsn(IRETURN);
        missing.visitMaxs(0, 0);
        missing.visitEnd();
        var nullReceiver = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covExternalNull", "()I", null, null);
        nullReceiver.visitCode();
        nullReceiver.visitInsn(ACONST_NULL);
        nullReceiver.visitMethodInsn(INVOKEVIRTUAL, "RawStaticTarget", "missing", "()I", false);
        nullReceiver.visitInsn(IRETURN);
        nullReceiver.visitMaxs(0, 0);
        nullReceiver.visitEnd();
        var protectedCall = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covExternalProtected", "(LRawOps;)I", null, null);
        protectedCall.visitCode();
        protectedCall.visitVarInsn(ALOAD, 0);
        protectedCall.visitMethodInsn(INVOKEVIRTUAL, "java/lang/Object", "clone", "()Ljava/lang/Object;", false);
        protectedCall.visitInsn(POP);
        protectedCall.visitInsn(ICONST_1);
        protectedCall.visitInsn(IRETURN);
        protectedCall.visitMaxs(0, 0);
        protectedCall.visitEnd();
        var missingField = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covExternalMissingField", "()I", null, null);
        missingField.visitCode();
        missingField.visitInsn(ACONST_NULL);
        missingField.visitFieldInsn(GETFIELD, "RawStaticTarget", "missing", "I");
        missingField.visitInsn(IRETURN);
        missingField.visitMaxs(0, 0);
        missingField.visitEnd();
        var missingCast = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covCastMissing", "(Ljava/lang/Object;)I", null, null);
        missingCast.visitCode();
        missingCast.visitVarInsn(ALOAD, 0);
        missingCast.visitTypeInsn(CHECKCAST, "MissingCastTarget");
        missingCast.visitInsn(POP);
        missingCast.visitInsn(ICONST_1);
        missingCast.visitInsn(IRETURN);
        missingCast.visitMaxs(0, 0);
        missingCast.visitEnd();
        var missingArray = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covAllocateMissingArray", "(I)I", null, null);
        missingArray.visitCode();
        missingArray.visitVarInsn(ILOAD, 0);
        missingArray.visitTypeInsn(ANEWARRAY, "MissingArrayTarget");
        missingArray.visitInsn(ARRAYLENGTH);
        missingArray.visitInsn(IRETURN);
        missingArray.visitMaxs(0, 0);
        missingArray.visitEnd();
        String concatDescriptor = "(Ljava/lang/String;I)Ljava/lang/String;";
        var plainConcat = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covPlainConcat", concatDescriptor, null, null);
        plainConcat.visitCode();
        plainConcat.visitVarInsn(ALOAD, 0);
        plainConcat.visitVarInsn(ILOAD, 1);
        plainConcat.visitInvokeDynamicInsn("concat", concatDescriptor, new Handle(H_INVOKESTATIC,
            "java/lang/invoke/StringConcatFactory", "makeConcat",
            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;", false));
        plainConcat.visitInsn(ARETURN);
        plainConcat.visitMaxs(0, 0);
        plainConcat.visitEnd();
        var target = writer.visitMethod(ACC_PRIVATE | ACC_STATIC, "lambdaTarget", "(I)I", null, null);
        target.visitCode();
        target.visitVarInsn(ILOAD, 0);
        target.visitInsn(IRETURN);
        target.visitMaxs(0, 0);
        target.visitEnd();
        String factory = "()Ljava/util/function/IntUnaryOperator;";
        var failedLambda = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covFailedLambda", factory, null, null);
        failedLambda.visitCode();
        failedLambda.visitInvokeDynamicInsn("applyAsInt", factory, new Handle(H_INVOKESTATIC,
            "java/lang/invoke/LambdaMetafactory", "metafactory",
            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;"
                + "Ljava/lang/invoke/MethodType;Ljava/lang/invoke/MethodHandle;Ljava/lang/invoke/MethodType;)"
                + "Ljava/lang/invoke/CallSite;", false),
            Type.getMethodType("(I)I"), new Handle(H_INVOKESTATIC, "RawOps", "lambdaTarget", "(I)I", false),
            Type.getMethodType("(II)I"));
        failedLambda.visitInsn(ARETURN);
        failedLambda.visitMaxs(0, 0);
        failedLambda.visitEnd();
        var boxedBoundary = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "covBoxedBoundary",
            "(Ljava/util/function/Function;I)I", null, null);
        var castStart = new Label();
        var castEnd = new Label();
        var castFailure = new Label();
        boxedBoundary.visitCode();
        boxedBoundary.visitTryCatchBlock(castStart, castEnd, castFailure, "java/lang/ClassCastException");
        boxedBoundary.visitVarInsn(ALOAD, 0);
        boxedBoundary.visitVarInsn(ILOAD, 1);
        boxedBoundary.visitMethodInsn(INVOKESTATIC, "java/lang/Integer", "valueOf", "(I)Ljava/lang/Integer;", false);
        boxedBoundary.visitMethodInsn(INVOKEINTERFACE, "java/util/function/Function", "apply",
            "(Ljava/lang/Object;)Ljava/lang/Object;", true);
        boxedBoundary.visitLabel(castStart);
        boxedBoundary.visitTypeInsn(CHECKCAST, "java/lang/Number");
        boxedBoundary.visitLabel(castEnd);
        boxedBoundary.visitMethodInsn(INVOKEVIRTUAL, "java/lang/Number", "intValue", "()I", false);
        boxedBoundary.visitInsn(IRETURN);
        boxedBoundary.visitLabel(castFailure);
        boxedBoundary.visitInsn(POP);
        boxedBoundary.visitIntInsn(BIPUSH, -93);
        boxedBoundary.visitInsn(IRETURN);
        boxedBoundary.visitMaxs(0, 0);
        boxedBoundary.visitEnd();
        literalFixtures(writer);
        constructorFixtures(writer);
        lambdaLayoutFixtures(writer);
        exceptionFixtures(writer);
        writer.visitEnd();
        Files.write(Path.of(args[0]).resolve("RawOps.class"), writer.toByteArray());

        var peer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        peer.visit(V21, ACC_FINAL, "RawStaticTarget", null, "java/lang/Object", null);
        var peerTarget = peer.visitMethod(ACC_STATIC, "byteAsInt", "(B)I", null, null);
        peerTarget.visitCode();
        peerTarget.visitVarInsn(ILOAD, 0);
        peerTarget.visitInsn(IRETURN);
        peerTarget.visitMaxs(0, 0);
        peerTarget.visitEnd();
        peer.visitEnd();
        Files.write(Path.of(args[0]).resolve("RawStaticTarget.class"), peer.toByteArray());
        var conflicting = new ClassWriter(0);
        conflicting.visit(V21, ACC_PUBLIC, "Coverage$DefaultDispatch", null, "java/lang/Object", null);
        conflicting.visitEnd();
        Files.write(Path.of(args[0]).resolveSibling("conflicting-dispatch.class"), conflicting.toByteArray());
        System.out.println("Malformed operand policies: 18 passed; raw narrowing and special dispatch fixtures generated");
        System.out.println("Invocation-local method lookup cache generation: passed");
    }
}
