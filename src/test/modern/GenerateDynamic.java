import java.nio.file.Files;
import java.nio.file.Path;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;

public final class GenerateDynamic implements Opcodes {
    private static final String OWNER = "modern/DynamicSites";

    private GenerateDynamic() {}

    public static void main(String[] args) throws Exception {
        var writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        writer.visit(V21, ACC_PUBLIC | ACC_FINAL, OWNER, null, "java/lang/Object", null);
        addSite(writer, "calcSwitch", "(I)I", ILOAD, IRETURN);
        addSite(writer, "calcReference", "(Ljava/lang/String;)Ljava/lang/String;", ALOAD, ARETURN);
        addSite(writer, "calcFailure", "()I", -1, IRETURN);
        addConstants(writer);
        var target = writer.visitMethod(ACC_PRIVATE | ACC_STATIC, "target", "(I)I", null, null);
        target.visitCode();
        target.visitVarInsn(ILOAD, 0);
        target.visitInsn(ICONST_1);
        target.visitInsn(IADD);
        target.visitInsn(IRETURN);
        target.visitMaxs(0, 0);
        target.visitEnd();
        var numeric = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "numericKernel", "(I)I", null, null);
        numeric.visitCode();
        numeric.visitVarInsn(ILOAD, 0);
        numeric.visitInsn(ICONST_1);
        numeric.visitInsn(IADD);
        numeric.visitInsn(IRETURN);
        numeric.visitMaxs(0, 0);
        numeric.visitEnd();
        writer.visitEnd();
        Path output = Path.of(args[0], OWNER + ".class");
        Files.createDirectories(output.getParent());
        Files.write(output, writer.toByteArray());
    }

    private static void addConstants(ClassWriter writer) {
        var bootstrap = new Handle(H_INVOKESTATIC, "modern/VerifyDynamic", "constant",
            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;I)Ljava/lang/Object;", false);
        var cast = new Handle(H_INVOKESTATIC, "java/lang/invoke/ConstantBootstraps", "explicitCast",
            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;Ljava/lang/Object;)Ljava/lang/Object;", false);
        var leaf = new ConstantDynamic("leaf", "I", bootstrap, 7);
        var reference = new ConstantDynamic("reference", "Ljava/lang/String;", bootstrap, 7);
        addConstant(writer, "calcConstantInt", leaf, IRETURN);
        var wide = new ConstantDynamic("wide", "J", bootstrap, leaf);
        addConstant(writer, "calcConstantLong", new ConstantDynamic("outer", "J", cast, wide), LRETURN);
        addConstant(writer, "calcConstantReference", reference, ARETURN);
        addConstant(writer, "calcSharedReference", reference, ARETURN);
        addConstant(writer, "calcConstantFailure", new ConstantDynamic("failure", "I", bootstrap, 7), IRETURN);
        var tooDeep = leaf;
        for (int index = 0; index < 8; index++)
            tooDeep = new ConstantDynamic("chain" + index, "I", bootstrap, tooDeep);
        addConstant(writer, "unsupportedConstantDepth", tooDeep, IRETURN);
    }

    private static void addConstant(ClassWriter writer, String name, ConstantDynamic value, int result) {
        var method = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, name, "()" + value.getDescriptor(), null, null);
        method.visitCode();
        method.visitLdcInsn(value);
        method.visitInsn(result);
        method.visitMaxs(0, 0);
        method.visitEnd();
    }

    private static void addSite(ClassWriter writer, String name, String descriptor, int load, int result) {
        var method = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, name, descriptor, null, null);
        method.visitCode();
        if (load >= 0) method.visitVarInsn(load, 0);
        var bootstrap = new Handle(H_INVOKESTATIC, "modern/VerifyDynamic", "bootstrap",
            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;I)Ljava/lang/invoke/CallSite;",
            false);
        method.visitInvokeDynamicInsn(name, descriptor, bootstrap, 7);
        method.visitInsn(result);
        method.visitMaxs(0, 0);
        method.visitEnd();
    }
}
