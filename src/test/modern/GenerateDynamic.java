import java.nio.file.Files;
import java.nio.file.Path;
import org.objectweb.asm.ClassWriter;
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
