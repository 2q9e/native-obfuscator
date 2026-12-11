import java.nio.file.Files;
import java.nio.file.Path;
import org.objectweb.asm.ClassWriter;

import static org.objectweb.asm.Opcodes.*;

public final class GenerateVmArrayChecks {
    public static void main(String[] args) throws Exception {
        var writer = new ClassWriter(0);
        writer.visit(V21, ACC_PUBLIC | ACC_FINAL, "MalformedVmArrays", null, "java/lang/Object", null);

        var wrongArray = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "wrongArray", "([Z)I", null, null);
        wrongArray.visitCode();
        wrongArray.visitVarInsn(ALOAD, 0);
        wrongArray.visitInsn(ICONST_0);
        wrongArray.visitInsn(CALOAD);
        wrongArray.visitInsn(IRETURN);
        wrongArray.visitMaxs(2, 1);
        wrongArray.visitEnd();

        var wrongReturn = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "wrongReturn",
            "(Ljava/lang/Object;)Ljava/lang/String;", null, null);
        wrongReturn.visitCode();
        wrongReturn.visitVarInsn(ALOAD, 0);
        wrongReturn.visitInsn(ARETURN);
        wrongReturn.visitMaxs(1, 1);
        wrongReturn.visitEnd();

        writer.visitEnd();
        Files.write(Path.of(args[0], "MalformedVmArrays.class"), writer.toByteArray());
    }
}
