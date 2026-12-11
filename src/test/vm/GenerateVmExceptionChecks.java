import java.nio.file.Files;
import java.nio.file.Path;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;

import static org.objectweb.asm.Opcodes.*;

public final class GenerateVmExceptionChecks {
    public static void main(String[] args) throws Exception {
        var writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        writer.visit(V21, ACC_PUBLIC | ACC_FINAL, "VmExceptionBytecode", null, "java/lang/Object", null);

        var backward = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "vmBackward",
            "(Ljava/lang/RuntimeException;I)Ljava/lang/RuntimeException;", null, null);
        var handler = new Label();
        var test = new Label();
        var start = new Label();
        var finish = new Label();
        backward.visitCode();
        backward.visitTryCatchBlock(start, finish, handler, "java/lang/RuntimeException");
        backward.visitVarInsn(ALOAD, 0);
        backward.visitVarInsn(ASTORE, 2);
        backward.visitInsn(ICONST_0);
        backward.visitVarInsn(ISTORE, 3);
        backward.visitJumpInsn(GOTO, test);
        backward.visitLabel(handler);
        backward.visitVarInsn(ASTORE, 2);
        backward.visitIincInsn(3, 1);
        backward.visitLabel(test);
        backward.visitVarInsn(ILOAD, 3);
        backward.visitVarInsn(ILOAD, 1);
        backward.visitJumpInsn(IF_ICMPGE, finish);
        backward.visitLabel(start);
        backward.visitVarInsn(ALOAD, 0);
        backward.visitInsn(ATHROW);
        backward.visitLabel(finish);
        backward.visitVarInsn(ALOAD, 2);
        backward.visitInsn(ARETURN);
        backward.visitMaxs(0, 0);
        backward.visitEnd();

        var priority = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "vmPriority", "(Ljava/lang/RuntimeException;)I", null, null);
        var body = new Label();
        var end = new Label();
        var second = new Label();
        priority.visitCode();
        priority.visitTryCatchBlock(body, end, end, "java/lang/RuntimeException");
        priority.visitTryCatchBlock(body, end, second, "java/lang/IllegalArgumentException");
        priority.visitLabel(body);
        priority.visitVarInsn(ALOAD, 0);
        priority.visitInsn(ATHROW);
        priority.visitLabel(end);
        priority.visitInsn(POP);
        priority.visitInsn(ICONST_1);
        priority.visitInsn(IRETURN);
        priority.visitLabel(second);
        priority.visitInsn(POP);
        priority.visitInsn(ICONST_2);
        priority.visitInsn(IRETURN);
        priority.visitMaxs(0, 0);
        priority.visitEnd();
        writer.visitEnd();
        Files.write(Path.of(args[0], "VmExceptionBytecode.class"), writer.toByteArray());
    }
}
