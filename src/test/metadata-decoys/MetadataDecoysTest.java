package dev.nativeobfuscator;

import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import org.objectweb.asm.Attribute;
import org.objectweb.asm.ByteVector;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.MethodNode;

public final class MetadataDecoysTest {
    private static final String ENTRY = "dev/nativeobfuscator/MetadataDecoyFixture.class";
    private static final String OWNER = "dev/nativeobfuscator/MetadataDecoyFixture";
    private static final String MIXIN = "Lorg/spongepowered/asm/mixin/Mixin;";
    private static final long SEED = 0x123456789abcdef0L;

    private MetadataDecoysTest() {}

    public static void main(String[] args) throws Exception {
        deterministicDecoysPreserveClassData();
        knownLayoutAttributeCoexists();
        skipsMixinsSpecialFormsAndUnknownAttributes();
        System.out.println("Metadata decoy checks passed");
    }

    private static void deterministicDecoysPreserveClassData() throws Exception {
        byte[] input = fixture(OWNER, Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER, false, false, null);
        byte[] first = MetadataDecoys.apply(ENTRY, input, SEED);
        byte[] second = MetadataDecoys.apply(ENTRY, input, SEED);
        byte[] otherSeed = MetadataDecoys.apply(ENTRY, input, SEED + 1);
        require(first != input, "Eligible class was not rewritten");
        require(Arrays.equals(first, second), "Same entry and seed did not reproduce class bytes");
        require(!Arrays.equals(first, otherSeed), "Different seed did not change decoy metadata");

        ClassNode before = read(input);
        ClassNode after = read(first);
        require(before.sourceFile.equals("OriginalFixture.java"), "Fixture source metadata is missing");
        require(after.sourceFile.matches("(?:[A-Z][a-z]+){3}[0-9a-f]{12}\\.java"),
            "Synthetic source filename is not in the expected form");
        require(after.sourceFile.length() >= 20 && after.sourceFile.length() <= 224,
            "Synthetic source filename length is out of bounds");
        require(!after.sourceFile.contains("Synthetic") && !after.sourceFile.contains("Decoy"),
            "Synthetic source filename still carries a fixed signature word");
        ClassNode changed = read(otherSeed);
        require(!after.sourceFile.equals(changed.sourceFile), "Different seeds reused the same source filename");
        require(after.sourceDebug.equals(before.sourceDebug), "Source debug metadata changed");
        require(before.visibleAnnotations.size() == after.visibleAnnotations.size()
            && before.visibleAnnotations.getFirst().desc.equals(after.visibleAnnotations.getFirst().desc),
            "Class annotations changed");

        FieldNode originalField = before.fields.getFirst();
        FieldNode decoyField = after.fields.getFirst();
        require(originalField.name.equals(decoyField.name) && originalField.desc.equals(decoyField.desc),
            "Field identity changed");
        require(originalField.visibleAnnotations.getFirst().desc.equals(decoyField.visibleAnnotations.getFirst().desc),
            "Field annotations changed");

        MethodNode originalMethod = method(before, "choose");
        MethodNode decoyMethod = method(after, "choose");
        require(originalMethod.visibleAnnotations.getFirst().desc.equals(decoyMethod.visibleAnnotations.getFirst().desc),
            "Method annotations changed");
        require(originalMethod.parameters.getFirst().name.equals(decoyMethod.parameters.getFirst().name),
            "Method parameter name changed");
        require(originalMethod.visibleParameterAnnotations[0].getFirst().desc
            .equals(decoyMethod.visibleParameterAnnotations[0].getFirst().desc), "Parameter annotations changed");
        require(originalMethod.localVariables.getFirst().name.equals(decoyMethod.localVariables.getFirst().name),
            "Local variable metadata changed");
        require(frameCount(originalMethod) > 0 && frameCount(originalMethod) == frameCount(decoyMethod),
            "Stack map frames were lost");
        require(Arrays.equals(opcodes(originalMethod), opcodes(decoyMethod)), "Method bytecode instructions changed");
        verifyPayload(attribute(after, MetadataDecoys.attributeName(SEED)));
        require(!Arrays.equals(payload(attribute(after, MetadataDecoys.attributeName(SEED))),
            payload(attribute(changed, MetadataDecoys.attributeName(SEED + 1)))), "Different seeds reused the same attribute payload");
        require(!MetadataDecoys.attributeName(SEED).equals(MetadataDecoys.attributeName(SEED + 1)),
            "Different seeds reused the same attribute name");
        require(!MetadataDecoys.attributeName(SEED).contains("nativeobfuscator")
            && !MetadataDecoys.attributeName(SEED).contains("Decoy"), "Attribute name leaks a tool signature");
        executes(first);
    }

    private static void knownLayoutAttributeCoexists() throws Exception {
        byte[] layout = {1, 2, 3, 4, 5, 6, 7};
        byte[] input = fixture(OWNER, Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER, false, true, null, layout);
        byte[] result = MetadataDecoys.apply(ENTRY, input, SEED);
        require(result != input, "Layout attribute prevented metadata decoy generation");
        ClassNode output = read(result);
        require(Arrays.equals(payload(attribute(read(input), MetadataPresentation.LAYOUT_ATTRIBUTE)),
            payload(attribute(output, MetadataPresentation.LAYOUT_ATTRIBUTE))), "Known layout attribute changed");
        verifyPayload(attribute(output, MetadataDecoys.attributeName(SEED)));
    }

    private static void skipsMixinsSpecialFormsAndUnknownAttributes() throws Exception {
        byte[] mixin = fixture(OWNER, Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER, true, false, null);
        sameBytes(MetadataDecoys.apply(ENTRY, mixin, SEED), mixin, "Mixin class changed");

        byte[] anInterface = simpleClass("sample/Interface", Opcodes.ACC_PUBLIC
            | Opcodes.ACC_INTERFACE | Opcodes.ACC_ABSTRACT, false);
        sameBytes(MetadataDecoys.apply("sample/Interface.class", anInterface, SEED), anInterface, "Interface class changed");
        byte[] enumeration = simpleClass("sample/Enumeration", Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL
            | Opcodes.ACC_SUPER | Opcodes.ACC_ENUM, false);
        sameBytes(MetadataDecoys.apply("sample/Enumeration.class", enumeration, SEED), enumeration, "Enum class changed");
        byte[] record = simpleClass("sample/RecordFixture", Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL
            | Opcodes.ACC_SUPER, true);
        sameBytes(MetadataDecoys.apply("sample/RecordFixture.class", record, SEED), record, "Record class changed");
        byte[] module = simpleClass("module-info", Opcodes.ACC_MODULE, false);
        sameBytes(MetadataDecoys.apply("module-info.class", module, SEED), module, "Module descriptor changed");

        for (String scope : List.of("class", "field", "method")) {
            byte[] unknown = fixture(OWNER, Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER, false, false, scope);
            sameBytes(MetadataDecoys.apply(ENTRY, unknown, SEED), unknown,
                "Class with an unknown " + scope + " attribute changed");
        }
    }

    private static byte[] fixture(String name, int access, boolean mixin, boolean layout, String unknownScope) {
        return fixture(name, access, mixin, layout, unknownScope, new byte[] {1, 7, 3, 9});
    }

    private static byte[] fixture(String name, int access, boolean mixin, boolean layout, String unknownScope,
                                  byte[] layoutPayload) {
        var writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        writer.visit(Opcodes.V17, access, name, null, "java/lang/Object", null);
        writer.visitSource("OriginalFixture.java", "SMAP\nOriginalFixture.java\nJava\n*S Java\n*F\n+ 1 OriginalFixture.java\n*L\n1#1:1\n*E\n");
        var classAnnotation = writer.visitAnnotation("Lsample/Fixture;", true);
        classAnnotation.visit("label", "preserve");
        classAnnotation.visitEnd();
        if (mixin) writer.visitAnnotation(MIXIN, true).visitEnd();
        if (layout) writer.visitAttribute(new TestAttribute(MetadataPresentation.LAYOUT_ATTRIBUTE, layoutPayload));
        if ("class".equals(unknownScope)) writer.visitAttribute(unknownAttribute());

        var field = writer.visitField(Opcodes.ACC_PRIVATE, "count", "I", null, null);
        field.visitAnnotation("Lsample/Field;", true).visitEnd();
        if ("field".equals(unknownScope)) field.visitAttribute(unknownAttribute());
        field.visitEnd();

        var constructor = writer.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        constructor.visitCode();
        constructor.visitVarInsn(Opcodes.ALOAD, 0);
        constructor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        constructor.visitInsn(Opcodes.RETURN);
        constructor.visitMaxs(0, 0);
        constructor.visitEnd();

        var method = writer.visitMethod(Opcodes.ACC_PUBLIC, "choose", "(I)I", null, null);
        method.visitParameter("value", Opcodes.ACC_FINAL);
        method.visitAnnotation("Lsample/Method;", true).visitEnd();
        method.visitParameterAnnotation(0, "Lsample/Parameter;", true).visitEnd();
        if ("method".equals(unknownScope)) method.visitAttribute(unknownAttribute());
        var start = new Label();
        var alternative = new Label();
        var finish = new Label();
        method.visitCode();
        method.visitLabel(start);
        method.visitVarInsn(Opcodes.ILOAD, 1);
        method.visitJumpInsn(Opcodes.IFLE, alternative);
        method.visitInsn(Opcodes.ICONST_1);
        method.visitJumpInsn(Opcodes.GOTO, finish);
        method.visitLabel(alternative);
        method.visitInsn(Opcodes.ICONST_2);
        method.visitLabel(finish);
        method.visitInsn(Opcodes.IRETURN);
        method.visitLineNumber(17, start);
        method.visitLocalVariable("value", "I", null, start, finish, 1);
        method.visitMaxs(0, 0);
        method.visitEnd();
        writer.visitEnd();
        return writer.toByteArray();
    }

    private static byte[] simpleClass(String name, int access, boolean record) {
        var writer = new ClassWriter(0);
        String superName = (access & Opcodes.ACC_MODULE) != 0 ? null : "java/lang/Object";
        writer.visit(Opcodes.V17, access, name, null, superName, null);
        if (record) writer.visitRecordComponent("value", "I", null).visitEnd();
        if ((access & Opcodes.ACC_MODULE) != 0) writer.visitModule("sample.metadata", 0, null).visitEnd();
        writer.visitEnd();
        return writer.toByteArray();
    }

    private static TestAttribute unknownAttribute() {
        return new TestAttribute("sample/Unknown", new byte[] {9, 8, 7, 6});
    }

    private static ClassNode read(byte[] bytes) {
        var node = new ClassNode();
        new ClassReader(bytes).accept(node, new Attribute[] {
            new TestAttribute(MetadataDecoys.attributeName(SEED), new byte[0]),
            new TestAttribute(MetadataDecoys.attributeName(SEED + 1), new byte[0]),
            new TestAttribute(MetadataPresentation.LAYOUT_ATTRIBUTE, new byte[0])
        }, 0);
        return node;
    }

    private static Attribute attribute(ClassNode node, String type) {
        if (node.attrs != null)
            for (Attribute attribute : node.attrs)
                if (attribute.type.equals(type)) return attribute;
        throw new AssertionError("Missing class attribute " + type);
    }

    private static byte[] payload(Attribute attribute) {
        require(attribute instanceof TestAttribute, "Expected parsed test attribute " + attribute.type);
        return ((TestAttribute) attribute).content;
    }

    private static void verifyPayload(Attribute attribute) {
        byte[] bytes = payload(attribute);
        require(bytes.length >= 80 && bytes.length <= 256, "Custom attribute payload is not bounded");
        var input = ByteBuffer.wrap(bytes);
        require(Byte.toUnsignedInt(input.get()) == 1, "Unexpected custom attribute version");
        int length = Short.toUnsignedInt(input.getShort());
        require(length == input.remaining(), "Custom attribute text length is invalid");
        byte[] text = new byte[length];
        input.get(text);
        String value = new String(text, StandardCharsets.UTF_8);
        require(value.matches("(?:[A-Z][a-z]+){2}(?:\\.(?:[A-Z][a-z]+){2}){7}"),
            "Custom attribute filler is not in the expected form");
        require(!value.contains("Synthetic") && !value.contains("decoy"),
            "Custom attribute filler still carries a fixed signature word");
    }

    private static MethodNode method(ClassNode node, String name) {
        return node.methods.stream().filter(method -> method.name.equals(name)).findFirst().orElseThrow();
    }

    private static int frameCount(MethodNode method) {
        return (int) Arrays.stream(method.instructions.toArray())
            .filter(instruction -> instruction.getType() == AbstractInsnNode.FRAME).count();
    }

    private static int[] opcodes(MethodNode method) {
        return Arrays.stream(method.instructions.toArray()).mapToInt(AbstractInsnNode::getOpcode)
            .filter(opcode -> opcode >= 0).toArray();
    }

    private static void executes(byte[] bytes) throws Exception {
        Class<?> type = new ClassLoader(MetadataDecoysTest.class.getClassLoader()) {
            Class<?> define(byte[] value) {
                return defineClass(OWNER.replace('/', '.'), value, 0, value.length);
            }
        }.define(bytes);
        Object instance = type.getConstructor().newInstance();
        Method choose = type.getMethod("choose", int.class);
        require(choose.invoke(instance, 2).equals(1), "Transformed method returned a different positive result");
        require(choose.invoke(instance, -1).equals(2), "Transformed method returned a different nonpositive result");
    }

    private static void sameBytes(byte[] actual, byte[] expected, String message) {
        require(actual == expected, message + " (original array was not returned)");
        require(Arrays.equals(actual, expected), message + " (contents changed)");
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static final class TestAttribute extends Attribute {
        private final byte[] content;

        TestAttribute(String type, byte[] content) {
            super(type);
            this.content = content.clone();
        }

        @Override
        protected Attribute read(ClassReader reader, int offset, int length, char[] charBuffer,
                                 int codeAttributeOffset, Label[] labels) {
            byte[] content = new byte[length];
            for (int index = 0; index < length; index++) content[index] = (byte) reader.readByte(offset + index);
            return new TestAttribute(type, content);
        }

        @Override
        protected ByteVector write(ClassWriter writer, byte[] code, int codeLength, int maxStack, int maxLocals) {
            return new ByteVector(content.length).putByteArray(content, 0, content.length);
        }
    }
}
