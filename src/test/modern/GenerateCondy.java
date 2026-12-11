import java.nio.file.Files;
import java.nio.file.Path;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;

import static org.objectweb.asm.Opcodes.*;

public final class GenerateCondy {
    private static final String OWNER = "modern/CondyFixture";
    private static final String MARKER = "modern/Marker_\uD801\uDC00";
    private static final String VERIFIER = "modern/VerifyModern";
    private static final String BOOTSTRAP = "(Ljava/lang/invoke/MethodHandles$Lookup;"
            + "Ljava/lang/String;Ljava/lang/Class;I)I";

    public static void main(String[] args) throws Exception {
        int version = switch (args[0]) {
            case "21" -> V21;
            case "25" -> V25;
            default -> throw new IllegalArgumentException("Expected classfile release 21 or 25");
        };
        Path classes = Path.of(args[1]);
        Files.createDirectories(classes.resolve("modern"));
        Files.write(classes.resolve(OWNER + ".class"), fixture(version));
        Files.write(classes.resolve(MARKER + ".class"), marker(version));
    }

    private static byte[] fixture(int version) {
        var writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        writer.visit(version, ACC_PUBLIC | ACC_FINAL | ACC_SUPER, OWNER, null, "java/lang/Object", null);
        writer.visitField(ACC_PUBLIC | ACC_STATIC, "bootstrapCalls", "I", null, null).visitEnd();

        MethodVisitor bootstrap = writer.visitMethod(ACC_PRIVATE | ACC_STATIC, "bootstrap", BOOTSTRAP, null, null);
        bootstrap.visitCode();
        bootstrap.visitFieldInsn(GETSTATIC, OWNER, "bootstrapCalls", "I");
        bootstrap.visitInsn(ICONST_1);
        bootstrap.visitInsn(IADD);
        bootstrap.visitFieldInsn(PUTSTATIC, OWNER, "bootstrapCalls", "I");
        bootstrap.visitVarInsn(ILOAD, 3);
        bootstrap.visitInsn(ICONST_2);
        bootstrap.visitInsn(IADD);
        bootstrap.visitInsn(IRETURN);
        finish(bootstrap);

        MethodVisitor condy = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "calcCondy", "()I", null, null);
        condy.visitCode();
        var handle = new Handle(H_INVOKESTATIC, OWNER, "bootstrap", BOOTSTRAP, false);
        condy.visitLdcInsn(new ConstantDynamic("answer", "I", handle, 40));
        condy.visitInsn(IRETURN);
        finish(condy);

        var nullBootstrap = new Handle(H_INVOKESTATIC, "java/lang/invoke/ConstantBootstraps", "nullConstant",
            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;", false);
        for (String descriptor : new String[]{"Ljava/lang/String;", "[I"}) {
            String name = descriptor.startsWith("[") ? "calcNullArray" : "calcNull";
            MethodVisitor loadNull = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, name, "()" + descriptor, null, null);
            loadNull.visitCode();
            loadNull.visitLdcInsn(new ConstantDynamic("nullValue", descriptor, nullBootstrap));
            loadNull.visitInsn(ARETURN);
            finish(loadNull);
        }

        MethodVisitor missing = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "calcMissingNull",
            "(Z)Ljava/lang/Object;", null, null);
        missing.visitCode();
        var skip = new Label();
        missing.visitVarInsn(ILOAD, 0);
        missing.visitJumpInsn(IFEQ, skip);
        missing.visitLdcInsn(new ConstantDynamic("missing", "Lmodern/MissingNullType;", nullBootstrap));
        missing.visitInsn(ARETURN);
        missing.visitLabel(skip);
        missing.visitInsn(ACONST_NULL);
        missing.visitInsn(ARETURN);
        finish(missing);

        MethodVisitor badNull = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "calcPrimitiveNull", "()I", null, null);
        badNull.visitCode();
        badNull.visitLdcInsn(new ConstantDynamic("invalidNull", "I", nullBootstrap));
        badNull.visitInsn(IRETURN);
        finish(badNull);

        var castBootstrap = new Handle(H_INVOKESTATIC, "java/lang/invoke/ConstantBootstraps", "explicitCast",
            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;Ljava/lang/Object;)Ljava/lang/Object;", false);
        MethodVisitor cast = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "calcCastString", "()Ljava/lang/String;", null, null);
        cast.visitCode();
        var inner = new ConstantDynamic("inner", "Ljava/lang/String;", castBootstrap, "identity-cast-bootstrap-literal");
        cast.visitLdcInsn(new ConstantDynamic("literal", "Ljava/lang/String;", castBootstrap, inner));
        writer.newConst("unused-constant-pool-marker");
        cast.visitInsn(ARETURN);
        finish(cast);

        MethodVisitor castLong = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "calcCastLong", "()J", null, null);
        castLong.visitCode();
        castLong.visitLdcInsn(new ConstantDynamic("widen", "J", castBootstrap, 42));
        castLong.visitInsn(LRETURN);
        finish(castLong);

        MethodVisitor badCast = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "calcBadCast", "()Ljava/lang/Number;", null, null);
        badCast.visitCode();
        badCast.visitLdcInsn(new ConstantDynamic("wrongType", "Ljava/lang/Number;", castBootstrap, "text"));
        badCast.visitInsn(ARETURN);
        finish(badCast);

        var primitiveBootstrap = new Handle(H_INVOKESTATIC, "java/lang/invoke/ConstantBootstraps", "primitiveClass",
            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Class;", false);
        var innerLong = new ConstantDynamic("innerLong", "J", castBootstrap, 42);
        loadConstant(writer, "calcNestedCast", new ConstantDynamic("narrow", "I", castBootstrap, innerLong));
        var missingType = new ConstantDynamic("missingInner", "Lmodern/MissingNestedType;", nullBootstrap);
        loadConstant(writer, "calcNestedCastMissing",
            new ConstantDynamic("outer", "Ljava/lang/Object;", castBootstrap, missingType));

        var deep = innerLong;
        for (int layer = 2; layer <= 9; layer++) {
            deep = new ConstantDynamic("layer" + layer, "J", castBootstrap, deep);
            if (layer == 8) loadConstant(writer, "calcCastDepthLimit", deep);
        }
        loadConstant(writer, "calcCastTooDeep", deep);

        for (String name : new String[]{"I", "invalid"}) {
            MethodVisitor primitive = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "calcPrimitiveClass" + name,
                "()Ljava/lang/Class;", null, null);
            primitive.visitCode();
            primitive.visitLdcInsn(new ConstantDynamic(name, "Ljava/lang/Class;", primitiveBootstrap));
            primitive.visitInsn(ARETURN);
            finish(primitive);
        }

        var concatBootstrap = new Handle(H_INVOKESTATIC, "java/lang/invoke/StringConcatFactory", "makeConcatWithConstants",
            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;"
                + "Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/invoke/CallSite;", false);
        MethodVisitor concat = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "calcConcatClass", "()Ljava/lang/String;", null, null);
        concat.visitCode();
        concat.visitInvokeDynamicInsn("concat", "()Ljava/lang/String;", concatBootstrap, "\002",
            Type.getObjectType("java/lang/String"));
        concat.visitInsn(ARETURN);
        finish(concat);

        var enumBootstrap = new Handle(H_INVOKESTATIC, "java/lang/invoke/ConstantBootstraps", "enumConstant",
            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Enum;", false);
        var validDay = new ConstantDynamic("MONDAY", "Ljava/time/DayOfWeek;", enumBootstrap);
        for (String name : new String[]{"Monday", "Missing"}) {
            MethodVisitor day = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "calc" + name,
                "()Ljava/time/DayOfWeek;", null, null);
            day.visitCode();
            day.visitLdcInsn(name.equals("Monday") ? validDay
                : new ConstantDynamic("NEVER", "Ljava/time/DayOfWeek;", enumBootstrap));
            day.visitInsn(ARETURN);
            finish(day);
        }
        MethodVisitor concatDay = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "calcConcatDay", "()Ljava/lang/String;", null, null);
        concatDay.visitCode();
        concatDay.visitInvokeDynamicInsn("concat", "()Ljava/lang/String;", concatBootstrap,
            new ConstantDynamic("recipe", "Ljava/lang/String;", castBootstrap, "day=\002"),
            new ConstantDynamic("nestedDay", "Ljava/lang/Object;", castBootstrap, validDay));
        concatDay.visitInsn(ARETURN);
        finish(concatDay);

        staticFinalConstants(writer, concatBootstrap, castBootstrap);
        enumLabelSwitches(writer);

        MethodVisitor nativeCandidate = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "calc\u03bb\uD801\uDC00",
                "(IJL" + MARKER + ";)J", null, null);
        nativeCandidate.visitCode();
        nativeCandidate.visitVarInsn(ILOAD, 0);
        nativeCandidate.visitInsn(I2L);
        nativeCandidate.visitVarInsn(LLOAD, 1);
        nativeCandidate.visitInsn(LXOR);
        nativeCandidate.visitVarInsn(ALOAD, 3);
        var result = new Label();
        nativeCandidate.visitJumpInsn(IFNONNULL, result);
        nativeCandidate.visitInsn(LCONST_1);
        nativeCandidate.visitInsn(LADD);
        nativeCandidate.visitLabel(result);
        nativeCandidate.visitInsn(LRETURN);
        finish(nativeCandidate);

        writer.visitEnd();
        return writer.toByteArray();
    }

    private static void staticFinalConstants(ClassWriter writer, Handle concatBootstrap, Handle castBootstrap) {
        String parameters = "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;";
        String holder = VERIFIER + "$StaticFinalValue";
        Type holderType = Type.getObjectType(holder);
        String valueType = holderType.getDescriptor();
        var implicit = new Handle(H_INVOKESTATIC, "java/lang/invoke/ConstantBootstraps", "getStaticFinal",
            parameters + ")Ljava/lang/Object;", false);
        var explicit = new Handle(H_INVOKESTATIC, "java/lang/invoke/ConstantBootstraps", "getStaticFinal",
            parameters + "Ljava/lang/Class;)Ljava/lang/Object;", false);

        var value = new ConstantDynamic("VALUE", valueType, explicit, holderType);
        var branch = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "calcStaticFinalValue", "(Z)Ljava/lang/Object;", null, null);
        branch.visitCode();
        var skip = new Label();
        branch.visitVarInsn(ILOAD, 0);
        branch.visitJumpInsn(IFEQ, skip);
        branch.visitLdcInsn(value);
        branch.visitInsn(ARETURN);
        branch.visitLabel(skip);
        branch.visitInsn(ACONST_NULL);
        branch.visitInsn(ARETURN);
        finish(branch);

        var number = new ConstantDynamic("NUMBER", "J", explicit, holderType);
        loadConstant(writer, "calcStaticFinalNumber", number);
        var linkedHolder = new ConstantDynamic("holder", "Ljava/lang/Class;", castBootstrap, holderType);
        loadConstant(writer, "calcStaticFinalLinkedHolder", new ConstantDynamic("NUMBER", "J", explicit, linkedHolder));
        loadConstant(writer, "calcStaticFinalImplicit", new ConstantDynamic("VALUE", valueType, implicit));
        loadConstant(writer, "calcStaticFinalPrimitive", new ConstantDynamic("MAX_VALUE", "I", implicit));
        loadConstant(writer, "calcStaticFinalMissing", new ConstantDynamic("MISSING", valueType, explicit, holderType));
        loadConstant(writer, "calcStaticFinalPrivate", new ConstantDynamic("PRIVATE", valueType, explicit, holderType));
        loadConstant(writer, "calcStaticFinalMutable", new ConstantDynamic("MUTABLE", "J", explicit, holderType));
        loadConstant(writer, "calcStaticFinalInitFailure", new ConstantDynamic("VALUE", "Ljava/lang/Object;", explicit,
            Type.getObjectType(VERIFIER + "$FailingStaticFinal")));

        writer.visitField(ACC_PUBLIC | ACC_STATIC, "declaringClassBootstrapCalls", "I", null, null).visitEnd();
        String customDescriptor = parameters + ")Ljava/lang/Class;";
        var custom = writer.visitMethod(ACC_PRIVATE | ACC_STATIC, "declaringClass", customDescriptor, null, null);
        custom.visitCode();
        custom.visitFieldInsn(GETSTATIC, OWNER, "declaringClassBootstrapCalls", "I");
        custom.visitInsn(ICONST_1);
        custom.visitInsn(IADD);
        custom.visitFieldInsn(PUTSTATIC, OWNER, "declaringClassBootstrapCalls", "I");
        custom.visitLdcInsn(holderType);
        custom.visitInsn(ARETURN);
        finish(custom);
        var customClass = new ConstantDynamic("holder", "Ljava/lang/Class;",
            new Handle(H_INVOKESTATIC, OWNER, "declaringClass", customDescriptor, false));
        loadConstant(writer, "calcNestedStaticFinal", new ConstantDynamic("NUMBER", "J", explicit, customClass));

        var concat = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "calcConcatStaticFinal", "()Ljava/lang/String;", null, null);
        concat.visitCode();
        concat.visitInvokeDynamicInsn("concat", "()Ljava/lang/String;", concatBootstrap, "value=\002",
            new ConstantDynamic("nestedField", "Ljava/lang/Object;", castBootstrap, value));
        concat.visitInsn(ARETURN);
        finish(concat);
    }

    private static void enumLabelSwitches(ClassWriter writer) {
        var invoke = new Handle(H_INVOKESTATIC, "java/lang/invoke/ConstantBootstraps", "invoke",
            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;"
                + "Ljava/lang/invoke/MethodHandle;[Ljava/lang/Object;)Ljava/lang/Object;", false);
        String classDesc = "Ljava/lang/constant/ClassDesc;";
        String classFactory = "(Ljava/lang/String;)" + classDesc;
        var standardClass = new Handle(H_INVOKESTATIC, "java/lang/constant/ClassDesc", "of", classFactory, true);
        var customClass = new Handle(H_INVOKESTATIC, VERIFIER, "customEnumClass", classFactory, false);
        String enumDesc = "Ljava/lang/Enum$EnumDesc;";
        var enumFactory = new Handle(H_INVOKESTATIC, "java/lang/Enum$EnumDesc", "of",
            "(" + classDesc + "Ljava/lang/String;)" + enumDesc, false);
        var typeSwitch = new Handle(H_INVOKESTATIC, "java/lang/runtime/SwitchBootstraps", "typeSwitch",
            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;"
                + "[Ljava/lang/Object;)Ljava/lang/invoke/CallSite;", false);
        var invalid = new ConstantDynamic("invoke", classDesc, invoke, standardClass, "invalid/binary/Name");
        var custom = new ConstantDynamic("invoke", classDesc, invoke, customClass, "java.time.DayOfWeek");
        enumLabelSwitch(writer, "calcInvalidEnumLabel", typeSwitch,
            new ConstantDynamic("invoke", enumDesc, invoke, enumFactory, invalid, "MONDAY"));
        enumLabelSwitch(writer, "calcCustomEnumLabel", typeSwitch,
            new ConstantDynamic("invoke", enumDesc, invoke, enumFactory, custom, "MONDAY"));
    }

    private static void enumLabelSwitch(ClassWriter writer, String name, Handle bootstrap, ConstantDynamic label) {
        var method = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, name, "(ZLjava/lang/Object;)I", null, null);
        var skip = new Label();
        method.visitCode();
        method.visitVarInsn(ILOAD, 0);
        method.visitJumpInsn(IFEQ, skip);
        method.visitVarInsn(ALOAD, 1);
        method.visitInsn(ICONST_0);
        method.visitInvokeDynamicInsn("typeSwitch", "(Ljava/lang/Object;I)I", bootstrap, label);
        method.visitInsn(IRETURN);
        method.visitLabel(skip);
        method.visitIntInsn(BIPUSH, -5);
        method.visitInsn(IRETURN);
        finish(method);
    }

    private static void loadConstant(ClassWriter writer, String name, ConstantDynamic constant) {
        String descriptor = constant.getDescriptor();
        var method = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, name, "()" + descriptor, null, null);
        method.visitCode();
        method.visitLdcInsn(constant);
        method.visitInsn(Type.getType(descriptor).getOpcode(IRETURN));
        finish(method);
    }

    private static byte[] marker(int version) {
        var writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        writer.visit(version, ACC_PUBLIC | ACC_FINAL | ACC_SUPER, MARKER, null, "java/lang/Object", null);
        MethodVisitor constructor = writer.visitMethod(ACC_PUBLIC, "<init>", "()V", null, null);
        constructor.visitCode();
        constructor.visitVarInsn(ALOAD, 0);
        constructor.visitMethodInsn(INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        constructor.visitInsn(RETURN);
        finish(constructor);
        writer.visitEnd();
        return writer.toByteArray();
    }

    private static void finish(MethodVisitor method) {
        method.visitMaxs(0, 0);
        method.visitEnd();
    }
}
