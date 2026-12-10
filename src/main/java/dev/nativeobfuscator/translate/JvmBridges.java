package dev.nativeobfuscator.translate;

import java.lang.invoke.LambdaMetafactory;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodType;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.BasicInterpreter;

import static org.objectweb.asm.Opcodes.*;

/** Keeps symbolic JVM linkage in the original caller class. */
final class JvmBridges {
    private static final int MAX_BOOTSTRAP_ARGUMENTS = 251;
    private static final int MAX_CONSTANT_DEPTH = 8;
    private static final int MAX_CONSTANT_ARGUMENTS = 256;
    private static final String CALL_SITE_BOOTSTRAP_PARAMETERS =
        "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;";
    private static final String CALL_SITE = ")Ljava/lang/invoke/CallSite;";
    private static final String LAMBDA_BOOTSTRAP = CALL_SITE_BOOTSTRAP_PARAMETERS
        + "Ljava/lang/invoke/MethodType;Ljava/lang/invoke/MethodHandle;Ljava/lang/invoke/MethodType;" + CALL_SITE;
    private static final String ALT_LAMBDA_BOOTSTRAP = CALL_SITE_BOOTSTRAP_PARAMETERS + "[Ljava/lang/Object;" + CALL_SITE;
    private static final Handle NULL_CONSTANT_BOOTSTRAP = new Handle(H_INVOKESTATIC,
        "java/lang/invoke/ConstantBootstraps", "nullConstant",
        "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;", false);

    private static final Handle PRIMITIVE_CLASS_BOOTSTRAP = new Handle(H_INVOKESTATIC,
        "java/lang/invoke/ConstantBootstraps", "primitiveClass",
        "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Class;", false);
    private static final Handle EXPLICIT_CAST_BOOTSTRAP = new Handle(H_INVOKESTATIC,
        "java/lang/invoke/ConstantBootstraps", "explicitCast",
        "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;Ljava/lang/Object;)Ljava/lang/Object;", false);

    private static final Handle ENUM_CONSTANT_BOOTSTRAP = new Handle(H_INVOKESTATIC,
        "java/lang/invoke/ConstantBootstraps", "enumConstant",
        "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Enum;", false);
    private static final Handle STATIC_FINAL_BOOTSTRAP = new Handle(H_INVOKESTATIC,
        "java/lang/invoke/ConstantBootstraps", "getStaticFinal",
        "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;", false);
    private static final Handle STATIC_FINAL_DECLARING_CLASS_BOOTSTRAP = new Handle(H_INVOKESTATIC,
        "java/lang/invoke/ConstantBootstraps", "getStaticFinal",
        "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;Ljava/lang/Class;)Ljava/lang/Object;", false);

    private static final Handle INVOKE_CONSTANT_BOOTSTRAP = new Handle(H_INVOKESTATIC,
        "java/lang/invoke/ConstantBootstraps", "invoke",
        "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;"
            + "Ljava/lang/invoke/MethodHandle;[Ljava/lang/Object;)Ljava/lang/Object;", false);
    private static final Handle ENUM_DESC_FACTORY = new Handle(H_INVOKESTATIC, "java/lang/Enum$EnumDesc", "of",
        "(Ljava/lang/constant/ClassDesc;Ljava/lang/String;)Ljava/lang/Enum$EnumDesc;", false);
    private static final Handle CLASS_DESC_FACTORY = new Handle(H_INVOKESTATIC, "java/lang/constant/ClassDesc", "of",
        "(Ljava/lang/String;)Ljava/lang/constant/ClassDesc;", true);

    private final ClassNode owner;
    private final MethodNode caller;
    private final boolean customDynamic;
    private final List<MethodNode> methods = new ArrayList<>();
    private String prefix;

    JvmBridges(ClassNode owner, MethodNode caller) {
        this(owner, caller, false);
    }

    JvmBridges(ClassNode owner, MethodNode caller, boolean customDynamic) {
        this.owner = owner;
        this.caller = caller;
        this.customDynamic = customDynamic;
    }

    static boolean supportsCall(MethodInsnNode call) {
        if (call.name.startsWith("<")) return false;
        return switch (call.getOpcode()) {
            case INVOKESTATIC, INVOKEVIRTUAL, INVOKEINTERFACE, INVOKESPECIAL -> true;
            default -> false;
        };
    }

    static boolean requiresBridge(ClassNode owner, AbstractInsnNode instruction, boolean customDynamic) {
        return (instruction instanceof MethodInsnNode call && usesCallBridge(owner, call))
            || (instruction instanceof FieldInsnNode field && usesFieldBridge(declaredField(owner, field)))
            || instruction.getOpcode() == CHECKCAST || instruction.getOpcode() == INSTANCEOF
            || instruction.getOpcode() == NEW || instruction.getOpcode() == ATHROW || arrayAllocation(instruction.getOpcode())
            || (instruction instanceof LdcInsnNode constant && linkedConstantType(constant, customDynamic) != null)
            || (instruction instanceof InvokeDynamicInsnNode dynamic && (customDynamic || supportsDynamic(dynamic)));
    }

    static MethodNode declaredMethod(ClassNode owner, MethodInsnNode call) {
        if (!call.owner.equals(owner.name)) return null;
        return owner.methods.stream().filter(method -> method.name.equals(call.name) && method.desc.equals(call.desc))
            .findFirst().orElse(null);
    }

    static boolean usesCallBridge(ClassNode owner, MethodInsnNode call) {
        if (!supportsCall(call)) return false;
        MethodNode declaration = declaredMethod(owner, call);
        return declaration == null || call.getOpcode() == INVOKESPECIAL && (declaration.access & ACC_PRIVATE) == 0;
    }

    static FieldNode declaredField(ClassNode owner, FieldInsnNode field) {
        if (!field.owner.equals(owner.name)) return null;
        return owner.fields.stream().filter(f -> f.name.equals(field.name) && f.desc.equals(field.desc)).findFirst().orElse(null);
    }

    static boolean usesFieldBridge(FieldNode field) {
        return field == null || (field.access & ACC_VOLATILE) != 0;
    }

    static boolean arrayAllocation(int opcode) {
        return opcode == NEWARRAY || opcode == ANEWARRAY || opcode == MULTIANEWARRAY;
    }

    List<MethodNode> methods() { return methods; }

    record BoxedCallback(MethodInsnNode box, MethodInsnNode call, TypeInsnNode cast, MethodInsnNode unbox) {}

    Map<AbstractInsnNode, BoxedCallback> boxedCallbacks() {
        var callbacks = new HashMap<AbstractInsnNode, BoxedCallback>();
        for (AbstractInsnNode instruction : caller.instructions) {
            var callback = boxedCallback(instruction);
            if (callback != null) callbacks.put(instruction, callback);
        }
        return callbacks;
    }

    private BoxedCallback boxedCallback(AbstractInsnNode instruction) {
        if (!(instruction instanceof MethodInsnNode box) || box.getOpcode() != INVOKESTATIC || box.itf
            || !box.name.equals("valueOf") || Type.getArgumentCount(box.desc) != 1
            || !box.owner.equals(wrapper(Type.getArgumentTypes(box.desc)[0]))
            || !Type.getReturnType(box.desc).equals(Type.getObjectType(box.owner))) return null;
        // Match adjacent instructions only. A label can mark a handler boundary or an entry edge.
        if (!(box.getNext() instanceof MethodInsnNode call)
            || (call.getOpcode() != INVOKEVIRTUAL && call.getOpcode() != INVOKEINTERFACE)
            || call.owner.equals(owner.name) || !call.desc.equals("(Ljava/lang/Object;)Ljava/lang/Object;")
            || !(call.getNext() instanceof TypeInsnNode cast) || cast.getOpcode() != CHECKCAST
            || !(cast.getNext() instanceof MethodInsnNode unbox) || unbox.getOpcode() != INVOKEVIRTUAL || unbox.itf
            || !unbox.owner.equals(cast.desc) || Type.getArgumentCount(unbox.desc) != 0) return null;
        Type result = Type.getReturnType(unbox.desc);
        String wrapper = wrapper(result);
        if (wrapper == null || !unbox.name.equals(result.getClassName() + "Value")) return null;
        boolean number = unbox.owner.equals("java/lang/Number")
            && result.getSort() != Type.BOOLEAN && result.getSort() != Type.CHAR;
        return number || unbox.owner.equals(wrapper) ? new BoxedCallback(box, call, cast, unbox) : null;
    }

    private static String wrapper(Type primitive) {
        return switch (primitive.getSort()) {
            case Type.BOOLEAN -> "java/lang/Boolean";
            case Type.BYTE -> "java/lang/Byte";
            case Type.CHAR -> "java/lang/Character";
            case Type.SHORT -> "java/lang/Short";
            case Type.INT -> "java/lang/Integer";
            case Type.LONG -> "java/lang/Long";
            case Type.FLOAT -> "java/lang/Float";
            case Type.DOUBLE -> "java/lang/Double";
            default -> null;
        };
    }

    MethodNode boxedCallback(BoxedCallback callback, int instructionIndex, Type receiver) {
        return create(instructionIndex, receiver, Type.getReturnType(callback.unbox.desc),
            Type.getArgumentTypes(callback.box.desc), callback.box.clone(null), callback.call.clone(null),
            callback.cast.clone(null), callback.unbox.clone(null));
    }

    MethodNode call(MethodInsnNode call, int instructionIndex, Type receiver, Type[] parameters) {
        var operation = new MethodInsnNode(call.getOpcode(), call.owner, call.name, call.desc, call.itf);
        return create(instructionIndex, receiver, Type.getReturnType(call.desc), parameters, operation);
    }

    MethodNode field(FieldInsnNode field, int instructionIndex, Type receiver, Type value) {
        var operation = new FieldInsnNode(field.getOpcode(), field.owner, field.name, field.desc);
        return value != null ? create(instructionIndex, receiver, Type.VOID_TYPE, new Type[]{value}, operation)
            : create(instructionIndex, receiver, Type.getType(field.desc), new Type[0], operation);
    }

    MethodNode typeCheck(TypeInsnNode check, int instructionIndex) {
        var operation = new TypeInsnNode(check.getOpcode(), check.desc);
        Type[] arguments = {Type.getType(Object.class)};
        // A successful cast keeps the existing JNI handle, including inside a loop.
        return check.getOpcode() == CHECKCAST
            ? create(instructionIndex, null, Type.VOID_TYPE, arguments, operation, new InsnNode(POP))
            : create(instructionIndex, null, Type.INT_TYPE, arguments, operation);
    }

    MethodNode throwException(int instructionIndex) {
        Type[] arguments = {Type.getType(Throwable.class)};
        return create(instructionIndex, null, Type.VOID_TYPE, arguments, new InsnNode(ATHROW));
    }

    static String stringLiteral(LdcInsnNode constant) {
        return identityString(constant.cst);
    }

    private static String identityString(Object value) {
        // Every link must be the JDK cast of the same interned String to String.
        while (value instanceof ConstantDynamic dynamic
            && dynamic.getDescriptor().equals("Ljava/lang/String;")
            && dynamic.getBootstrapMethod().equals(EXPLICIT_CAST_BOOTSTRAP)
            && dynamic.getBootstrapMethodArgumentCount() == 1) {
            value = dynamic.getBootstrapMethodArgument(0);
        }
        return value instanceof String text ? text : null;
    }

    static Type linkedConstantType(LdcInsnNode constant) {
        return linkedConstantType(constant, false);
    }

    Type constantType(LdcInsnNode constant) {
        return linkedConstantType(constant, customDynamic);
    }

    private static Type linkedConstantType(LdcInsnNode constant, boolean customDynamic) {
        if (constant.cst instanceof ConstantDynamic dynamic && (staticFinalBootstrap(dynamic)
                || customDynamic && customConstant(dynamic)
                    && remainingConstantArguments(dynamic, 1, MAX_CONSTANT_ARGUMENTS) >= 0))
            return dynamicResult(dynamic);
        return linkedConstantType(constant.cst);
    }

    private static Type dynamicResult(ConstantDynamic dynamic) {
        Type type = Type.getType(dynamic.getDescriptor());
        // Keep resolution of reference types at the LDC instead of in the bridge descriptor.
        return switch (type.getSort()) {
            case Type.OBJECT, Type.ARRAY -> Type.getType(Object.class);
            case Type.BOOLEAN, Type.CHAR, Type.BYTE, Type.SHORT, Type.INT, Type.FLOAT, Type.LONG, Type.DOUBLE -> type;
            default -> null;
        };
    }

    private static boolean customConstant(ConstantDynamic dynamic) {
        Handle bootstrap = dynamic.getBootstrapMethod();
        return dynamic.getBootstrapMethodArgumentCount() <= MAX_BOOTSTRAP_ARGUMENTS
            && thirdPartyBootstrap(bootstrap, "Ljava/lang/Class;")
            && Type.getReturnType(bootstrap.getDesc()).getSort() != Type.VOID
            && dynamicResult(dynamic) != null;
    }

    private static int remainingConstantArguments(ConstantDynamic dynamic, int depth, int remaining) {
        int count = dynamic.getBootstrapMethodArgumentCount();
        if (depth > MAX_CONSTANT_DEPTH || count > remaining) return -1;
        remaining -= count;
        for (int index = 0; index < count; index++) {
            if (!(dynamic.getBootstrapMethodArgument(index) instanceof ConstantDynamic nested)) continue;
            remaining = remainingConstantArguments(nested, depth + 1, remaining);
            if (remaining < 0 || !(customConstant(nested) || staticFinalBootstrap(nested)
                    || linkedConstantType(nested) != null)) return -1;
        }
        return remaining;
    }

    private static boolean staticFinalBootstrap(ConstantDynamic dynamic) {
        Handle bootstrap = dynamic.getBootstrapMethod();
        int arguments = dynamic.getBootstrapMethodArgumentCount();
        return (STATIC_FINAL_BOOTSTRAP.equals(bootstrap) && arguments == 0)
            || (STATIC_FINAL_DECLARING_CLASS_BOOTSTRAP.equals(bootstrap) && arguments == 1
                && dynamic.getBootstrapMethodArgument(0) instanceof Type declaringClass
                && declaringClass.getSort() == Type.OBJECT);
    }

    private static Type linkedConstantType(Object constant) {
        if (identityString(constant) != null) return Type.getType(String.class);
        if (constant instanceof Handle) return Type.getType(MethodHandle.class);
        if (constant instanceof Type type) {
            return switch (type.getSort()) {
                case Type.ARRAY, Type.OBJECT -> Type.getType(Class.class);
                case Type.METHOD -> Type.getType(MethodType.class);
                default -> null;
            };
        }
        if (constant instanceof ConstantDynamic dynamic
            && PRIMITIVE_CLASS_BOOTSTRAP.equals(dynamic.getBootstrapMethod())
            && dynamic.getDescriptor().equals("Ljava/lang/Class;")
            && dynamic.getBootstrapMethodArgumentCount() == 0) return Type.getType(Class.class);
        if (constant instanceof ConstantDynamic dynamic
            && ENUM_CONSTANT_BOOTSTRAP.equals(dynamic.getBootstrapMethod())
            && dynamic.getBootstrapMethodArgumentCount() == 0
            && Type.getType(dynamic.getDescriptor()).getSort() == Type.OBJECT)
            return Type.getType(Object.class);
        if (constant instanceof ConstantDynamic dynamic
            && EXPLICIT_CAST_BOOTSTRAP.equals(dynamic.getBootstrapMethod())
            && dynamic.getBootstrapMethodArgumentCount() == 1) {
            // Restrict the argument to constants whose linkage cannot run user bootstrap code.
            Object argument = dynamic.getBootstrapMethodArgument(0);
            if (argument instanceof Number || argument instanceof String || argument instanceof Type
                || argument instanceof Handle) {
                Type type = Type.getType(dynamic.getDescriptor());
                return type.getSort() == Type.OBJECT || type.getSort() == Type.ARRAY
                    ? Type.getType(Object.class) : type;
            }
        }
        if (constant instanceof ConstantDynamic dynamic
            && NULL_CONSTANT_BOOTSTRAP.equals(dynamic.getBootstrapMethod())
            && dynamic.getBootstrapMethodArgumentCount() == 0) {
            int sort = Type.getType(dynamic.getDescriptor()).getSort();
            // This bootstrap has no observable execution side effects. A generic bridge
            // result keeps resolution of the constant's actual type at the original LDC.
            if (sort == Type.OBJECT || sort == Type.ARRAY) return Type.getType(Object.class);
        }
        return null;
    }

    MethodNode linkedConstant(LdcInsnNode constant, int instructionIndex, Type type) {
        // The JVM keeps responsibility for interning, access checks, and lazy resolution.
        return create(instructionIndex, null, type, new Type[0], constant.clone(null));
    }

    static boolean supportsDynamic(InvokeDynamicInsnNode dynamic) {
        Handle bootstrap = dynamic.bsm;
        if (bootstrap.getTag() != H_INVOKESTATIC || bootstrap.isInterface()) return false;
        return switch (bootstrap.getOwner()) {
            case "java/lang/invoke/StringConcatFactory" -> stringConcat(dynamic, bootstrap);
            case "java/lang/invoke/LambdaMetafactory" -> lambdaFactory(dynamic, bootstrap);
            case "java/lang/runtime/ObjectMethods" -> recordMethods(dynamic, bootstrap);
            case "java/lang/runtime/SwitchBootstraps" -> switchBootstrap(dynamic, bootstrap);
            default -> false;
        };
    }

    boolean supportsInvokeDynamic(InvokeDynamicInsnNode dynamic) {
        if (supportsDynamic(dynamic)) return true;
        if (!customDynamic) return false;
        Handle bootstrap = dynamic.bsm;
        if (dynamic.bsmArgs.length > MAX_BOOTSTRAP_ARGUMENTS
                || !thirdPartyBootstrap(bootstrap, "Ljava/lang/invoke/MethodType;")) return false;
        return switch (Type.getReturnType(bootstrap.getDesc()).getDescriptor()) {
            case "Ljava/lang/invoke/CallSite;", "Ljava/lang/invoke/ConstantCallSite;",
                 "Ljava/lang/invoke/MutableCallSite;", "Ljava/lang/invoke/VolatileCallSite;" -> true;
            default -> false;
        };
    }

    private static boolean thirdPartyBootstrap(Handle bootstrap, String thirdParameter) {
        // Keep third-party linkage in the caller's JVM. Known platform factories
        // continue to use their specific shape checks above.
        if (bootstrap.getTag() != H_INVOKESTATIC || bootstrap.getName().startsWith("<")
                || bootstrap.getOwner().startsWith("java/") || bootstrap.getOwner().startsWith("jdk/")
                || bootstrap.getOwner().startsWith("sun/"))
            return false;
        Type[] arguments = Type.getArgumentTypes(bootstrap.getDesc());
        return arguments.length >= 3 && arguments[0].getDescriptor().equals("Ljava/lang/invoke/MethodHandles$Lookup;")
            && arguments[1].getDescriptor().equals("Ljava/lang/String;")
            && arguments[2].getDescriptor().equals(thirdParameter);
    }

    private static boolean recordMethods(InvokeDynamicInsnNode dynamic, Handle bootstrap) {
        String descriptor = "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
            + "Ljava/lang/invoke/TypeDescriptor;Ljava/lang/Class;Ljava/lang/String;"
            + "[Ljava/lang/invoke/MethodHandle;)Ljava/lang/Object;";
        Object[] args = dynamic.bsmArgs;
        if (!bootstrap.getName().equals("bootstrap") || !bootstrap.getDesc().equals(descriptor)
            || args.length < 2 || !(args[0] instanceof Type recordType) || recordType.getSort() != Type.OBJECT
            || !(args[1] instanceof String names)) return false;
        String[] components = names.isEmpty() ? new String[0] : names.split(";", -1);
        if (components.length != args.length - 2) return false;
        for (int i = 0; i < components.length; i++) {
            if (!(args[i + 2] instanceof Handle getter) || getter.getTag() != H_GETFIELD
                || !getter.getOwner().equals(recordType.getInternalName()) || !getter.getName().equals(components[i])) return false;
        }
        String receiver = recordType.getDescriptor();
        return switch (dynamic.name) {
            case "equals" -> dynamic.desc.equals("(" + receiver + "Ljava/lang/Object;)Z");
            case "hashCode" -> dynamic.desc.equals("(" + receiver + ")I");
            case "toString" -> dynamic.desc.equals("(" + receiver + ")Ljava/lang/String;");
            default -> false;
        };
    }

    private static boolean switchBootstrap(InvokeDynamicInsnNode dynamic, Handle bootstrap) {
        boolean enumSwitch = bootstrap.getName().equals("enumSwitch");
        if ((!enumSwitch && !bootstrap.getName().equals("typeSwitch")) || !dynamic.name.equals(bootstrap.getName())
            || !bootstrap.getDesc().equals(CALL_SITE_BOOTSTRAP_PARAMETERS + "[Ljava/lang/Object;" + CALL_SITE))
            return false;
        Type[] parameters = Type.getArgumentTypes(dynamic.desc);
        if (parameters.length != 2 || parameters[0].getSort() != Type.OBJECT
            || !parameters[1].equals(Type.INT_TYPE) || !Type.getReturnType(dynamic.desc).equals(Type.INT_TYPE))
            return false;
        for (Object value : dynamic.bsmArgs) {
            if (value instanceof String) continue;
            if (enumSwitch || !(value instanceof Integer
                || value instanceof Type type && (type.getSort() == Type.OBJECT || type.getSort() == Type.ARRAY)
                || enumDescriptor(value)))
                return false;
        }
        return true;
    }

    private static boolean enumDescriptor(Object value) {
        // javac encodes a qualified enum label as EnumDesc.of(ClassDesc.of(binaryName), constantName).
        // Check the shape here and let the JVM resolve the factories when the bridge reaches the switch.
        return value instanceof ConstantDynamic label && usesConstantFactory(label, ENUM_DESC_FACTORY, 3)
            && label.getBootstrapMethodArgument(1) instanceof ConstantDynamic enumClass
            && usesConstantFactory(enumClass, CLASS_DESC_FACTORY, 2)
            && enumClass.getBootstrapMethodArgument(1) instanceof String
            && label.getBootstrapMethodArgument(2) instanceof String;
    }

    private static boolean usesConstantFactory(ConstantDynamic constant, Handle factory, int bootstrapArgumentCount) {
        return INVOKE_CONSTANT_BOOTSTRAP.equals(constant.getBootstrapMethod()) && constant.getName().equals("invoke")
            && constant.getDescriptor().equals(Type.getReturnType(factory.getDesc()).getDescriptor())
            && constant.getBootstrapMethodArgumentCount() == bootstrapArgumentCount
            && factory.equals(constant.getBootstrapMethodArgument(0));
    }

    private static boolean stringConcat(InvokeDynamicInsnNode dynamic, Handle bootstrap) {
        if (!Type.getReturnType(dynamic.desc).equals(Type.getType(String.class))) return false;
        if (bootstrap.getName().equals("makeConcat"))
            return bootstrap.getDesc().equals(CALL_SITE_BOOTSTRAP_PARAMETERS + CALL_SITE) && dynamic.bsmArgs.length == 0;
        if (!bootstrap.getName().equals("makeConcatWithConstants")
            || !bootstrap.getDesc().equals(CALL_SITE_BOOTSTRAP_PARAMETERS + "Ljava/lang/String;[Ljava/lang/Object;" + CALL_SITE)
            || dynamic.bsmArgs.length == 0 || identityString(dynamic.bsmArgs[0]) == null) return false;
        for (Object constant : dynamic.bsmArgs) {
            // Keep getStaticFinal limited to direct LDCs. Concat can call toString on a linked field value.
            if (!(constant instanceof String || constant instanceof Integer || constant instanceof Long
                || constant instanceof Float || constant instanceof Double || constant instanceof Handle
                || constant instanceof ConstantDynamic linked
                    && linkedConstantType(linked) != null
                || constant instanceof Type type && (type.getSort() == Type.OBJECT
                    || type.getSort() == Type.ARRAY || type.getSort() == Type.METHOD))) return false;
        }
        return true;
    }

    private static boolean lambdaFactory(InvokeDynamicInsnNode dynamic, Handle bootstrap) {
        Object[] args = dynamic.bsmArgs;
        if (Type.getReturnType(dynamic.desc).getSort() != Type.OBJECT || args.length < 3
            || !(args[0] instanceof Type interfaceMethod) || interfaceMethod.getSort() != Type.METHOD
            || !(args[1] instanceof Handle implementation)
            || implementation.getTag() < H_INVOKEVIRTUAL || implementation.getTag() > H_INVOKEINTERFACE
            || !(args[2] instanceof Type instantiated) || instantiated.getSort() != Type.METHOD) return false;
        if (bootstrap.getName().equals("metafactory"))
            return bootstrap.getDesc().equals(LAMBDA_BOOTSTRAP) && args.length == 3;
        if (!bootstrap.getName().equals("altMetafactory") || !bootstrap.getDesc().equals(ALT_LAMBDA_BOOTSTRAP)
            || args.length < 4 || !(args[3] instanceof Integer flags)) return false;
        int supportedFlags = LambdaMetafactory.FLAG_SERIALIZABLE | LambdaMetafactory.FLAG_MARKERS
            | LambdaMetafactory.FLAG_BRIDGES;
        if ((flags & ~supportedFlags) != 0) return false;
        int offset = 4;
        if ((flags & LambdaMetafactory.FLAG_MARKERS) != 0) {
            offset = lambdaTypesEnd(args, offset, Type.OBJECT);
            if (offset < 0) return false;
        }
        if ((flags & LambdaMetafactory.FLAG_BRIDGES) != 0)
            offset = lambdaTypesEnd(args, offset, Type.METHOD);
        return offset == args.length;
    }

    private static int lambdaTypesEnd(Object[] args, int offset, int sort) {
        if (offset >= args.length || !(args[offset++] instanceof Integer count)
            || count < 0 || count > args.length - offset) return -1;
        int end = offset + count;
        while (offset < end) {
            if (!(args[offset++] instanceof Type type) || type.getSort() != sort) return -1;
        }
        return end;
    }

    MethodNode dynamic(InvokeDynamicInsnNode dynamic, int instructionIndex) {
        // Keep one instruction per original site and let the JVM link it using this caller class.
        return create(instructionIndex, null, Type.getReturnType(dynamic.desc),
            Type.getArgumentTypes(dynamic.desc), dynamic.clone(null));
    }

    MethodNode allocateArray(AbstractInsnNode allocation, int instructionIndex, Type type) {
        int dimensions = allocation instanceof MultiANewArrayInsnNode multi ? multi.dims : 1;
        Type[] arguments = new Type[dimensions];
        java.util.Arrays.fill(arguments, Type.INT_TYPE);
        return create(instructionIndex, null, type, arguments, allocation.clone(null));
    }

    static MethodInsnNode plainConstructor(TypeInsnNode allocation) {
        AbstractInsnNode duplicate = allocation.getNext();
        if (duplicate == null || duplicate.getOpcode() != DUP) return null;
        AbstractInsnNode current = duplicate.getNext();
        int arguments = 0;
        // Moving NEW across these pushes cannot reorder a call, heap read, or constant resolution.
        while (plainArgument(current)) {
            arguments++;
            current = current.getNext();
        }
        if (!ConstructorExpression.matchingConstructor(allocation, current)) return null;
        var constructor = (MethodInsnNode) current;
        return arguments == Type.getArgumentCount(constructor.desc) ? constructor : null;
    }

    private static boolean plainArgument(AbstractInsnNode instruction) {
        if (instruction == null) return false;
        int opcode = instruction.getOpcode();
        return (opcode >= ILOAD && opcode <= ALOAD) || (opcode >= ACONST_NULL && opcode <= SIPUSH)
            || (instruction instanceof LdcInsnNode constant && (constant.cst instanceof Integer
                || constant.cst instanceof Long || constant.cst instanceof Float || constant.cst instanceof Double));
    }

    MethodNode construct(TypeInsnNode allocation, MethodInsnNode constructor, int instructionIndex) {
        var operation = new MethodInsnNode(INVOKESPECIAL, constructor.owner, constructor.name, constructor.desc, false);
        MethodNode bridge = create(instructionIndex, null, Type.getObjectType(allocation.desc),
            Type.getArgumentTypes(constructor.desc), operation);
        var prefix = new InsnList();
        prefix.add(new TypeInsnNode(NEW, allocation.desc));
        prefix.add(new InsnNode(DUP));
        bridge.instructions.insert(prefix);
        bridge.maxStack = bridge.maxLocals + 2;
        return bridge;
    }

    MethodNode construct(TypeInsnNode allocation, ConstructorExpression expression, int instructionIndex) {
        Type type = expression.keepsResult() ? Type.getObjectType(allocation.desc) : Type.VOID_TYPE;
        MethodNode bridge = newMethod(Integer.toString(instructionIndex),
            Type.getMethodDescriptor(type, expression.parameterTypes()));
        bridge.instructions.add(expression.allocationSite());
        bridge.instructions.add(allocation.clone(null));
        if (expression.keepsResult()) bridge.instructions.add(new InsnNode(DUP));
        expression.arguments().forEach(bridge.instructions::add);
        bridge.instructions.add(expression.constructor().clone(null));
        bridge.instructions.add(new InsnNode(type.getOpcode(IRETURN)));
        bridge.maxLocals = expression.localSlots();
        bridge.maxStack = caller.maxStack;
        return bridge;
    }

    MethodNode catchException(int instructionIndex, List<TryCatchBlockNode> handlers) {
        String throwable = "java/lang/Throwable";
        MethodNode bridge = newMethod(instructionIndex + "$catch", "(Ljava/lang/Throwable;)I");
        var start = new LabelNode();
        var end = new LabelNode();
        bridge.instructions.add(start);
        bridge.instructions.add(new VarInsnNode(ALOAD, 0));
        bridge.instructions.add(new InsnNode(ATHROW));
        bridge.instructions.add(end);
        for (int i = 0; i < handlers.size(); i++) {
            String type = handlers.get(i).type;
            var target = new LabelNode();
            bridge.tryCatchBlocks.add(new TryCatchBlockNode(start, end, target, type));
            bridge.instructions.add(target);
            bridge.instructions.add(new FrameNode(F_NEW, 1, new Object[]{throwable},
                1, new Object[]{type == null ? throwable : type}));
            bridge.instructions.add(new InsnNode(POP));
            bridge.instructions.add(new LdcInsnNode(i));
            bridge.instructions.add(new InsnNode(IRETURN));
        }
        bridge.maxLocals = 1;
        bridge.maxStack = 1;
        return bridge;
    }

    private MethodNode create(int instructionIndex, Type receiver, Type returned, Type[] arguments,
                              AbstractInsnNode... operations) {
        boolean nullReceiver = BasicInterpreter.NULL_TYPE.equals(receiver);
        Type[] parameters = arguments;
        if (receiver != null) {
            parameters = new Type[arguments.length + 1];
            parameters[0] = nullReceiver ? Type.getType(Object.class) : receiver;
            System.arraycopy(arguments, 0, parameters, 1, arguments.length);
        }
        // Preserve the entire JVM int-stack value before executing the original instruction.
        for (int i = 0; i < parameters.length; i++) {
            int sort = parameters[i].getSort();
            if (sort >= Type.BOOLEAN && sort <= Type.SHORT) parameters[i] = Type.INT_TYPE;
        }
        String descriptor = Type.getMethodDescriptor(returned, parameters);
        MethodNode bridge = newMethod(Integer.toString(instructionIndex), descriptor);
        int slots = 0;
        for (int i = 0; i < parameters.length; i++) {
            Type parameter = parameters[i];
            // Retain the verifier's null type for an operation with a literal null receiver.
            bridge.instructions.add(nullReceiver && i == 0
                ? new InsnNode(ACONST_NULL) : new VarInsnNode(parameter.getOpcode(ILOAD), slots));
            slots += parameter.getSize();
        }
        for (AbstractInsnNode operation : operations) bridge.instructions.add(operation);
        if (operations[operations.length - 1].getOpcode() != ATHROW)
            bridge.instructions.add(new InsnNode(returned.getOpcode(IRETURN)));
        bridge.maxLocals = slots;
        bridge.maxStack = Math.max(slots, returned.getSize());
        return bridge;
    }

    private MethodNode newMethod(String site, String descriptor) {
        if (prefix == null) {
            int methodIndex = owner.methods.indexOf(caller);
            String identity = methodIndex >= 0 ? Integer.toString(methodIndex)
                : "synthetic-" + java.util.HexFormat.of().formatHex(caller.desc.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            prefix = "$$native$link$" + identity + "$";
        }
        String name = prefix + site;
        while (hasMethod(name, descriptor)) name += "$";
        var bridge = new MethodNode(ACC_PRIVATE | ACC_STATIC | ACC_SYNTHETIC, name, descriptor, null, null);
        methods.add(bridge);
        return bridge;
    }

    private boolean hasMethod(String name, String descriptor) {
        return owner.methods.stream().anyMatch(method -> method.name.equals(name) && method.desc.equals(descriptor));
    }
}
