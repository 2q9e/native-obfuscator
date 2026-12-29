package dev.nativeobfuscator.translate;

import dev.nativeobfuscator.translate.MethodCompiler.Unsupported;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.MultiANewArrayInsnNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

import static dev.nativeobfuscator.translate.NativeStrings.Lookup.*;
import static org.objectweb.asm.Opcodes.*;

/** Links VM instructions at their original execution sites. */
final class VmMembers {
    private enum Kind {
        STATIC_CALL, VIRTUAL_CALL, NONVIRTUAL_CALL, STATIC_GET, GET, STATIC_PUT, PUT, CAST, LITERAL;

        boolean call() {
            return this == STATIC_CALL || this == VIRTUAL_CALL || this == NONVIRTUAL_CALL || this == CAST;
        }

        boolean instance() {
            return this == VIRTUAL_CALL || this == NONVIRTUAL_CALL || this == GET || this == PUT;
        }
    }

    private record Member(boolean method, boolean instance, String name, String descriptor) {}

    record Site(Kind kind, String name, String descriptor, List<Type> arguments, Type result) {
        int pops() { return arguments.size() + (kind.instance() ? 1 : 0); }
        int pushes() { return kind == Kind.CAST || result != Type.VOID_TYPE ? 1 : 0; }
        private Member member() { return new Member(kind.call(), kind.instance(), name, descriptor); }
        private boolean referenceResult() { return reference(result); }
    }

    private final ClassNode owner;
    private final MethodNode caller;
    private final ReferenceHierarchy hierarchy;
    private final String symbol;
    private final String dispatch;
    private final String methodIdentity;
    private final Long stringSeed;
    private final byte[] stringShare;
    private final JvmBridges bridges;
    private final NativeStrings.Linkage linkage;
    private final List<AbstractInsnNode> instructions = new ArrayList<>();
    private final List<Site> sites = new ArrayList<>();
    private final Map<Member, Integer> slots = new LinkedHashMap<>();
    private VmConstructors constructors;
    private int protectedStrings;

    VmMembers(ClassNode owner, MethodNode method, String symbol, Long stringSeed, byte[] stringShare,
              ReferenceHierarchy hierarchy, boolean customDynamic) {
        this.owner = owner;
        caller = method;
        this.hierarchy = hierarchy;
        this.symbol = symbol;
        this.stringSeed = stringSeed;
        this.stringShare = stringShare;
        dispatch = symbol + "_vm_member";
        methodIdentity = owner.name + "#" + method.name + method.desc;
        linkage = new NativeStrings.Linkage(methodIdentity, symbol + "_vm", stringSeed, stringShare);
        bridges = new JvmBridges(owner, method, customDynamic);
    }

    MethodNode rewriteConstructors() throws Unsupported {
        constructors = VmConstructors.rewrite(owner, caller, bridges, hierarchy);
        return constructors.body();
    }

    static boolean handles(AbstractInsnNode insn) {
        return switch (insn) {
            case MethodInsnNode ignored -> true;
            case FieldInsnNode ignored -> true;
            case InvokeDynamicInsnNode ignored -> true;
            case MultiANewArrayInsnNode ignored -> true;
            case LdcInsnNode constant -> !(constant.cst instanceof Number);
            default -> insn.getOpcode() == CHECKCAST || insn.getOpcode() == INSTANCEOF
                || insn.getOpcode() == ATHROW || insn.getOpcode() == ANEWARRAY;
        };
    }

    int index(AbstractInsnNode instruction) {
        instructions.add(instruction);
        sites.add(null);
        return instructions.size() - 1;
    }

    void verify(int binding, Frame<BasicValue> frame, int stackWords) throws Unsupported {
        AbstractInsnNode insn = instructions.get(binding);
        MethodNode constructor = constructors == null ? null : constructors.sites().get(insn);
        Site site;
        if (constructor != null) {
            // For the plain path the bridge replaces NEW+DUP+args, so the original call peaks two cells
            // above the pushed arguments. The expression path outlines the whole allocation into the
            // bridge and only pushes captured locals, so the verifier's own peak already bounds it.
            if (!constructors.expressionCalls().contains(insn) && stackWords + 2 > caller.maxStack)
                throw new Unsupported("integer VM stack exceeds declared maxStack at original constructor call");
            site = callBridge(constructor, Kind.STATIC_CALL);
        } else {
            int index = constructors == null ? caller.instructions.indexOf(insn)
                : constructors.originalIndex(constructors.body().instructions.indexOf(insn));
            site = switch (insn) {
                case MethodInsnNode call -> method(call, frame, index);
                case FieldInsnNode field -> field(field, frame, index);
                case InvokeDynamicInsnNode call -> dynamic(call, frame, index);
                case LdcInsnNode constant -> constant(constant, index);
                case TypeInsnNode check -> check.getOpcode() == ANEWARRAY
                    ? allocateReferenceArray(check, index, Type.getType("[" + Type.getObjectType(check.desc).getDescriptor()))
                    : typeCheck(check, frame, index);
                case MultiANewArrayInsnNode allocation -> allocateReferenceArray(allocation, index, Type.getType(allocation.desc));
                default -> throwException(frame, index);
            };
        }
        sites.set(binding, site);
        if (site.kind() != Kind.LITERAL) slots.computeIfAbsent(site.member(), ignored -> slots.size());
    }

    int catchBinding(int instructionIndex, List<TryCatchBlockNode> handlers) {
        if (constructors != null) instructionIndex = constructors.originalIndex(instructionIndex);
        Site site = callBridge(bridges.catchException(instructionIndex, handlers), Kind.STATIC_CALL);
        int binding = sites.size();
        instructions.add(null);
        sites.add(site);
        slots.computeIfAbsent(site.member(), ignored -> slots.size());
        return binding;
    }

    String catchCall(String cells, String binding) {
        return dispatch + "(env, &declaring, &member_cache, " + cells + ", " + binding + ")";
    }

    private Site method(MethodInsnNode call, Frame<BasicValue> frame, int index) throws Unsupported {
        if (!JvmBridges.supportsCall(call)) throw new Unsupported("VM constructor calls require uninitialized-object tracking");
        MethodNode declaration = JvmBridges.declaredMethod(owner, call);
        boolean statik = call.getOpcode() == INVOKESTATIC;
        boolean special = call.getOpcode() == INVOKESPECIAL;
        if (declaration != null && statik != ((declaration.access & ACC_STATIC) != 0))
            throw new Unsupported("VM call staticness disagrees with opcode");
        Type[] arguments = Type.getArgumentTypes(call.desc);
        int firstArgument = frame.getStackSize() - arguments.length;
        Type receiver = null;
        if (!statik) {
            Type expected = Type.getObjectType(call.owner);
            if (special) {
                boolean validTarget = call.itf ? owner.interfaces.contains(call.owner)
                    : call.owner.equals(owner.name) || hierarchy.provesSuperclass(owner.superName, call.owner);
                if (!validTarget) throw new Unsupported("VM invokespecial target requires a proven superclass or direct superinterface");
                expected = Type.getObjectType(owner.name);
            }
            receiver = requireAssignable(frame.getStack(firstArgument - 1), expected, "call receiver");
        }
        Type[] bridgeArguments = bridgeArguments(arguments, frame, firstArgument);
        boolean narrowedArguments = Arrays.stream(arguments).anyMatch(VmMembers::narrow);
        if (declaration == null || JvmBridges.usesCallBridge(owner, call) || narrowedArguments || call.itf) {
            if (special) receiver = Type.getObjectType(owner.name);
            return callBridge(bridges.call(call, index, receiver, bridgeArguments), Kind.STATIC_CALL);
        }
        Kind kind = statik ? Kind.STATIC_CALL
            : (declaration.access & ACC_PRIVATE) != 0 ? Kind.NONVIRTUAL_CALL : Kind.VIRTUAL_CALL;
        return new Site(kind, call.name, call.desc, List.of(arguments), Type.getReturnType(call.desc));
    }

    private Site field(FieldInsnNode field, Frame<BasicValue> frame, int index) throws Unsupported {
        var declaration = JvmBridges.declaredField(owner, field);
        boolean store = field.getOpcode() == PUTSTATIC || field.getOpcode() == PUTFIELD;
        boolean statik = field.getOpcode() == GETSTATIC || field.getOpcode() == PUTSTATIC;
        if (declaration != null) {
            if (statik != ((declaration.access & ACC_STATIC) != 0))
                throw new Unsupported("VM field staticness disagrees with opcode");
            if (store && (declaration.access & ACC_FINAL) != 0)
                throw new Unsupported("VM writes to final fields require JVM initializer checks");
        }
        Type type = Type.getType(field.desc);
        int depth = frame.getStackSize();
        Type receiver = statik ? null
            : requireAssignable(frame.getStack(depth - (store ? 2 : 1)), Type.getObjectType(field.owner), "field receiver");
        Type value = store ? bridgeArguments(new Type[]{type}, frame, depth - 1)[0] : null;
        if (JvmBridges.usesFieldBridge(declaration))
            return callBridge(bridges.field(field, index, receiver, value), Kind.STATIC_CALL);
        Kind kind = store ? statik ? Kind.STATIC_PUT : Kind.PUT : statik ? Kind.STATIC_GET : Kind.GET;
        return new Site(kind, field.name, field.desc, store ? List.of(type) : List.of(), store ? Type.VOID_TYPE : type);
    }

    private Site dynamic(InvokeDynamicInsnNode call, Frame<BasicValue> frame, int index) throws Unsupported {
        if (!bridges.supportsInvokeDynamic(call))
            throw new Unsupported("VM dynamic call-site linkage is not verified for this bootstrap: " + call.bsm.getOwner());
        Type[] arguments = Type.getArgumentTypes(call.desc);
        bridgeArguments(arguments, frame, frame.getStackSize() - arguments.length);
        return callBridge(bridges.dynamic(call, index), Kind.STATIC_CALL);
    }

    private Site constant(LdcInsnNode constant, int index) throws Unsupported {
        String text = stringSeed == null ? null : JvmBridges.stringLiteral(constant);
        if (text != null && (constant.cst instanceof String || (owner.version & 0xffff) >= V21)) {
            protectedStrings++;
            return new Site(Kind.LITERAL, text, "", List.of(), Type.getType(String.class));
        }
        Type result = bridges.constantType(constant);
        if (result == null) throw new Unsupported("VM constant linkage is not verified");
        return callBridge(bridges.linkedConstant(constant, index, result), Kind.STATIC_CALL);
    }

    private Site allocateReferenceArray(AbstractInsnNode allocation, int index, Type type) throws Unsupported {
        if (allocation instanceof MultiANewArrayInsnNode multi && (multi.dims < 1 || multi.dims > type.getDimensions()))
            throw new Unsupported("invalid numeric VM multidimensional array allocation");
        return callBridge(bridges.allocateArray(allocation, index, type), Kind.STATIC_CALL);
    }

    private Site typeCheck(TypeInsnNode check, Frame<BasicValue> frame, int index) throws Unsupported {
        requireAssignable(frame.getStack(frame.getStackSize() - 1), Type.getType(Object.class), "type-check operand");
        return callBridge(bridges.typeCheck(check, index),
            check.getOpcode() == CHECKCAST ? Kind.CAST : Kind.STATIC_CALL);
    }

    private Site throwException(Frame<BasicValue> frame, int index) throws Unsupported {
        requireAssignable(frame.getStack(frame.getStackSize() - 1), Type.getType(Throwable.class), "throwable");
        return callBridge(bridges.throwException(index), Kind.STATIC_CALL);
    }

    private static Site callBridge(MethodNode bridge, Kind kind) {
        return new Site(kind, bridge.name, bridge.desc, List.of(Type.getArgumentTypes(bridge.desc)), Type.getReturnType(bridge.desc));
    }

    private Type[] bridgeArguments(Type[] expected, Frame<BasicValue> frame, int from) throws Unsupported {
        Type[] parameters = expected.clone();
        for (int i = 0; i < expected.length; i++) {
            if (!reference(expected[i])) continue;
            Type actual = requireAssignable(frame.getStack(from + i), expected[i], "argument " + (i + 1));
            if (!MethodCompiler.referenceSubtype(actual, expected[i])) parameters[i] = actual;
        }
        return parameters;
    }

    private Type requireAssignable(BasicValue value, Type expected, String use) throws Unsupported {
        Type actual = value.getType();
        if (!reference(actual) || !(MethodCompiler.referenceSubtype(actual, expected) || hierarchy.proves(actual, expected)))
            throw new Unsupported("VM " + use + " is not assignable to " + expected.getDescriptor());
        return actual;
    }

    private static boolean reference(Type type) {
        return type != null && (type.getSort() == Type.OBJECT || type.getSort() == Type.ARRAY);
    }

    private static boolean narrow(Type type) {
        return type.getSort() >= Type.BOOLEAN && type.getSort() <= Type.SHORT;
    }

    boolean present() { return !instructions.isEmpty(); }
    Site site(int index) { return sites.get(index); }
    boolean returnsReference(int index) { return site(index).referenceResult(); }
    List<MethodNode> bridges() { return bridges.methods(); }
    int protectedLookups() { return linkage.count(); }
    int protectedStrings() { return protectedStrings; }

    String source(boolean instance) {
        if (!present()) return "";
        var code = new StringBuilder("struct ").append(dispatch).append("_cache {\n");
        if (protectedStrings != 0) code.append("    jmethodID string_intern;\n");
        slots.forEach((member, index) -> code.append(member.method() ? "    jmethodID" : "    jfieldID")
            .append(" id_").append(index).append(";\n"));
        code.append("};\n\nstatic const volatile unsigned char ").append(dispatch).append("_effect[][4] = {\n");
        for (var site : sites)
            code.append("    {").append(site.pops()).append(", ").append(site.pushes())
                .append(site.referenceResult() ? ", 1" : ", 0")
                .append(site.kind() == Kind.LITERAL ? ", 0},\n" : ", 1},\n");
        code.append("};\n\nstatic jboolean ").append(dispatch)
            .append("(JNIEnv *env, jclass *owner, struct ").append(dispatch)
            .append("_cache *cache, uint64_t *cells, unsigned binding) {\n");
        if (instance && !slots.isEmpty()) {
            code.append("    if (*owner == NULL && ").append(dispatch).append("_effect[binding][3]) {\n        *owner = ")
                .append(linkage.lookup(CLASS, owner.name, null)).append(";\n")
                .append("        if ((*env)->ExceptionCheck(env)) return JNI_FALSE;\n    }\n");
        }
        code.append(slots.isEmpty() ? "    (void)owner;\n" : "    jclass declaring = *owner;\n");
        code.append("    switch (binding) {\n");
        for (int i = 0; i < sites.size(); i++) {
            var site = sites.get(i);
            code.append("    case ").append(i).append(": {\n");
            if (site.kind().instance()) {
                code.append("        jobject receiver = (jobject)(uintptr_t)cells[0];\n")
                    .append("        if (receiver == NULL) { null_error(env); return JNI_FALSE; }\n");
            }
            if (site.kind() == Kind.LITERAL) emitLiteral(code, site, i);
            else if (site.kind().call()) emitCall(code, site);
            else emitField(code, site);
            code.append("        return !(*env)->ExceptionCheck(env);\n    }\n");
        }
        return code.append("    default: return JNI_FALSE;\n    }\n}\n\n")
            .insert(0, linkage.declarations()).toString();
    }

    private void emitLiteral(StringBuilder code, Site site, int binding) {
        var literal = NativeStrings.encode(site.name(), methodIdentity, symbol, binding, stringSeed, stringShare);
        code.append("        ").append(literal.declaration()).append('\n');
        putResult(code, site.result(), literal.call().replace("&string_intern", "&cache->string_intern"));
    }

    private void emitCall(StringBuilder code, Site site) {
        boolean instance = site.kind().instance();
        cacheLookup(code, site, "jmethodID", instance ? METHOD : STATIC_METHOD);
        String values = "NULL";
        if (!site.arguments().isEmpty()) {
            values = "arguments";
            code.append("        jvalue arguments[").append(site.arguments().size()).append("] = {{0}};\n");
            for (int i = 0; i < site.arguments().size(); i++) {
                Type type = site.arguments().get(i);
                String member = reference(type) ? "l" : type.getDescriptor().toLowerCase(Locale.ROOT);
                code.append("        arguments[").append(i).append("].").append(member).append(" = ")
                    .append(fromCell(type, i + (instance ? 1 : 0))).append(";\n");
            }
        }
        String qualifier = switch (site.kind()) {
            case VIRTUAL_CALL -> "";
            case NONVIRTUAL_CALL -> "Nonvirtual";
            default -> "Static";
        };
        String target = switch (site.kind()) {
            case VIRTUAL_CALL -> "receiver";
            case NONVIRTUAL_CALL -> "receiver, declaring";
            default -> "declaring";
        };
        String call = "(*env)->Call" + qualifier + MethodCompiler.suffix(site.result()) + "MethodA(env, "
            + target + ", member, " + values + ")";
        if (site.result() == Type.VOID_TYPE) code.append("        ").append(call).append(";\n");
        else putResult(code, site.result(), call);
    }

    private void emitField(StringBuilder code, Site site) {
        boolean instance = site.kind().instance();
        cacheLookup(code, site, "jfieldID", instance ? FIELD : STATIC_FIELD);
        String target = instance ? "receiver" : "declaring";
        String qualifier = instance ? "" : "Static";
        if (site.kind() == Kind.PUT || site.kind() == Kind.STATIC_PUT) {
            Type type = site.arguments().getFirst();
            code.append("        (*env)->Set").append(qualifier).append(MethodCompiler.suffix(type))
                .append("Field(env, ").append(target).append(", member, ").append(fromCell(type, instance ? 1 : 0))
                .append(");\n");
        } else {
            Type type = site.result();
            putResult(code, type, "(*env)->Get" + qualifier + MethodCompiler.suffix(type)
                + "Field(env, " + target + ", member)");
        }
    }

    private void cacheLookup(StringBuilder code, Site site, String type, NativeStrings.Lookup kind) {
        String slot = "cache->id_" + slots.get(site.member());
        code.append("        ").append(type).append(" member = ").append(slot).append(";\n")
            .append("        if (member == NULL) {\n            member = ")
            .append(linkage.lookup(kind, site.name(), site.descriptor())).append(";\n")
            .append("            if ((*env)->ExceptionCheck(env)) return JNI_FALSE;\n            ")
            .append(slot).append(" = member;\n        }\n");
    }

    String setup(boolean instance) {
        return "    jclass declaring = " + (instance ? "NULL" : "self") + ";\n"
            + "    struct " + dispatch + "_cache member_cache = {0};\n";
    }

    private static String fromCell(Type type, int index) {
        String cell = "cells[" + index + "]";
        return switch (type.getSort()) {
            case Type.LONG -> "bits_j(" + cell + ")";
            case Type.DOUBLE -> "bits_d(" + cell + ")";
            case Type.FLOAT -> "bits_f((uint32_t)" + cell + ")";
            case Type.OBJECT, Type.ARRAY -> "(jobject)(uintptr_t)" + cell;
            default -> MethodCompiler.narrowed(type, "bits_i((uint32_t)" + cell + ")");
        };
    }

    private void putResult(StringBuilder code, Type type, String call) {
        String bits = switch (type.getSort()) {
            case Type.LONG -> "(uint64_t)";
            case Type.FLOAT -> "raw_f_bits";
            case Type.DOUBLE -> "raw_d_bits";
            case Type.OBJECT, Type.ARRAY -> "(uint64_t)(uintptr_t)";
            default -> "(uint32_t)";
        };
        boolean frame = reference(type) && !caller.tryCatchBlocks.isEmpty();
        if (frame) code.append("        if ((*env)->PushLocalFrame(env, 1) < 0) return JNI_FALSE;\n");
        code.append("        ").append(MethodCompiler.jni(type)).append(" result = ").append(call).append(";\n");
        if (frame) {
            code.append("        if ((*env)->ExceptionCheck(env)) {\n")
                .append("            (*env)->PopLocalFrame(env, NULL);\n            return JNI_FALSE;\n        }\n")
                .append("        result = (*env)->PopLocalFrame(env, result);\n");
        }
        code.append("        cells[0] = ").append(bits).append("(result);\n");
    }

    String stackDispatch(int capacity, String failureReturn, String trackResult) {
        return "{ if (operand >= " + sites.size() + "U) goto invalid_vm; "
            + "unsigned pops = " + dispatch + "_effect[operand][0], pushes = " + dispatch + "_effect[operand][1]; "
            + "if (sp < pops || sp > " + capacity + "U || sp - pops + pushes > " + capacity + "U) goto invalid_vm; "
            + "sp -= pops; if (!" + dispatch + "(env, &declaring, &member_cache, stack + sp, operand)) { " + failureReturn + " } "
            + track("operand", trackResult) + "sp += pushes; break; }";
    }

    String registerDispatch(int capacity, String failureReturn, String trackResult) {
        return "{ unsigned binding = immediate; if (binding >= " + sites.size() + "U || destination >= " + capacity
            + "U || " + dispatch + "_effect[binding][0] > " + capacity + "U - destination || " + dispatch
            + "_effect[binding][1] > " + capacity + "U - destination) goto invalid_vm; "
            + "if (!" + dispatch + "(env, &declaring, &member_cache, registers + destination, binding)) { " + failureReturn + " } "
            + track("binding", trackResult) + "break; }";
    }

    private String track(String operand, String trackResult) {
        return trackResult.isEmpty() ? "" : "if (" + dispatch + "_effect[" + operand + "][2]) { " + trackResult + " } ";
    }
}
