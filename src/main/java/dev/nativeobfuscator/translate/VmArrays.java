package dev.nativeobfuscator.translate;

import java.util.ArrayList;
import java.util.List;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.BasicVerifier;
import org.objectweb.asm.tree.analysis.Frame;

import static org.objectweb.asm.Opcodes.*;
import static org.objectweb.asm.tree.analysis.BasicInterpreter.NULL_TYPE;

/** Implements array bytecode in the VM and manages its owned local JNI references. */
final class VmArrays {
    private static final Type OBJECT = Type.getObjectType("java/lang/Object");
    private static final int STACK_SLOT = 0x8000;

    record Site(int opcode, Type element) {
        boolean store() { return opcode >= IASTORE && opcode <= SASTORE; }
        int pops() { return opcode == ARRAYLENGTH || opcode == NEWARRAY ? 1 : store() ? 3 : 2; }
        int pushes() { return store() ? 0 : 1; }
        boolean producesReference() { return opcode == AALOAD || opcode == NEWARRAY; }
    }

    static final class Verifier extends BasicVerifier {
        private final ClassNode owner;
        private final ReferenceHierarchy hierarchy;

        Verifier(ClassNode owner, ReferenceHierarchy hierarchy) {
            super(ASM9);
            this.owner = owner;
            this.hierarchy = hierarchy;
        }

        @Override public BasicValue newValue(Type type) {
            return reference(type) ? new BasicValue(type) : super.newValue(type);
        }

        @Override protected boolean isArrayValue(BasicValue value) {
            Type type = value.getType();
            return type != null && (type.getSort() == Type.ARRAY || NULL_TYPE.equals(type));
        }

        @Override protected BasicValue getElementValue(BasicValue value) throws AnalyzerException {
            Type type = value.getType();
            if (NULL_TYPE.equals(type)) return value;
            if (type != null && type.getSort() == Type.ARRAY) return newValue(component(type));
            throw new AnalyzerException(null, "VM array operation requires an array descriptor");
        }

        @Override protected boolean isSubTypeOf(BasicValue value, BasicValue expected) {
            if (value.isReference() && expected.isReference()) return assignable(value.getType(), expected.getType());
            return super.isSubTypeOf(value, expected);
        }

        @Override public BasicValue merge(BasicValue left, BasicValue right) {
            if (left.isReference() && right.isReference()) return newValue(merge(left.getType(), right.getType()));
            return super.merge(left, right);
        }

        private boolean assignable(Type actual, Type expected) {
            if (MethodCompiler.referenceSubtype(actual, expected) || hierarchy.proves(actual, expected)) return true;
            if (actual.getSort() == Type.ARRAY && expected.getSort() == Type.ARRAY) {
                Type a = component(actual), b = component(expected);
                return reference(a) && reference(b) && assignable(a, b);
            }
            if (actual.getSort() != Type.OBJECT || !actual.getInternalName().equals(owner.name)
                || expected.getSort() != Type.OBJECT) return false;
            if (owner.superName != null && hierarchy.proves(Type.getObjectType(owner.superName), expected)) return true;
            return owner.interfaces.stream().anyMatch(name -> hierarchy.proves(Type.getObjectType(name), expected));
        }

        private Type merge(Type left, Type right) {
            if (assignable(left, right)) return right;
            if (assignable(right, left)) return left;
            if (left.getSort() == Type.ARRAY && right.getSort() == Type.ARRAY) {
                Type a = component(left), b = component(right);
                if (reference(a) && reference(b)) return Type.getType("[" + merge(a, b).getDescriptor());
            }
            if (left.getSort() == Type.OBJECT && right.getSort() == Type.OBJECT)
                return Type.getObjectType(hierarchy.commonSuperclass(left.getInternalName(), right.getInternalName()));
            return OBJECT;
        }
    }

    private final String dispatch;
    private final List<Site> sites = new ArrayList<>();
    private final List<List<Integer>> rootSets = new ArrayList<>();
    private int producers;
    private int maxRoots;

    VmArrays(String symbol) {
        dispatch = symbol + "_vm_array";
    }

    static boolean reference(Type type) {
        return type != null && (type.getSort() == Type.OBJECT || type.getSort() == Type.ARRAY);
    }

    private static Type component(Type array) {
        return Type.getType(array.getDescriptor().substring(1));
    }

    int index(AbstractInsnNode instruction, Frame<BasicValue> frame) throws MethodCompiler.Unsupported {
        int opcode = instruction.getOpcode();
        var untyped = new Site(opcode, null);
        if (opcode == NEWARRAY) return add(new Site(opcode, primitiveAllocation(instruction)));
        if (frame.getStackSize() < untyped.pops())
            throw new MethodCompiler.Unsupported("numeric VM array access has too few operands");
        Type array = frame.getStack(frame.getStackSize() - untyped.pops()).getType();
        if (NULL_TYPE.equals(array)) return add(untyped);
        if (array == null || array.getSort() != Type.ARRAY)
            throw new MethodCompiler.Unsupported("numeric VM array access requires an exact array type");
        if (opcode == ARRAYLENGTH) return add(untyped);
        Type element = component(array);
        int expected = switch (element.getSort()) {
            case Type.BOOLEAN, Type.BYTE -> BALOAD;
            case Type.CHAR -> CALOAD;
            case Type.SHORT -> SALOAD;
            case Type.INT -> IALOAD;
            case Type.LONG -> LALOAD;
            case Type.FLOAT -> FALOAD;
            case Type.DOUBLE -> DALOAD;
            case Type.ARRAY, Type.OBJECT -> AALOAD;
            default -> throw new AssertionError(element);
        };
        if (opcode != expected + (untyped.store() ? IASTORE - IALOAD : 0))
            throw new MethodCompiler.Unsupported("numeric VM array opcode disagrees with element descriptor " + array);
        return add(new Site(opcode, reference(element) ? OBJECT : element));
    }

    private static Type primitiveAllocation(AbstractInsnNode instruction) throws MethodCompiler.Unsupported {
        if (!(instruction instanceof IntInsnNode allocation))
            throw new MethodCompiler.Unsupported("numeric VM requires a primitive array allocation tag");
        return switch (allocation.operand) {
            case T_BOOLEAN -> Type.BOOLEAN_TYPE;
            case T_BYTE -> Type.BYTE_TYPE;
            case T_CHAR -> Type.CHAR_TYPE;
            case T_SHORT -> Type.SHORT_TYPE;
            case T_INT -> Type.INT_TYPE;
            case T_LONG -> Type.LONG_TYPE;
            case T_FLOAT -> Type.FLOAT_TYPE;
            case T_DOUBLE -> Type.DOUBLE_TYPE;
            default -> throw new MethodCompiler.Unsupported("invalid numeric VM primitive array allocation tag");
        };
    }

    private int add(Site site) {
        if (site.producesReference()) producer();
        int index = sites.indexOf(site);
        if (index >= 0) return index;
        sites.add(site);
        return sites.size() - 1;
    }

    boolean present() { return !sites.isEmpty(); }
    Site site(int index) { return sites.get(index); }
    void producer() { producers++; }
    void throwableSites(int count) { producers += count; }
    boolean producesReferences() { return producers > 0; }
    boolean tracking() { return !rootSets.isEmpty(); }

    int roots(Frame<BasicValue> frame) {
        var roots = new ArrayList<Integer>();
        for (int i = 0; i < frame.getLocals(); i++)
            if (frame.getLocal(i).isReference()) roots.add(i);
        for (int i = 0; i < frame.getStackSize(); i++)
            if (frame.getStack(i).isReference()) roots.add(STACK_SLOT + i);
        maxRoots = Math.max(maxRoots, roots.size());
        int index = rootSets.indexOf(roots);
        if (index >= 0) return index;
        rootSets.add(List.copyOf(roots));
        return rootSets.size() - 1;
    }

    String source(boolean frameResults) {
        var code = new StringBuilder();
        if (tracking()) emitOwnership(code);
        if (!present()) return code.toString();
        code.append("static const volatile unsigned char ").append(dispatch).append("_effect[][3] = {\n");
        for (var site : sites) code.append("    {").append(site.pops()).append(", ").append(site.pushes())
            .append(", ").append(site.producesReference() ? 1 : 0).append("},\n");
        code.append("};\n\nstatic jboolean ").append(dispatch).append("(JNIEnv *env, uint64_t *cells, unsigned binding) {\n")
            .append("    switch (binding) {\n");
        for (int i = 0; i < sites.size(); i++) {
            Site site = sites.get(i);
            if (site.opcode() != NEWARRAY) continue;
            code.append("    case ").append(i).append(": {\n");
            emitAllocation(code, site.element(), frameResults);
            code.append("    }\n");
        }
        code.append("    default: break;\n    }\n")
            .append("""
                    jarray array = (jarray)(uintptr_t)cells[0];
                    if (array == NULL) { null_error(env); return JNI_FALSE; }
                    jsize length = (*env)->GetArrayLength(env, array);
                    if ((*env)->ExceptionCheck(env)) return JNI_FALSE;
                """);
        int lengthBinding = sites.indexOf(new Site(ARRAYLENGTH, null));
        if (lengthBinding >= 0)
            code.append("    if (binding == ").append(lengthBinding).append("U) { cells[0] = (uint32_t)length; return JNI_TRUE; }\n");
        if (sites.stream().noneMatch(site -> site.pops() > 1))
            return code.append("    return JNI_FALSE;\n}\n\n").toString();

        code.append("""
                    jint index = bits_i((uint32_t)cells[1]);
                    if (index < 0 || index >= length) { bounds_error(env, index, length); return JNI_FALSE; }
                    switch (binding) {
                """);
        for (int i = 0; i < sites.size(); i++) {
            var site = sites.get(i);
            if (site.element() == null || site.opcode() == NEWARRAY) continue;
            code.append("    case ").append(i).append(": {\n");
            emitAccess(code, site, frameResults);
            code.append("    }\n");
        }
        return code.append("    default: return JNI_FALSE;\n    }\n}\n\n").toString();
    }

    private static void emitAllocation(StringBuilder code, Type element, boolean frameResult) {
        code.append("""
                    jint count = bits_i((uint32_t)cells[0]);
                    if (count < 0) {
                        char message[32];
                        snprintf(message, sizeof message, "%d", (int)count);
                        jclass error = (*env)->FindClass(env, "java/lang/NegativeArraySizeException");
                        if (error != NULL) {
                            (*env)->ThrowNew(env, error, message);
                            (*env)->DeleteLocalRef(env, error);
                        }
                        return JNI_FALSE;
                    }
                """);
        emitReferenceResult(code, "(*env)->New" + MethodCompiler.suffix(element) + "Array(env, count)", frameResult);
    }

    private static void emitAccess(StringBuilder code, Site site, boolean frameResult) {
        Type element = site.element();
        if (reference(element)) {
            if (site.store()) {
                code.append("        (*env)->SetObjectArrayElement(env, (jobjectArray)array, index, (jobject)(uintptr_t)cells[2]);\n")
                    .append("        return !(*env)->ExceptionCheck(env);\n");
            } else {
                emitReferenceResult(code, "(*env)->GetObjectArrayElement(env, (jobjectArray)array, index)", frameResult);
            }
            return;
        }
        String jni = MethodCompiler.jni(element);
        String suffix = MethodCompiler.suffix(element);
        String arguments = "(env, (" + jni + "Array)array, index, 1, &element);\n";
        code.append("        ").append(jni).append(" element");
        if (site.store()) {
            String value = switch (element.getSort()) {
                case Type.LONG -> "bits_j(cells[2])";
                case Type.FLOAT -> "bits_f((uint32_t)cells[2])";
                case Type.DOUBLE -> "bits_d(cells[2])";
                default -> MethodCompiler.narrowed(element, "bits_i((uint32_t)cells[2])");
            };
            code.append(" = ").append(value).append(";\n        (*env)->Set").append(suffix).append("ArrayRegion")
                .append(arguments).append("        return !(*env)->ExceptionCheck(env);\n");
        } else {
            String encoding = switch (element.getSort()) {
                case Type.LONG -> "(uint64_t)element";
                case Type.FLOAT -> "raw_f_bits(element)";
                case Type.DOUBLE -> "raw_d_bits(element)";
                default -> "(uint32_t)element";
            };
            code.append(";\n        (*env)->Get").append(suffix).append("ArrayRegion").append(arguments)
                .append("        if ((*env)->ExceptionCheck(env)) return JNI_FALSE;\n        cells[0] = ")
                .append(encoding).append(";\n        return JNI_TRUE;\n");
        }
    }

    private static void emitReferenceResult(StringBuilder code, String call, boolean frameResult) {
        if (frameResult) code.append("        if ((*env)->PushLocalFrame(env, 1) < 0) return JNI_FALSE;\n");
        code.append("        jobject result = ").append(call).append(";\n");
        if (frameResult) {
            code.append("""
                        if ((*env)->ExceptionCheck(env)) {
                            (void)(*env)->PopLocalFrame(env, NULL);
                            return JNI_FALSE;
                        }
                        result = (*env)->PopLocalFrame(env, result);
                    """);
        }
        code.append("        if ((*env)->ExceptionCheck(env)) return JNI_FALSE;\n")
            .append("        cells[0] = (uint64_t)(uintptr_t)result;\n        return JNI_TRUE;\n");
    }

    String stackDispatch(int capacity, String failureReturn) {
        return "{ if (operand >= " + sites.size() + "U) goto invalid_vm; "
            + "unsigned pops = " + dispatch + "_effect[operand][0], pushes = " + dispatch + "_effect[operand][1]; "
            + "if (sp < pops || sp > " + capacity + "U || sp - pops + pushes > " + capacity + "U) goto invalid_vm; "
            + "sp -= pops; if (!" + dispatch + "(env, stack + sp, operand)) { " + failureReturn + " } "
            + guardRemember("operand", "stack[sp]")
            + "sp += pushes; break; }";
    }

    String registerDispatch(int capacity, String failureReturn) {
        return "{ unsigned binding = instruction[1]; if (binding >= " + sites.size() + "U || destination >= " + capacity
            + "U || " + dispatch + "_effect[binding][0] > " + capacity + "U - destination || " + dispatch
            + "_effect[binding][1] > " + capacity + "U - destination) goto invalid_vm; "
            + "if (!" + dispatch + "(env, registers + destination, binding)) { " + failureReturn + " } "
            + guardRemember("binding", "registers[destination]") + "break; }";
    }

    private String guardRemember(String binding, String cell) {
        if (!tracking()) return "";
        return "if (" + dispatch + "_effect[" + binding + "][2]) { " + trackResult(cell) + " } ";
    }

    String trackResult(String cell) {
        if (!tracking()) return "";
        return "if (!" + dispatch + "_remember((jobject)(uintptr_t)" + cell
            + ", vm_owned, &vm_owned_count, vm_borrowed, sizeof vm_borrowed / sizeof vm_borrowed[0])) goto invalid_vm;";
    }

    String setup(List<Type> arguments, String failureReturn) {
        if (producers == 0) return "";
        // Between backward targets each producer executes at most once. Every retained handle
        // at the previous cleanup has a reference slot in the verifier frame at that target.
        var code = new StringBuilder("    if ((*env)->EnsureLocalCapacity(env, ").append(maxRoots + producers + 2)
            .append(") < 0) { ").append(failureReturn).append(" }\n");
        if (!tracking()) return code.toString();
        code.append("    jobject vm_owned[").append(maxRoots + producers)
            .append("], vm_borrowed[] = {(jobject)self");
        for (int i = 0; i < arguments.size(); i++)
            if (reference(arguments.get(i))) code.append(", (jobject)a").append(i);
        return code.append("};\n    unsigned vm_owned_count = 0;\n").toString();
    }

    String reclaim(String locals, String stack, String binding, boolean cachePresent) {
        return "{ if (" + binding + " >= " + rootSets.size() + "U) goto invalid_vm; " + dispatch
            + "_reclaim(env, vm_owned, &vm_owned_count, " + locals + ", " + stack + ", " + binding
            + ", " + (cachePresent ? "declaring" : "NULL") + "); break; }";
    }

    private void emitOwnership(StringBuilder code) {
        code.append("""
                static jboolean %1$s_remember(jobject ref, jobject *owned, unsigned *count,
                        const jobject *borrowed, size_t borrowed_count) {
                    if (ref == NULL) return JNI_TRUE;
                    for (size_t i = 0; i < borrowed_count; i++)
                        if (borrowed[i] == ref) return JNI_TRUE;
                    for (unsigned i = 0; i < *count; i++)
                        if (owned[i] == ref) return JNI_TRUE;
                    if (*count >= %2$dU) return JNI_FALSE;
                    owned[(*count)++] = ref;
                    return JNI_TRUE;
                }

                static void %1$s_reclaim(JNIEnv *env, jobject *owned, unsigned *count,
                        const uint64_t *locals, const uint64_t *stack, unsigned binding, jclass declaring) {
                    static const uint16_t root_spans[][2] = {
                """.formatted(dispatch, maxRoots + producers));
        int offset = 0;
        for (var roots : rootSets) {
            code.append("        {").append(offset).append(", ").append(roots.size()).append("},\n");
            offset += roots.size();
        }
        code.append("    };\n    static const uint16_t root_slots[] = {\n        0,\n");
        for (var roots : rootSets) {
            if (roots.isEmpty()) continue;
            code.append("        ");
            for (int slot : roots) code.append(slot).append(", ");
            code.append('\n');
        }
        code.append("""
                };
                    const uint16_t *slots = root_slots + 1 + root_spans[binding][0];
                    unsigned size = root_spans[binding][1], kept = 0;
                    for (unsigned i = 0; i < *count; i++) {
                        jobject ref = owned[i];
                        if (ref == declaring) continue;
                        unsigned j = 0;
                        for (; j < size; j++) {
                            uint16_t slot = slots[j];
                            uint64_t cell = slot >= 0x8000U ? stack[slot - 0x8000U] : locals[slot];
                            if ((jobject)(uintptr_t)cell == ref) break;
                        }
                        if (j < size) owned[kept++] = ref;
                        else (*env)->DeleteLocalRef(env, ref);
                    }
                    *count = kept;
                }

                """);
    }
}
