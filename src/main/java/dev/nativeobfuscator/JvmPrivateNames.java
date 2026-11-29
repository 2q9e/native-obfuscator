package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.SplittableRandom;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassTooLargeException;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.Handle;
import org.objectweb.asm.MethodTooLargeException;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.SimpleRemapper;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import static org.objectweb.asm.Opcodes.*;

final class JvmPrivateNames {
    private static final byte[] DOMAIN = "dev.nativeobfuscator.private-name.v1\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] FIELD_DOMAIN = "dev.nativeobfuscator.private-field.v1\0".getBytes(StandardCharsets.US_ASCII);
    private static final Set<String> RESERVED = Set.of("readObject", "writeObject", "readObjectNoData", "readResolve",
        "writeReplace", "readExternal", "writeExternal", "finalize");
    private static final Set<String> FIELD_RESERVED = Set.of("serialVersionUID", "serialPersistentFields");
    private static final Set<String> CLASS_MEMBER_LOOKUPS = Set.of("getMethod", "getDeclaredMethod", "getMethods",
        "getDeclaredMethods", "getField", "getDeclaredField", "getFields", "getDeclaredFields");
    private static final int CONSTANT_STRING = 8;
    private static final int CONSTANT_FIELD_REF = 9;
    private static final int CONSTANT_METHOD_REF = 10;
    private static final int CONSTANT_INTERFACE_METHOD_REF = 11;
    private static final int CONSTANT_NAME_AND_TYPE = 12;
    private static final int SERIALIZABLE_LAMBDA = 1;

    private JvmPrivateNames() {}

    static byte[] apply(String entry, byte[] input, long seed) throws IOException {
        return rename(entry, input, seed, false);
    }

    static byte[] applyFields(String entry, byte[] input, long seed) throws IOException {
        return rename(entry, input, seed, true);
    }

    private static byte[] rename(String entry, byte[] input, long seed, boolean fields) throws IOException {
        try {
            var reader = new ClassReader(input);
            var node = new ClassNode();
            reader.accept(node, 0);
            if (!entry.equals(node.name + ".class") || !eligible(node)) return input;

            var occupied = new HashSet<String>();
            var random = random(entry, seed, fields ? FIELD_DOMAIN : DOMAIN);
            var mappings = new HashMap<String, String>();
            if (fields) {
                var overloaded = new HashSet<String>();
                for (var field : node.fields) if (!occupied.add(field.name)) overloaded.add(field.name);
                var retained = retainedNames(reader, node, occupied, true);
                for (var field : node.fields) {
                    if (eligible(field) && !retained.contains(field.name) && !overloaded.contains(field.name))
                        mappings.put(node.name + "." + field.name, alias("f", occupied, random));
                }
            } else {
                for (var method : node.methods) occupied.add(method.name);
                var retained = retainedNames(reader, node, occupied, false);
                for (var method : node.methods) {
                    if (eligible(method) && !retained.contains(method.name))
                        mappings.put(node.name + "." + method.name + method.desc, alias("m", occupied, random));
                }
            }
            if (mappings.isEmpty()) return input;
            var writer = new ClassWriter(0);
            node.accept(new ClassRemapper(writer, new SimpleRemapper(ASM9, mappings)));
            return writer.toByteArray();
        } catch (ClassTooLargeException | MethodTooLargeException limit) {
            return input;
        } catch (RuntimeException invalid) {
            throw new IOException("Cannot rename private JVM " + (fields ? "fields" : "methods") + " in " + entry, invalid);
        }
    }

    private static String alias(String prefix, Set<String> occupied, SplittableRandom random) {
        String alias;
        do {
            alias = prefix + HexFormat.of().toHexDigits(random.nextLong());
        } while (!occupied.add(alias));
        return alias;
    }

    private static SplittableRandom random(String entry, long seed, byte[] domain) {
        var digest = Archive.sha256();
        digest.update(domain);
        digest.update(ByteBuffer.allocate(Long.BYTES).putLong(seed).array());
        byte[] classKey = digest.digest(entry.getBytes(StandardCharsets.UTF_8));
        return new SplittableRandom(ByteBuffer.wrap(classKey).getLong());
    }

    private static boolean eligible(ClassNode node) {
        return (node.access & (ACC_MODULE | ACC_ANNOTATION | ACC_INTERFACE | ACC_RECORD | ACC_ENUM | ACC_SYNTHETIC)) == 0
            && "java/lang/Object".equals(node.superName) && node.interfaces.isEmpty()
            && node.outerClass == null && node.nestHostClass == null
            && (node.nestMembers == null || node.nestMembers.isEmpty())
            && node.innerClasses.stream().noneMatch(inner -> node.name.equals(inner.name) || node.name.equals(inner.outerName))
            && node.visibleAnnotations == null && node.invisibleAnnotations == null
            && node.attrs == null && node.fields.stream().noneMatch(field -> field.attrs != null)
            && node.methods.stream().noneMatch(method -> method.attrs != null || (method.access & ACC_NATIVE) != 0
                || method.name.equals("$deserializeLambda$") || discoversMethods(method));
    }

    private static boolean eligible(MethodNode method) {
        return (method.access & (ACC_PRIVATE | ACC_NATIVE | ACC_SYNTHETIC | ACC_BRIDGE | ACC_ABSTRACT)) == ACC_PRIVATE
            && !method.name.startsWith("<") && !RESERVED.contains(method.name)
            && method.visibleAnnotations == null && method.invisibleAnnotations == null
            && method.visibleTypeAnnotations == null && method.invisibleTypeAnnotations == null
            && method.visibleParameterAnnotations == null && method.invisibleParameterAnnotations == null;
    }

    private static boolean eligible(FieldNode field) {
        return (field.access & (ACC_PRIVATE | ACC_STATIC | ACC_SYNTHETIC)) == (ACC_PRIVATE | ACC_STATIC)
            && !FIELD_RESERVED.contains(field.name)
            && field.visibleAnnotations == null && field.invisibleAnnotations == null
            && field.visibleTypeAnnotations == null && field.invisibleTypeAnnotations == null;
    }

    private static boolean discoversMethods(MethodNode method) {
        for (var instruction : method.instructions) {
            if (instruction instanceof MethodInsnNode call && reflective(call.owner, call.name)) return true;
            if (instruction instanceof InvokeDynamicInsnNode indy) {
                if (!supportedBootstrap(indy)) return true;
                for (Object argument : indy.bsmArgs) if (sensitiveConstant(argument)) return true;
            }
            if (instruction instanceof LdcInsnNode ldc && sensitiveConstant(ldc.cst)) return true;
        }
        return false;
    }

    private static boolean supportedBootstrap(InvokeDynamicInsnNode indy) {
        String owner = indy.bsm.getOwner();
        String name = indy.bsm.getName();
        if (owner.equals("java/lang/invoke/StringConcatFactory"))
            return name.equals("makeConcat") || name.equals("makeConcatWithConstants");
        if (!owner.equals("java/lang/invoke/LambdaMetafactory")) return false;
        return name.equals("metafactory") || name.equals("altMetafactory") && indy.bsmArgs.length >= 4
            && indy.bsmArgs[3] instanceof Integer flags && (flags & SERIALIZABLE_LAMBDA) == 0;
    }

    private static boolean sensitiveConstant(Object value) {
        return value instanceof ConstantDynamic || value instanceof Handle handle && reflective(handle.getOwner(), handle.getName());
    }

    private static boolean reflective(String owner, String name) {
        return owner.startsWith("java/lang/reflect/") || owner.equals("java/lang/invoke/MethodHandles$Lookup")
            || owner.equals("java/lang/invoke/MethodHandles") && (name.equals("lookup") || name.equals("privateLookupIn"))
            || owner.equals("java/lang/Class") && CLASS_MEMBER_LOOKUPS.contains(name);
    }

    private static Set<String> retainedNames(ClassReader reader, ClassNode node, Set<String> occupied, boolean fields) {
        var result = new HashSet<String>();
        char[] buffer = new char[reader.getMaxStringLength()];
        for (int index = 1; index < reader.getItemCount(); index++) {
            int entry = reader.getItem(index);
            if (entry == 0) continue;
            switch (reader.readByte(entry - 1)) {
                case CONSTANT_STRING -> literal(result, (String) reader.readConst(index, buffer));
                case CONSTANT_NAME_AND_TYPE -> occupied.add(reader.readUTF8(entry, buffer));
                case CONSTANT_FIELD_REF, CONSTANT_METHOD_REF, CONSTANT_INTERFACE_METHOD_REF -> {
                    if (fields != (reader.readByte(entry - 1) == CONSTANT_FIELD_REF)) continue;
                    // Without hierarchy analysis, a reference through another owner could resolve here.
                    if (!node.name.equals(reader.readClass(entry, buffer))) {
                        int member = reader.getItem(reader.readUnsignedShort(entry + 2));
                        result.add(reader.readUTF8(member, buffer));
                    }
                }
                default -> { }
            }
        }
        for (var field : node.fields) {
            literals(result, field.visibleAnnotations);
            literals(result, field.invisibleAnnotations);
            literals(result, field.visibleTypeAnnotations);
            literals(result, field.invisibleTypeAnnotations);
        }
        for (var method : node.methods) {
            literals(result, method.visibleAnnotations);
            literals(result, method.invisibleAnnotations);
            literals(result, method.visibleTypeAnnotations);
            literals(result, method.invisibleTypeAnnotations);
            if (method.visibleParameterAnnotations != null)
                for (var annotations : method.visibleParameterAnnotations) literals(result, annotations);
            if (method.invisibleParameterAnnotations != null)
                for (var annotations : method.invisibleParameterAnnotations) literals(result, annotations);
        }
        return result;
    }

    private static void literals(Set<String> output, List<? extends AnnotationNode> annotations) {
        if (annotations != null) for (var annotation : annotations) annotationValues(output, annotation.values);
    }

    private static void annotationValues(Set<String> output, List<?> values) {
        if (values == null) return;
        for (Object value : values) {
            if (value instanceof String text) literal(output, text);
            else if (value instanceof AnnotationNode nested) annotationValues(output, nested.values);
            else if (value instanceof List<?> items) annotationValues(output, items);
        }
    }

    private static void literal(Set<String> output, String text) {
        output.add(text);
        int descriptor = text.indexOf('(');
        if (descriptor >= 0) text = text.substring(0, descriptor);
        int delimiter = Math.max(text.lastIndexOf('.'), Math.max(text.lastIndexOf(':'), text.lastIndexOf(';')));
        output.add(text.substring(delimiter + 1));
    }
}
