package dev.nativeobfuscator;

import java.io.DataOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.MethodNode;

import static org.objectweb.asm.Opcodes.*;

/** Computes the default stream UID from an original, known-serializable classfile. */
final class SerialUid {
    private static final int CLASS_FLAGS = ACC_PUBLIC | ACC_FINAL | ACC_INTERFACE | ACC_ABSTRACT;
    private static final int FIELD_FLAGS = ACC_PUBLIC | ACC_PRIVATE | ACC_PROTECTED | ACC_STATIC | ACC_FINAL
        | ACC_VOLATILE | ACC_TRANSIENT;
    private static final int METHOD_FLAGS = ACC_PUBLIC | ACC_PRIVATE | ACC_PROTECTED | ACC_STATIC | ACC_FINAL
        | ACC_SYNCHRONIZED | ACC_NATIVE | ACC_ABSTRACT | ACC_STRICT;

    private SerialUid() {}

    static Long defaultValue(ClassNode node) {
        if ((node.access & (ACC_ENUM | ACC_RECORD | ACC_MODULE)) != 0 || node.name.startsWith("[")) return null;
        Integer classAccess = reflectedClassAccess(node);
        if (classAccess == null) return null;

        var fields = new ArrayList<FieldNode>();
        var fieldNames = new HashSet<String>();
        for (FieldNode field : node.fields) {
            if (field.name.equals("serialVersionUID")) return null;
            if ((field.access & ACC_PRIVATE) != 0 && (field.access & (ACC_STATIC | ACC_TRANSIENT)) != 0) continue;
            // The stream orders fields by name only. Duplicate names leave the relative
            // order dependent on the VM's reflection order, so leave those classes alone.
            if (!fieldNames.add(field.name)) return null;
            fields.add(field);
        }
        fields.sort(Comparator.comparing(field -> field.name));

        var constructors = new ArrayList<MethodNode>();
        var methods = new ArrayList<MethodNode>();
        boolean initializer = false;
        boolean declaresMethods = false;
        for (MethodNode method : node.methods) {
            if (method.name.equals("<clinit>")) {
                if (initializer || !method.desc.equals("()V")) return null;
                initializer = true;
            } else if (method.name.equals("<init>")) {
                if ((method.access & ACC_PRIVATE) == 0) constructors.add(method);
            } else {
                declaresMethods = true;
                if ((method.access & ACC_PRIVATE) == 0) methods.add(method);
            }
        }
        constructors.sort(Comparator.comparing(method -> method.desc));
        methods.sort(Comparator.comparing((MethodNode method) -> method.name).thenComparing(method -> method.desc));

        int modifiers = classAccess & CLASS_FLAGS;
        // The UID algorithm retains the historical javac convention for empty interfaces.
        if ((modifiers & ACC_INTERFACE) != 0)
            modifiers = declaresMethods ? modifiers | ACC_ABSTRACT : modifiers & ~ACC_ABSTRACT;

        try {
            var digest = MessageDigest.getInstance("SHA-1");
            try (var output = new DataOutputStream(new DigestOutputStream(OutputStream.nullOutputStream(), digest))) {
                output.writeUTF(binaryName(node.name));
                output.writeInt(modifiers);
                for (String type : node.interfaces.stream().map(SerialUid::binaryName).sorted().toList()) output.writeUTF(type);
                for (FieldNode field : fields) writeMember(output, field.name, field.access & FIELD_FLAGS, field.desc);
                if (initializer) writeMember(output, "<clinit>", ACC_STATIC, "()V");
                for (MethodNode constructor : constructors) writeMethod(output, constructor);
                for (MethodNode method : methods) writeMethod(output, method);
            }
            byte[] bytes = digest.digest();
            long uid = 0;
            for (int i = 0; i < Long.BYTES; i++) uid |= (bytes[i] & 0xffL) << (Byte.SIZE * i);
            return uid;
        } catch (IOException | NoSuchAlgorithmException unavailable) {
            return null;
        }
    }

    private static Integer reflectedClassAccess(ClassNode node) {
        Integer self = null;
        for (var entry : node.innerClasses) {
            if (!node.name.equals(entry.name)) continue;
            if (self != null) return null;
            self = entry.access;
        }
        return self == null ? node.access : self;
    }

    private static String binaryName(String internalName) {
        return internalName.replace('/', '.');
    }

    private static void writeMethod(DataOutputStream output, MethodNode method) throws IOException {
        writeMember(output, method.name, method.access & METHOD_FLAGS, binaryName(method.desc));
    }

    private static void writeMember(DataOutputStream output, String name, int modifiers, String descriptor)
            throws IOException {
        output.writeUTF(name);
        output.writeInt(modifiers);
        output.writeUTF(descriptor);
    }
}
