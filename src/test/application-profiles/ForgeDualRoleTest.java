package dev.nativeobfuscator;

import java.util.LinkedHashMap;
import org.objectweb.asm.ClassWriter;

import static org.objectweb.asm.Opcodes.ACC_PUBLIC;
import static org.objectweb.asm.Opcodes.V1_8;

/**
 * A class that is both a Forge entrypoint and a Fabric/Quilt entrypoint must keep its mandatory Forge
 * bytecode keep even though the Minecraft default converts Fabric/Quilt-only entrypoints (#4).
 */
public final class ForgeDualRoleTest {
    public static void main(String[] args) throws Exception {
        for (String loader : new String[] {"fabric", "quilt"}) {
            var jar = new LinkedHashMap<String, byte[]>();
            jar.put("demo/LegacyMod.class", forgeAnnotated("demo/LegacyMod"));
            jar.put("demo/PlainMod.class", plain("demo/PlainMod"));
            jar.put(loader + ".mod.json",
                ("{\"entrypoints\":{\"main\":[\"demo.LegacyMod\",\"demo.PlainMod\"]}}").getBytes("UTF-8"));

            var keeps = ApplicationProfile.MINECRAFT.nativeKeeps(jar);
            String dual = keeps.get("demo/LegacyMod");
            String fabricOnly = keeps.get("demo/PlainMod");
            check(dual != null && dual.startsWith("Forge"),
                loader + ": dual-role owner should keep its Forge reason, saw " + dual);
            check(fabricOnly != null && fabricOnly.endsWith(" entrypoint") && !fabricOnly.startsWith("Forge"),
                loader + ": single-loader owner should keep the optional entrypoint reason, saw " + fabricOnly);

            // Apply the Minecraft default's removal of optional entrypoint reasons (as Protector does).
            keeps.values().removeIf(r -> r.equals("Fabric entrypoint") || r.equals("Quilt entrypoint"));
            check(keeps.containsKey("demo/LegacyMod"), loader + ": Forge keep must survive the default removal");
            check(!keeps.containsKey("demo/PlainMod"), loader + ": single-loader entrypoint should be convertible");
        }
        System.out.println("ForgeDualRoleTest OK");
    }

    private static byte[] forgeAnnotated(String internalName) {
        ClassWriter cw = new ClassWriter(0);
        cw.visit(V1_8, ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        cw.visitAnnotation("Lnet/minecraftforge/fml/common/Mod;", true).visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] plain(String internalName) {
        ClassWriter cw = new ClassWriter(0);
        cw.visit(V1_8, ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
