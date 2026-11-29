package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;

public final class MinecraftMetadataTest {
    public static void main(String[] args) throws IOException {
        quiltMetadata();
        forgeManifest();
        forgeAnnotations();
        modernForgeToml();
    }

    private static void quiltMetadata() throws IOException {
        var jar = new LinkedHashMap<String, byte[]>();
        put(jar, "quilt.mod.json", """
            {"schema_version":1,"quilt_loader":{
                "entrypoints":{"init":{"adapter":"custom","value":"example.mod.Entry::init"},
                    "client_init":["example.mod.Client"]},
                "language_adapters":{"custom":"example.mod.Adapter"}},
                "mixin":{"config":"example.mixins.json","environment":"client"},
                "access_widener":["example.accesswidener"]}
            """);
        put(jar, "example.mixins.json", """
            {"package":"example.mixin","plugin":"example.mod.Plugin","client":["ClientMixin"]}
            """);
        put(jar, "example.accesswidener", """
            accessWidener v2 intermediary
            transitive-accessible method example/mod/Target one (Lexample/mod/Argument;)V
            """);
        var excluded = FabricExclusions.from(jar);
        require(excluded, "example/mod/Entry", "Quilt entrypoint");
        require(excluded, "example/mod/Client", "Quilt entrypoint");
        require(excluded, "example/mod/Adapter", "Quilt language adapter");
        require(excluded, "example/mod/Plugin", "Mixin plugin");
        require(excluded, "example/mixin/ClientMixin", "Mixin class");
        require(excluded, "example/mod/Target", "Quilt access widener target");
        if (excluded.containsKey("example/mod/Argument"))
            throw new AssertionError("Widener descriptor unnecessarily excludes conversion");
        require(FabricExclusions.forClassMapping(jar), "example/mod/Argument", "Quilt access widener descriptor");
    }

    private static void forgeManifest() throws IOException {
        var jar = new LinkedHashMap<String, byte[]>();
        put(jar, "META-INF/MANIFEST.MF", """
            Manifest-Version: 1.0
            FMLCorePlugin: example.CoreMod
            TweakClass: example.Tweaker
            MixinConfigs: alpha.json, beta.json
            FMLAT: example_at.cfg

            """);
        put(jar, "alpha.json", "{\"package\":\"example\",\"mixins\":[\"Alpha\"]}");
        put(jar, "beta.json", "{\"package\":\"example\",\"server\":[\"Beta\"]}");
        put(jar, "META-INF/example_at.cfg", """
            # comment
            public-f example.Owner run(Lexample/Argument;)Lexample/Result; # member
            """);
        put(jar, "META-INF/accesstransformer.cfg", "public example.Conventional *\n");
        var excluded = FabricExclusions.from(jar);
        require(excluded, "example/CoreMod", "Forge manifest FMLCorePlugin");
        require(excluded, "example/Tweaker", "Forge manifest TweakClass");
        require(excluded, "example/Alpha", "Mixin class");
        require(excluded, "example/Beta", "Mixin class");
        require(excluded, "example/Owner", "Forge access transformer target");
        require(excluded, "example/Conventional", "Forge access transformer target");
        var kept = FabricExclusions.forClassMapping(jar);
        require(kept, "example/Argument", "Forge access transformer descriptor");
        require(kept, "example/Result", "Forge access transformer descriptor");
    }

    private static void forgeAnnotations() throws IOException {
        var jar = new LinkedHashMap<String, byte[]>();
        put(jar, "mcmod.info", "[]");
        for (var example : Map.of(
            "example/Legacy", "Lcpw/mods/fml/common/Mod;",
            "example/Modern", "Lnet/minecraftforge/fml/common/Mod;",
            "example/Neo", "Lnet/neoforged/fml/common/Mod;",
            "example/Subscriber", "Lnet/neoforged/fml/common/EventBusSubscriber;"
        ).entrySet()) {
            var writer = new ClassWriter(0);
            writer.visit(Opcodes.V21, Opcodes.ACC_PUBLIC, example.getKey(), null, "java/lang/Object", null);
            writer.visitAnnotation(example.getValue(), true).visitEnd();
            writer.visitEnd();
            jar.put(example.getKey() + ".class", writer.toByteArray());
        }
        var writer = new ClassWriter(0);
        writer.visit(Opcodes.V21, Opcodes.ACC_PUBLIC, "example/Proxies", null, "java/lang/Object", null);
        var field = writer.visitField(Opcodes.ACC_STATIC, "proxy", "Ljava/lang/Object;", null, null);
        var sided = field.visitAnnotation("Lnet/minecraftforge/fml/common/SidedProxy;", true);
        sided.visit("clientSide", "example.ClientProxy");
        sided.visit("serverSide", "example.ServerProxy");
        sided.visitEnd();
        field.visitEnd();
        writer.visitEnd();
        jar.put("example/Proxies.class", writer.toByteArray());
        var excluded = FabricExclusions.from(jar);
        require(excluded, "example/Legacy", "Forge annotated entrypoint");
        require(excluded, "example/Modern", "Forge annotated entrypoint");
        require(excluded, "example/Neo", "Forge annotated entrypoint");
        require(excluded, "example/Subscriber", "Forge annotated entrypoint");
        require(excluded, "example/Proxies", "Forge sided proxy field owner");
        require(excluded, "example/ClientProxy", "Forge sided proxy");
        require(excluded, "example/ServerProxy", "Forge sided proxy");
    }

    private static void modernForgeToml() throws IOException {
        for (String path : new String[]{"META-INF/mods.toml", "META-INF/neoforge.mods.toml"}) {
            var jar = new LinkedHashMap<String, byte[]>();
            put(jar, path, """
                [[mods]]
                modId = 'test'
                description = '''
                [[mixins]]
                config = 'pretend.json'
                '''

                [[mixins]]
                config = "modern.mixins.json" # loader config
                requiredMods = ["loader-test"]

                [[accessTransformers]]
                file = 'custom.cfg'
                """);
            put(jar, "modern.mixins.json", "{\"package\":\"example\",\"mixins\":[\"Modern\"]}");
            put(jar, "custom.cfg", "public example.Target execute(Lexample/Argument;)V\n");
            var excluded = FabricExclusions.from(jar);
            require(excluded, "example/Modern", "Mixin class");
            require(excluded, "example/Target", "Forge access transformer target");
            require(FabricExclusions.forClassMapping(jar), "example/Argument", "Forge access transformer descriptor");
        }
    }

    private static void put(Map<String, byte[]> jar, String path, String text) {
        jar.put(path, text.getBytes(StandardCharsets.UTF_8));
    }

    private static void require(Map<String, String> excluded, String owner, String reason) {
        if (!reason.equals(excluded.get(owner)))
            throw new AssertionError("Expected " + owner + " to be kept for " + reason + ", got " + excluded.get(owner));
    }
}
