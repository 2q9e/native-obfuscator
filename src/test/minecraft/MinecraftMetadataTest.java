package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

public final class MinecraftMetadataTest {
    public static void main(String[] args) throws IOException {
        quiltMetadata();
        forgeManifest();
        overlappingRegistrations();
        forgeAnnotations();
        modernForgeToml();
        mixinTargets();
        mixinRefmap();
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

    private static void overlappingRegistrations() throws IOException {
        var jar = new LinkedHashMap<String, byte[]>();
        put(jar, "fabric.mod.json", """
            {"languageAdapters":{"example":"demo.Adapter"},
             "entrypoints":{"main":["demo.Core","demo.Transformer"]}}
            """);
        put(jar, "quilt.mod.json", """
            {"quilt_loader":{"entrypoints":{"init":["demo.Adapter","demo.Entry"]}}}
            """);
        put(jar, "META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nFMLCorePlugin: demo.Core\r\n\r\n");
        put(jar, "META-INF/accesstransformer.cfg", "public demo.Transformer *\n");
        var detected = FabricExclusions.from(jar);
        for (boolean keep : new boolean[] {false, true}) {
            var effective = FabricExclusions.effectiveNativeKeeps(detected, keep);
            require(effective, "demo/Core", "Forge manifest FMLCorePlugin");
            require(effective, "demo/Transformer", "Forge access transformer target");
            require(effective, "demo/Adapter", "Fabric language adapter");
            if (effective.containsKey("demo/Entry") != keep) throw new AssertionError("entrypoint policy");
        }
        require(FabricExclusions.forClassMapping(jar), "demo/Entry", "Quilt entrypoint");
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

    private static void mixinTargets() throws IOException {
        var jar = new LinkedHashMap<String, byte[]>();
        put(jar, "fabric.mod.json", "{}");
        var writer = new ClassWriter(0);
        writer.visit(Opcodes.V21, Opcodes.ACC_PUBLIC, "example/Mixed", null, "java/lang/Object", null);
        var mixin = writer.visitAnnotation("Lorg/spongepowered/asm/mixin/Mixin;", false);
        var classes = mixin.visitArray("value");
        classes.visit(null, Type.getObjectType("example/TypedTarget"));
        classes.visitEnd();
        var strings = mixin.visitArray("targets");
        strings.visit(null, "example.StringTarget");
        strings.visitEnd();
        mixin.visitEnd();
        var method = writer.visitMethod(Opcodes.ACC_NATIVE, "hook", "()V", null, null);
        var inject = method.visitAnnotation("Lorg/spongepowered/asm/mixin/injection/Inject;", true);
        var selectors = inject.visitArray("method");
        selectors.visit(null, "tick(Lexample/Parameter;)V");
        selectors.visitEnd();
        var at = inject.visitAnnotation("at", "Lorg/spongepowered/asm/mixin/injection/At;");
        at.visit("target", "Lexample/CallOwner;run()Lexample/Answer;");
        at.visitEnd();
        inject.visitEnd();
        method.visitEnd();
        writer.visitEnd();
        jar.put("example/Mixed.class", writer.toByteArray());
        var excluded = FabricExclusions.from(jar);
        require(excluded, "example/Mixed", "Mixin class");
        require(excluded, "example/TypedTarget", "Mixin target");
        require(excluded, "example/StringTarget", "Mixin target");
        if (excluded.containsKey("example/CallOwner"))
            throw new AssertionError("A method called by the target need not be excluded");
        var kept = FabricExclusions.forClassMapping(jar);
        require(kept, "example/Parameter", "Mixin selector type");
        require(kept, "example/CallOwner", "Mixin selector type");
        require(kept, "example/Answer", "Mixin selector type");
    }

    private static void mixinRefmap() throws IOException {
        var jar = new LinkedHashMap<String, byte[]>();
        put(jar, "fabric.mod.json", "{\"mixins\":[\"mod.mixins.json\"]}");
        put(jar, "mod.mixins.json", "{\"package\":\"example\",\"mixins\":[\"Example\"],\"refmap\":\"mod.refmap.json\"}");
        put(jar, "mod.refmap.json", """
            {"mappings":{"example/Example":{"foo(Lexample/Source;)V":"Lexample/Target;m()V"}},
             "data":{"named:intermediary":{"example/Optional":{"name":"alias:Lexample/Field;"}}}}
            """);
        if (FabricExclusions.from(jar).containsKey("example/Field"))
            throw new AssertionError("A refmap descriptor need not block conversion");
        var kept = FabricExclusions.forClassMapping(jar);
        require(kept, "example/Example", "Mixin class");
        require(kept, "example/Optional", "Mixin refmap class");
        require(kept, "example/Source", "Mixin refmap selector");
        require(kept, "example/Target", "Mixin refmap selector");
        require(kept, "example/Field", "Mixin refmap selector");
        jar.remove("mod.refmap.json");
        require(FabricExclusions.forClassMapping(jar), "example/Example", "Mixin class");
    }

    private static void put(Map<String, byte[]> jar, String path, String text) {
        jar.put(path, text.getBytes(StandardCharsets.UTF_8));
    }

    private static void require(Map<String, String> excluded, String owner, String reason) {
        if (!reason.equals(excluded.get(owner)))
            throw new AssertionError("Expected " + owner + " to be kept for " + reason + ", got " + excluded.get(owner));
    }
}
