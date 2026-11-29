package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

public final class MinecraftMetadataTest {
    public static void main(String[] args) throws IOException {
        quiltMetadata();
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

    private static void put(Map<String, byte[]> jar, String path, String text) {
        jar.put(path, text.getBytes(StandardCharsets.UTF_8));
    }

    private static void require(Map<String, String> excluded, String owner, String reason) {
        if (!reason.equals(excluded.get(owner)))
            throw new AssertionError("Expected " + owner + " to be kept for " + reason + ", got " + excluded.get(owner));
    }
}
