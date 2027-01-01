package dev.nativeobfuscator;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.jar.Manifest;
import java.util.regex.Pattern;
import org.tomlj.Toml;
import org.tomlj.TomlInvalidTypeException;

final class FabricExclusions {
    private static final Pattern DESCRIPTOR_CLASS = Pattern.compile("L([^;]+);");

    private FabricExclusions() {}

    // Optional entrypoint registrations that the Minecraft default lowers to native (the class NAME still
    // stays, via the class map). Every other reason -- language adapters, mixin plugins, access
    // transformers, Forge roles -- remains a whole-class bytecode keep. The single source of this policy,
    // shared by Protector's method selection and JarInspection's effective-exclusion report (#4, #8).
    static final Set<String> OPTIONAL_ENTRYPOINT_REASONS = Set.of("Fabric entrypoint", "Quilt entrypoint");

    static Map<String, String> from(Map<String, byte[]> jar) throws IOException {
        return from(jar, false);
    }

    /**
     * The detected registrations that remain a whole-class JNI exclusion under the active policy.
     * With keepEntrypoints the whole map is kept; otherwise the optional Fabric/Quilt entrypoint
     * reasons are dropped, matching what Protector actually converts.
     */
    static Map<String, String> effectiveNativeKeeps(Map<String, String> detected, boolean keepEntrypoints) {
        if (keepEntrypoints) return new LinkedHashMap<>(detected);
        var effective = new LinkedHashMap<>(detected);
        effective.values().removeIf(OPTIONAL_ENTRYPOINT_REASONS::contains);
        return effective;
    }

    static Map<String, String> forClassMapping(Map<String, byte[]> jar) throws IOException {
        return from(jar, true);
    }

    private static Map<String, String> from(Map<String, byte[]> jar, boolean classMapping) throws IOException {
        var classes = new HashMap<String, String>();
        var entrypoints = new HashMap<String, String>();
        if (jar.containsKey("fabric.mod.json"))
            readMod(jar, classes, entrypoints, "fabric.mod.json", "Fabric", classMapping);
        if (jar.containsKey("quilt.mod.json"))
            readMod(jar, classes, entrypoints, "quilt.mod.json", "Quilt", classMapping);
        readManifest(jar, classes, classMapping);
        if (jar.containsKey("META-INF/accesstransformer.cfg"))
            readTransformer(jar, classes, "META-INF/accesstransformer.cfg", classMapping);
        for (String path : List.of("META-INF/mods.toml", "META-INF/neoforge.mods.toml"))
            if (jar.containsKey(path)) readTomlMetadata(jar, classes, path, classMapping);
        ForgeEntryPoints.collect(jar, classes);
        MixinTargets.collect(jar, classes, classMapping);
        // Preserve mandatory loader, adapter, manifest and mixin constraints regardless of order.
        entrypoints.forEach(classes::putIfAbsent);
        return classes;
    }

    private static void readTomlMetadata(Map<String, byte[]> jar, Map<String, String> classes, String path,
                                         boolean classMapping) throws IOException {
        byte[] data = jar.get(path);
        if (data.length > 1024 * 1024) throw new IOException("Oversized Minecraft metadata " + path);
        var mod = Toml.parse(new String(data, StandardCharsets.UTF_8));
        if (mod.hasErrors()) throw new IOException("Invalid Minecraft metadata " + path + ": " + mod.errors().getFirst());
        try {
            var mixins = mod.getArray("mixins");
            if (mixins != null) {
                for (int i = 0; i < mixins.size(); i++) {
                    String config = mixins.getTable(i).getString("config");
                    if (config == null || config.isBlank()) throw new IOException("Missing mixin config in " + path);
                    readMixin(jar, classes, config, classMapping);
                }
            }
            var transformers = mod.getArray("accessTransformers");
            if (transformers != null) {
                for (int i = 0; i < transformers.size(); i++) {
                    String file = transformers.getTable(i).getString("file");
                    if (file == null || file.isBlank()) throw new IOException("Missing access transformer file in " + path);
                    readTransformer(jar, classes, file, classMapping);
                }
            }
        } catch (TomlInvalidTypeException failure) {
            throw new IOException("Invalid Minecraft metadata " + path + ": " + failure.getMessage(), failure);
        }
    }

    private static void readManifest(Map<String, byte[]> jar, Map<String, String> classes, boolean classMapping)
            throws IOException {
        byte[] data = jar.get("META-INF/MANIFEST.MF");
        if (data == null) return;
        var attributes = new Manifest(new ByteArrayInputStream(data)).getMainAttributes();
        for (String key : List.of("FMLCorePlugin", "TweakClass")) {
            String owner = attributes.getValue(key);
            if (owner != null && !owner.isBlank())
                classes.putIfAbsent(owner.strip().replace('.', '/'), "Forge manifest " + key);
        }
        String configs = attributes.getValue("MixinConfigs");
        if (configs != null && !configs.isBlank())
            for (String path : configs.strip().split("[,\\s]+")) readMixin(jar, classes, path, classMapping);
        String access = attributes.getValue("FMLAT");
        if (access != null && !access.isBlank()) {
            for (String name : access.strip().split("[,\\s]+")) {
                String metaInf = "META-INF/" + name;
                String path = jar.containsKey(metaInf) || !jar.containsKey(name) ? metaInf : name;
                readTransformer(jar, classes, path, classMapping);
            }
        }
    }

    private static void readTransformer(Map<String, byte[]> jar, Map<String, String> classes, String path,
                                        boolean classMapping) throws IOException {
        byte[] data = jar.get(path);
        if (data == null) throw new IOException("Missing Forge access transformer " + path);
        if (data.length > 1024 * 1024) throw new IOException("Oversized Forge access transformer " + path);
        for (String line : new String(data, StandardCharsets.UTF_8).split("\\R")) {
            String[] words = line.split("#", 2)[0].strip().split("\\s+");
            if (words.length < 2) continue;
            classes.putIfAbsent(words[1].replace('.', '/'), "Forge access transformer target");
            if (classMapping && words.length >= 3) {
                int descriptorStart = words[2].indexOf('(');
                if (descriptorStart >= 0)
                    keepDescriptorClasses(classes, words[2].substring(descriptorStart), "Forge access transformer descriptor");
                else if (words.length >= 4 && words[3].startsWith("("))
                    keepDescriptorClasses(classes, words[3], "Forge access transformer descriptor");
            }
        }
    }

    private static void readMod(Map<String, byte[]> jar, Map<String, String> classes, Map<String, String> entrypoints,
                                String path, String loader, boolean classMapping) throws IOException {
        try {
            JsonObject mod = object(jar, path);
            if (loader.equals("Quilt") && mod.has("quilt_loader"))
                readJsonMetadata(jar, classes, entrypoints, mod.getAsJsonObject("quilt_loader"), loader, classMapping);
            readJsonMetadata(jar, classes, entrypoints, mod, loader, classMapping);
        } catch (RuntimeException e) {
            throw new IOException("Invalid " + loader + " metadata in " + path + ": " + e.getMessage(), e);
        }
    }

    private static void readJsonMetadata(Map<String, byte[]> jar, Map<String, String> classes,
                                         Map<String, String> entrypoints, JsonObject mod, String loader,
                                         boolean classMapping) throws IOException {
        if (mod.has("entrypoints")) {
            for (var category : mod.getAsJsonObject("entrypoints").entrySet()) {
                var entries = category.getValue();
                if (entries.isJsonArray()) {
                    for (var entry : entries.getAsJsonArray()) readEntrypoint(entry, entrypoints, loader);
                } else {
                    readEntrypoint(entries, entrypoints, loader);
                }
            }
        }
        for (String key : List.of("languageAdapters", "language_adapters")) {
            if (!mod.has(key)) continue;
            for (var adapter : mod.getAsJsonObject(key).entrySet())
                classes.put(adapter.getValue().getAsString().replace('.', '/'), loader + " language adapter");
        }
        for (String key : List.of("mixins", "mixin")) {
            if (!mod.has(key)) continue;
            var configs = mod.get(key);
            if (configs.isJsonArray()) {
                for (var config : configs.getAsJsonArray()) readMixin(jar, classes, mixinPath(config), classMapping);
            } else {
                readMixin(jar, classes, mixinPath(configs), classMapping);
            }
        }
        for (String key : List.of("accessWidener", "access_widener")) {
            if (!mod.has(key)) continue;
            var paths = mod.get(key);
            if (paths.isJsonArray()) {
                for (var path : paths.getAsJsonArray())
                    readWidener(jar, classes, path.getAsString(), loader, classMapping);
            } else {
                readWidener(jar, classes, paths.getAsString(), loader, classMapping);
            }
        }
    }

    private static void readEntrypoint(JsonElement entry, Map<String, String> classes, String loader) {
        var value = entry.isJsonObject() ? entry.getAsJsonObject().get("value") : entry;
        String owner = value.getAsString().split("::", 2)[0];
        classes.put(owner.replace('.', '/'), loader + " entrypoint");
    }

    private static String mixinPath(JsonElement config) {
        return config.isJsonObject() ? config.getAsJsonObject().get("config").getAsString() : config.getAsString();
    }

    private static void readMixin(Map<String, byte[]> jar, Map<String, String> classes, String path,
                                  boolean classMapping) throws IOException {
        JsonObject mixin = object(jar, path);
        if (mixin.has("plugin"))
            classes.put(mixin.get("plugin").getAsString().replace('.', '/'), "Mixin plugin");
        if (classMapping && mixin.has("refmap")) {
            String refmap = mixin.get("refmap").getAsString();
            if (jar.containsKey(refmap)) readRefmap(jar, classes, refmap);
        }
        String prefix = mixin.has("package") ? mixin.get("package").getAsString() + "." : "";
        for (String group : List.of("mixins", "client", "server")) {
            if (!mixin.has(group)) continue;
            for (JsonElement name : mixin.getAsJsonArray(group))
                classes.put((prefix + name.getAsString()).replace('.', '/'), "Mixin class");
        }
    }

    private static void readRefmap(Map<String, byte[]> jar, Map<String, String> classes, String path) throws IOException {
        try {
            var refmap = object(jar, path);
            if (refmap.has("mappings")) readRefmapEntries(refmap.getAsJsonObject("mappings"), classes);
            if (refmap.has("data")) {
                for (var namespace : refmap.getAsJsonObject("data").entrySet())
                    readRefmapEntries(namespace.getValue().getAsJsonObject(), classes);
            }
        } catch (RuntimeException failure) {
            throw new IOException("Invalid Mixin refmap " + path + ": " + failure.getMessage(), failure);
        }
    }

    private static void readRefmapEntries(JsonObject mappings, Map<String, String> classes) {
        for (var group : mappings.entrySet()) {
            classes.putIfAbsent(group.getKey().replace('.', '/'), "Mixin refmap class");
            for (var entry : group.getValue().getAsJsonObject().entrySet()) {
                MixinTargets.keepSelectorTypes(classes, entry.getKey(), "Mixin refmap selector");
                MixinTargets.keepSelectorTypes(classes, entry.getValue().getAsString(), "Mixin refmap selector");
            }
        }
    }

    private static void readWidener(Map<String, byte[]> jar, Map<String, String> classes, String path,
                                    String loader, boolean classMapping) throws IOException {
        byte[] data = jar.get(path);
        if (data == null) throw new IOException("Missing " + loader + " access widener " + path);
        if (data.length > 1024 * 1024) throw new IOException("Oversized " + loader + " access widener " + path);
        String text = new String(data, StandardCharsets.UTF_8);
        for (String line : text.split("\\R")) {
            String[] words = line.split("#", 2)[0].strip().split("\\s+");
            if (words.length < 3 || words[0].equals("accessWidener") || words[0].equals("classTweaker")) continue;
            classes.put(words[2], loader + " access widener target");
            if (classMapping && words.length >= 5)
                keepDescriptorClasses(classes, words[4], loader + " access widener descriptor");
        }
    }

    private static void keepDescriptorClasses(Map<String, String> classes, String descriptor, String reason) {
        var type = DESCRIPTOR_CLASS.matcher(descriptor);
        while (type.find()) classes.putIfAbsent(type.group(1), reason);
    }

    private static JsonObject object(Map<String, byte[]> jar, String name) throws IOException {
        byte[] data = jar.get(name);
        if (data == null || data.length > 1024 * 1024)
            throw new IOException("Missing or oversized Minecraft metadata " + name);
        return JsonParser.parseString(new String(data, StandardCharsets.UTF_8)).getAsJsonObject();
    }
}
