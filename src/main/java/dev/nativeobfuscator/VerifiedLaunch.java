package dev.nativeobfuscator;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.jar.Attributes;
import java.util.jar.JarFile;
import java.util.jar.Manifest;
import java.util.zip.ZipFile;

/** Launches the private snapshot actually covered by the publisher's signature. */
final class VerifiedLaunch {
    private static final int MAX_MANIFEST_BYTES = 65536;
    private static final Set<String> INJECTION_ENV = Set.of("CLASSPATH", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS", "JAVA_OPTS", "NATIVE_OBFUSCATOR_OPTS", "LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH");

    private VerifiedLaunch() {}

    static int run(Path source, Path attestation, Path publicKey, String pin, List<String> arguments)
            throws IOException, InterruptedException {
        Path workspace = privateWorkspace();
        Path snapshot = workspace.resolve("application.jar");
        try {
            var verified = ArtifactAttestation.verifyAndCopy(source, attestation, publicKey, pin, snapshot);
            requireStandalone(snapshot);
            if (Files.getFileAttributeView(snapshot, PosixFileAttributeView.class) != null)
                Files.setPosixFilePermissions(snapshot, PosixFilePermissions.fromString("r--------"));
            else
                requireOwnerOnlyAcl(Files.getFileAttributeView(snapshot, AclFileAttributeView.class));
            System.err.println("Verified launch SHA-256 " + verified.sha256());
            return launch(snapshot, workspace, arguments);
        } finally {
            Files.deleteIfExists(snapshot);
            Files.deleteIfExists(workspace);
        }
    }

    private static Path privateWorkspace() throws IOException {
        Path temporary = Path.of(System.getProperty("java.io.tmpdir")).toRealPath();
        if (Files.getFileStore(temporary).supportsFileAttributeView("posix"))
            return Files.createTempDirectory(temporary, "native-obfuscator-launch-",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        if (!Files.getFileStore(temporary).supportsFileAttributeView("acl"))
            throw new IOException("Verified launch requires a filesystem with POSIX permissions or ACLs");
        Path workspace = Files.createTempDirectory(temporary, "native-obfuscator-launch-");
        try {
            var acl = Files.getFileAttributeView(workspace, AclFileAttributeView.class);
            acl.setAcl(List.of(AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(acl.getOwner())
                .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                .setFlags(AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT).build()));
            requireOwnerOnlyAcl(acl);
            return workspace;
        } catch (IOException | RuntimeException failure) {
            Files.deleteIfExists(workspace);
            throw failure;
        }
    }

    private static void requireOwnerOnlyAcl(AclFileAttributeView acl) throws IOException {
        if (acl == null) throw new IOException("Verified launch cannot enforce access to the snapshot");
        var owner = acl.getOwner();
        if (acl.getAcl().stream().anyMatch(entry -> entry.type() == AclEntryType.ALLOW
                && !entry.principal().equals(owner)))
            throw new IOException("Verified launch requires an owner-only snapshot ACL");
    }

    private static void requireStandalone(Path snapshot) throws IOException {
        try (var jar = new JarFile(snapshot.toFile(), false, ZipFile.OPEN_READ, JarFile.runtimeVersion())) {
            var manifestEntry = jar.getJarEntry(JarFile.MANIFEST_NAME);
            if (manifestEntry == null || manifestEntry.getSize() < 0 || manifestEntry.getSize() > MAX_MANIFEST_BYTES)
                throw new IOException("Verified launch requires a bounded JAR manifest");
            if (jar.stream().filter(entry -> JarFile.MANIFEST_NAME.equalsIgnoreCase(entry.getName())).count() != 1)
                throw new IOException("Verified launch rejects duplicate JAR manifests");
            Manifest manifest;
            try (var input = jar.getInputStream(manifestEntry)) {
                byte[] bytes = input.readNBytes(MAX_MANIFEST_BYTES + 1);
                if (bytes.length != manifestEntry.getSize())
                    throw new IOException("Verified launch found an invalid JAR manifest size");
                manifest = new Manifest(new ByteArrayInputStream(bytes));
            }
            var attributes = manifest.getMainAttributes();
            for (String attribute : List.of("Class-Path", "Launcher-Agent-Class", "Boot-Class-Path")) {
                if (attributes.getValue(attribute) != null)
                    throw new IOException("Verified launch rejects manifest attribute " + attribute);
            }
            if (jar.getJarEntry("META-INF/INDEX.LIST") != null)
                throw new IOException("Verified launch rejects JAR indexes with external resolution");
            String main = attributes.getValue(Attributes.Name.MAIN_CLASS);
            if (main == null || main.isBlank() || main.indexOf('/') >= 0
                    || jar.getJarEntry(main.strip().replace('.', '/') + ".class") == null)
                throw new IOException("Verified launch requires a Main-Class packaged in the signed JAR");
        }
    }

    private static int launch(Path snapshot, Path workspace, List<String> arguments)
            throws IOException, InterruptedException {
        boolean windows = System.getProperty("os.name").toLowerCase(Locale.ROOT).startsWith("windows");
        Path java = Path.of(System.getProperty("java.home"), "bin", windows ? "java.exe" : "java");
        var command = new ArrayList<>(List.of(java.toString(), "-Xverify:all",
            "--enable-native-access=ALL-UNNAMED", "-jar", snapshot.toString()));
        command.addAll(arguments);
        var builder = new ProcessBuilder(command).inheritIO();
        builder.environment().keySet().removeIf(name -> {
            String upper = name.toUpperCase(Locale.ROOT);
            return INJECTION_ENV.contains(upper) || upper.startsWith("DYLD_");
        });
        Process child = builder.start();
        Thread cleanup = new Thread(() -> {
            child.destroyForcibly();
            try {
                if (child.waitFor(5, TimeUnit.SECONDS)) {
                    Files.deleteIfExists(snapshot);
                    Files.deleteIfExists(workspace);
                }
            } catch (IOException failure) {
                System.err.println("Could not remove verified launch snapshot: " + failure.getMessage());
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
        }, "verified-launch-cleanup");
        Runtime.getRuntime().addShutdownHook(cleanup);
        try {
            return child.waitFor();
        } finally {
            try {
                if (child.isAlive()) {
                    child.destroyForcibly();
                    child.waitFor(5, TimeUnit.SECONDS);
                }
            } finally {
                Runtime.getRuntime().removeShutdownHook(cleanup);
            }
        }
    }
}
