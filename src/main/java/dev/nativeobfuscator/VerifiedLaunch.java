package dev.nativeobfuscator;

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

/** Launches the private snapshot actually covered by the publisher's signature. */
final class VerifiedLaunch {
    private static final Set<String> INJECTION_ENV = Set.of("CLASSPATH", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS", "JAVA_OPTS", "NATIVE_OBFUSCATOR_OPTS", "LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH");

    private VerifiedLaunch() {}

    static int run(Path source, Path attestation, Path publicKey, Path inventory, String pin, List<String> arguments)
            throws IOException, InterruptedException {
        try (var workspace = new Workspace(privateWorkspace())) {
            Path snapshot = inventory == null
                ? standalone(source, attestation, publicKey, pin, workspace.path())
                : bundle(source, inventory, attestation, publicKey, pin, workspace.path());
            return launch(snapshot, workspace, arguments);
        }
    }

    private static Path standalone(Path source, Path attestation, Path publicKey, String pin, Path workspace)
            throws IOException {
        String name = "application.jar";
        Path snapshot = workspace.resolve(name);
        var verified = ArtifactAttestation.verifyAndCopy(source, attestation, publicKey, pin, snapshot);
        protectSnapshot(snapshot);
        VerifiedClasspath.verify(workspace, name, Set.of(name), false);
        System.err.println("Verified launch SHA-256 " + verified.sha256());
        return snapshot;
    }

    private static Path bundle(Path source, Path inventory, Path attestation, Path publicKey, String pin, Path workspace)
            throws IOException {
        Path manifestSnapshot = workspace.resolve("release.json");
        var verified = ArtifactAttestation.verifyAndCopy(inventory, attestation, publicKey,
            pin, manifestSnapshot, ReleaseManifest.MAX_MANIFEST_BYTES);
        var artifacts = ReleaseManifest.read(manifestSnapshot);
        source = source.toAbsolutePath().normalize();
        String main = source.getFileName() == null ? "" : source.getFileName().toString();
        if (!artifacts.containsKey(main))
            throw new IOException("Main JAR is absent from the signed release inventory: " + main);
        for (String name : artifacts.keySet()) VerifiedClasspath.requireName(name);
        for (var artifact : artifacts.values()) {
            Path path = source.resolveSibling(artifact.name());
            Path snapshot = workspace.resolve(artifact.name());
            try {
                ArtifactAttestation.copyVerified(path, artifact.identity(), snapshot);
                protectSnapshot(snapshot);
            } catch (IOException failure) {
                throw new IOException("Could not verify release member " + artifact.name() + ": " + failure.getMessage(), failure);
            }
        }
        VerifiedClasspath.verify(workspace, main, artifacts.keySet(), true);
        System.err.println("Verified launch inventory SHA-256 " + verified.sha256());
        return workspace.resolve(main);
    }

    private static void protectSnapshot(Path snapshot) throws IOException {
        if (Files.getFileAttributeView(snapshot, PosixFileAttributeView.class) != null)
            Files.setPosixFilePermissions(snapshot, PosixFilePermissions.fromString("r--------"));
        else
            requireOwnerOnlyAcl(Files.getFileAttributeView(snapshot, AclFileAttributeView.class));
    }

    private record Workspace(Path path) implements AutoCloseable {
        @Override
        public synchronized void close() throws IOException {
            if (Files.notExists(path)) return;
            try (var entries = Files.newDirectoryStream(path)) {
                for (Path entry : entries) Files.deleteIfExists(entry);
            }
            Files.deleteIfExists(path);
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

    private static int launch(Path snapshot, Workspace workspace, List<String> arguments)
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
                if (child.waitFor(5, TimeUnit.SECONDS)) workspace.close();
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
