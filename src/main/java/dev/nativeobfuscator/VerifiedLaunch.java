package dev.nativeobfuscator;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/** Launches the private snapshot actually covered by the publisher's signature. */
final class VerifiedLaunch {
    private static final Set<String> INJECTION_ENV = Set.of("CLASSPATH", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS", "JAVA_OPTS", "NATIVE_OBFUSCATOR_OPTS", "LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH");
    private static final Set<PosixFilePermission> WORKSPACE_PERMISSIONS = PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> SNAPSHOT_PERMISSIONS = PosixFilePermissions.fromString("r--------");

    private VerifiedLaunch() {}

    static int run(Path source, Path attestation, Path publicKey, Path inventory, String pin,
            int integrityInterval, List<String> arguments) throws IOException, InterruptedException {
        try (var workspace = new Workspace(privateWorkspace())) {
            LaunchSet prepared = inventory == null
                ? standalone(source, attestation, publicKey, pin, workspace.path())
                : bundle(source, inventory, attestation, publicKey, pin, workspace.path());
            return launch(prepared, workspace, integrityInterval, arguments);
        }
    }

    private static LaunchSet standalone(Path source, Path attestation, Path publicKey, String pin, Path workspace)
            throws IOException {
        String name = "application.jar";
        Path snapshot = workspace.resolve(name);
        var verified = ArtifactAttestation.verifyAndCopy(source, attestation, publicKey, pin, snapshot);
        protectSnapshot(snapshot);
        VerifiedClasspath.verify(workspace, name, Set.of(name), false);
        System.err.println("Verified launch SHA-256 " + verified.sha256());
        return new LaunchSet(snapshot, List.of(new Snapshot(snapshot, verified)));
    }

    private static LaunchSet bundle(Path source, Path inventory, Path attestation, Path publicKey, String pin,
            Path workspace) throws IOException {
        Path manifestSnapshot = workspace.resolve("release.json");
        var verified = ArtifactAttestation.verifyAndCopy(inventory, attestation, publicKey,
            pin, manifestSnapshot, ReleaseManifest.MAX_MANIFEST_BYTES);
        protectSnapshot(manifestSnapshot);
        var artifacts = ReleaseManifest.read(manifestSnapshot);
        source = source.toAbsolutePath().normalize();
        String main = source.getFileName() == null ? "" : source.getFileName().toString();
        if (!artifacts.containsKey(main))
            throw new IOException("Main JAR is absent from the signed release inventory: " + main);
        for (String name : artifacts.keySet()) VerifiedClasspath.requireName(name);
        var snapshots = new ArrayList<Snapshot>();
        snapshots.add(new Snapshot(manifestSnapshot, verified));
        for (var artifact : artifacts.values()) {
            Path path = source.resolveSibling(artifact.name());
            Path snapshot = workspace.resolve(artifact.name());
            try {
                var identity = ArtifactAttestation.copyVerified(path, artifact.identity(), snapshot);
                protectSnapshot(snapshot);
                snapshots.add(new Snapshot(snapshot, identity));
            } catch (IOException failure) {
                throw new IOException("Could not verify release member " + artifact.name() + ": " + failure.getMessage(), failure);
            }
        }
        VerifiedClasspath.verify(workspace, main, artifacts.keySet(), true);
        System.err.println("Verified launch inventory SHA-256 " + verified.sha256());
        return new LaunchSet(workspace.resolve(main), List.copyOf(snapshots));
    }

    private static void protectSnapshot(Path snapshot) throws IOException {
        if (Files.getFileAttributeView(snapshot, PosixFileAttributeView.class) != null)
            Files.setPosixFilePermissions(snapshot, SNAPSHOT_PERMISSIONS);
        else
            requireOwnerOnlyAcl(Files.getFileAttributeView(snapshot, AclFileAttributeView.class));
    }

    private static void requirePrivateAccess(Path path, Set<PosixFilePermission> permissions) throws IOException {
        var posix = Files.getFileAttributeView(path, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (posix == null) {
            requireOwnerOnlyAcl(Files.getFileAttributeView(path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS));
        } else if (!posix.readAttributes().permissions().equals(permissions)) {
            throw new IOException("Private snapshot permissions changed");
        }
    }

    private record Snapshot(Path path, ArtifactAttestation.Result identity) {}

    private record LaunchSet(Path executable, List<Snapshot> snapshots) {
        void verify(Workspace workspace) throws IOException {
            Path checking = workspace.path();
            try {
                workspace.requireOriginalDirectory();
                requirePrivateAccess(checking, WORKSPACE_PERMISSIONS);
                for (Snapshot snapshot : snapshots) {
                    checking = snapshot.path();
                    requirePrivateAccess(checking, SNAPSHOT_PERMISSIONS);
                    ArtifactAttestation.verifyContents(checking, snapshot.identity());
                }
            } catch (IOException | SecurityException failure) {
                throw new IOException("Runtime integrity check failed for " + checking.getFileName() + ": "
                    + failure.getMessage(), failure);
            }
        }
    }

    private record Workspace(Path path, Object fileKey) implements AutoCloseable {
        Workspace(Path path) throws IOException {
            this(path, Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS).fileKey());
        }

        void requireOriginalDirectory() throws IOException {
            var attributes = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (!attributes.isDirectory() || !Objects.equals(fileKey, attributes.fileKey()))
                throw new IOException("Private snapshot directory was replaced");
        }

        @Override
        public synchronized void close() throws IOException {
            if (Files.notExists(path, LinkOption.NOFOLLOW_LINKS)) return;
            requireOriginalDirectory();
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
                PosixFilePermissions.asFileAttribute(WORKSPACE_PERMISSIONS));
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

    private static int launch(LaunchSet prepared, Workspace workspace, int integrityInterval, List<String> arguments)
            throws IOException, InterruptedException {
        boolean windows = System.getProperty("os.name").toLowerCase(Locale.ROOT).startsWith("windows");
        Path java = Path.of(System.getProperty("java.home"), "bin", windows ? "java.exe" : "java");
        var command = new ArrayList<>(List.of(java.toString(), "-Xverify:all",
            "--enable-native-access=ALL-UNNAMED", "-jar", prepared.executable().toString()));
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
            while (true) {
                boolean exited = child.waitFor(integrityInterval, TimeUnit.SECONDS);
                prepared.verify(workspace);
                if (exited) return child.exitValue();
            }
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
