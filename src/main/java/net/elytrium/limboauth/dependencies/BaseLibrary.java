/*
 * Copyright (C) 2021 - 2025 Elytrium
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package net.elytrium.limboauth.dependencies;

import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import java.io.IOException;
import java.io.InputStream;
import java.net.MalformedURLException;
import java.net.URL;
import java.net.URLConnection;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.jar.JarFile;

public enum BaseLibrary {
  H2_V1(
      "com.h2database",
      "h2",
      "1.4.200",
      "org.h2.Driver"
  ),
  H2_V2(
      "com.h2database",
      "h2",
      "2.1.214",
      "org.h2.Driver"
  ),
  MYSQL(
      "com.mysql",
      "mysql-connector-j",
      "8.0.33",
      "com.mysql.cj.jdbc.NonRegisteringDriver"
  ),
  MARIADB(
      "org.mariadb.jdbc",
      "mariadb-java-client",
      "3.1.4",
      "org.mariadb.jdbc.Driver"
  ),
  POSTGRESQL(
      "org.postgresql",
      "postgresql",
      "42.5.1",
      "org.postgresql.Driver"
  ),
  SQLITE(
      "org.xerial",
      "sqlite-jdbc",
      "3.40.0.0",
      "org.sqlite.JDBC"
  );

  private final Path filenamePath;
  private final URL mavenRepoURL;
  private final String driverClassPath;

  BaseLibrary(String groupId, String artifactId, String version, String driverClassName) {
    String mavenPath = String.format("%s/%s/%s/%s-%s.jar",
        groupId.replace(".", "/"),
        artifactId,
        version,
        artifactId,
        version
    );

    this.filenamePath = Path.of("libraries/" + mavenPath);
    this.driverClassPath = driverClassName.replace('.', '/') + ".class";

    try {
      this.mavenRepoURL = new URL("https://repo.maven.apache.org/maven2/" + mavenPath);
    } catch (MalformedURLException e) {
      throw new IllegalArgumentException(e);
    }
  }

  @SuppressFBWarnings("NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE")
  public URL getClassLoaderURL() throws MalformedURLException {
    Path temporaryPath = this.filenamePath.resolveSibling(this.filenamePath.getFileName() + ".download");

    try {
      Files.createDirectories(this.filenamePath.getParent());

      // A previous interrupted download can leave an empty or incomplete JAR behind.
      // Validate the actual JDBC driver class instead of trusting file existence.
      if (!this.containsDriverClass(this.filenamePath)) {
        Files.deleteIfExists(temporaryPath);

        URLConnection connection = this.mavenRepoURL.openConnection();
        connection.setConnectTimeout(15_000);
        connection.setReadTimeout(30_000);

        try (InputStream in = connection.getInputStream()) {
          Files.copy(in, temporaryPath, StandardCopyOption.REPLACE_EXISTING);
        }

        if (!this.containsDriverClass(temporaryPath)) {
          throw new IOException("Downloaded JDBC library does not contain "
              + this.driverClassPath + ": " + this.mavenRepoURL);
        }

        try {
          Files.move(temporaryPath, this.filenamePath,
              StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException ignored) {
          Files.move(temporaryPath, this.filenamePath, StandardCopyOption.REPLACE_EXISTING);
        }
      }

      return this.filenamePath.toAbsolutePath().normalize().toUri().toURL();
    } catch (IOException e) {
      try {
        Files.deleteIfExists(temporaryPath);
      } catch (IOException cleanupException) {
        e.addSuppressed(cleanupException);
      }

      throw new IllegalArgumentException("Unable to prepare JDBC driver JAR "
          + this.filenamePath + " from " + this.mavenRepoURL, e);
    }
  }

  private boolean containsDriverClass(Path jarPath) {
    if (!Files.isRegularFile(jarPath)) {
      return false;
    }

    try (JarFile jar = new JarFile(jarPath.toFile())) {
      return jar.getJarEntry(this.driverClassPath) != null;
    } catch (IOException ignored) {
      return false;
    }
  }
}
