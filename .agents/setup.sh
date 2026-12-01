#!/usr/bin/env bash
set -euo pipefail

# Allow non-interactive shells (BASH_ENV=~/.bashrc) to pick up exported PATH/SDK vars
if [ -f "${HOME}/.bashrc" ]; then
  sed -i '/case \$- in/,/esac/d' "${HOME}/.bashrc" 2>/dev/null || true
fi

# Configure JDK 21 if available and JAVA_HOME is not already set
if [ -z "${JAVA_HOME:-}" ] && [ -d /usr/lib/jvm/java-21-openjdk-amd64 ]; then
  export JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64
fi
if [ -n "${JAVA_HOME:-}" ]; then
  grep -qxF "export JAVA_HOME=${JAVA_HOME}" "${HOME}/.bashrc" 2>/dev/null || echo "export JAVA_HOME=${JAVA_HOME}" >> "${HOME}/.bashrc"
fi

# Configure Android SDK if available
if [ -z "${ANDROID_HOME:-}" ] && [ -d /opt/android-sdk ]; then
  export ANDROID_HOME=/opt/android-sdk
fi
if [ -n "${ANDROID_HOME:-}" ]; then
  export ANDROID_SDK_ROOT="${ANDROID_HOME}"
  export PATH="${ANDROID_HOME}/cmdline-tools/latest/bin:${ANDROID_HOME}/platform-tools:${PATH}"
  grep -qxF "export ANDROID_HOME=${ANDROID_HOME}" "${HOME}/.bashrc" 2>/dev/null || echo "export ANDROID_HOME=${ANDROID_HOME}" >> "${HOME}/.bashrc"
  grep -qxF "export ANDROID_SDK_ROOT=${ANDROID_HOME}" "${HOME}/.bashrc" 2>/dev/null || echo "export ANDROID_SDK_ROOT=${ANDROID_HOME}" >> "${HOME}/.bashrc"
  grep -qxF 'export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$PATH"' "${HOME}/.bashrc" 2>/dev/null || echo 'export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$PATH"' >> "${HOME}/.bashrc"

  # Write local.properties (gitignored) so Gradle locates the Android SDK reliably
  printf 'sdk.dir=%s\n' "${ANDROID_HOME}" > local.properties

  # Accept Android SDK licenses non-interactively
  if [ -x "${ANDROID_HOME}/cmdline-tools/latest/bin/sdkmanager" ]; then
    yes | "${ANDROID_HOME}/cmdline-tools/latest/bin/sdkmanager" --licenses >/dev/null 2>&1 || true
  fi
fi

# Ensure Gradle wrapper is executable
chmod +x gradlew

# Install missing Android SDK 35 components when Google SDK repository is reachable
if command -v curl >/dev/null 2>&1 && curl -s --head --max-time 5 https://dl.google.com >/dev/null 2>&1; then
  if [ -n "${ANDROID_HOME:-}" ] && [ -x "${ANDROID_HOME}/cmdline-tools/latest/bin/sdkmanager" ]; then
    if [ ! -d "${ANDROID_HOME}/platforms/android-35" ] || [ ! -d "${ANDROID_HOME}/build-tools/35.0.0" ]; then
      "${ANDROID_HOME}/cmdline-tools/latest/bin/sdkmanager" --install "platforms;android-35" "build-tools;35.0.0"
    fi
  fi
fi

# Warm Gradle wrapper and dependency cache when Gradle/Maven hosts are reachable
if command -v curl >/dev/null 2>&1 && curl -s --head --max-time 5 https://services.gradle.org >/dev/null 2>&1; then
  ./gradlew --no-daemon --version
  ./gradlew --no-daemon :app:compileDebugUnitTestSources
else
  echo "[env-setup] Skipping Gradle wrapper/dependency prefetch: services.gradle.org is unreachable in the current network mode."
  echo "[env-setup] Allowlist services.gradle.org, dl.google.com, repo.maven.apache.org, and plugins.gradle.org (or enable Turbo mode) to prefetch Gradle/Maven dependencies."
fi
