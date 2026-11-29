# syntax=docker/dockerfile:1.7
# Reproducible, non-root, anti-leak Android build container for Saki Telemetry
# Remedies $PATH / JAVA_HOME / ANDROID_HOME drift across Linux, Codespaces, and CI hosts.

FROM eclipse-temurin:21-jdk-noble AS android-toolchain

ARG ANDROID_CMDLINE_TOOLS_URL="https://dl.google.com/android/repository/commandlinetools-linux-16111833_latest.zip"
ARG ANDROID_CMDLINE_TOOLS_SHA256="REPLACE_WITH_GOOGLE_PUBLISHED_SHA256"
ARG ANDROID_COMPILE_SDK="platforms;android-37.1"
ARG ANDROID_BUILD_TOOLS="build-tools;36.0.0"

# Canonical toolchain locations & zero-telemetry Gradle posture
ENV DEBIAN_FRONTEND=noninteractive \
    JAVA_HOME=/opt/java/openjdk \
    ANDROID_HOME=/opt/android-sdk \
    ANDROID_SDK_ROOT=/opt/android-sdk \
    GRADLE_USER_HOME=/home/builder/.gradle \
    DEVELOCITY_INJECTION_ENABLED=false \
    GITHUB_DEPENDENCY_GRAPH_ENABLED=false

# Safe $PATH composition: prepends JDK 21 and Android SDK tool binaries while preserving system $PATH
ENV PATH="${JAVA_HOME}/bin:${ANDROID_HOME}/cmdline-tools/latest/bin:${ANDROID_HOME}/platform-tools:${ANDROID_HOME}/build-tools/36.0.0:${PATH}"

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        unzip \
    && rm -rf /var/lib/apt/lists/*

# Install Android SDK command-line tools, accept licenses, and install pinned SDK components
RUN mkdir -p "${ANDROID_HOME}/cmdline-tools" \
    && curl -fsSL "${ANDROID_CMDLINE_TOOLS_URL}" -o /tmp/cmdline-tools.zip \
    && printf '%s  %s\n' "${ANDROID_CMDLINE_TOOLS_SHA256}" "/tmp/cmdline-tools.zip" > /tmp/cmdline-tools.zip.sha256 \
    && sha256sum -c /tmp/cmdline-tools.zip.sha256 \
    && unzip -q /tmp/cmdline-tools.zip -d "${ANDROID_HOME}/cmdline-tools" \
    && mv "${ANDROID_HOME}/cmdline-tools/cmdline-tools" "${ANDROID_HOME}/cmdline-tools/latest" \
    && rm -f /tmp/cmdline-tools.zip /tmp/cmdline-tools.zip.sha256 \
    && yes | sdkmanager --sdk_root="${ANDROID_HOME}" --licenses >/dev/null 2>&1 \
    && sdkmanager --sdk_root="${ANDROID_HOME}" \
        "platform-tools" \
        "${ANDROID_BUILD_TOOLS}" \
        "${ANDROID_COMPILE_SDK}"

# Create unprivileged builder user (least-privilege container runtime)
RUN groupadd --gid 10001 builder \
    && useradd --uid 10001 --gid 10001 --create-home --shell /bin/bash builder \
    && mkdir -p /workspace "${GRADLE_USER_HOME}" \
    && chown -R builder:builder /workspace "${GRADLE_USER_HOME}" "${ANDROID_HOME}"

WORKDIR /workspace
USER builder

# Verify toolchain $PATH resolution at image build time
RUN java -version \
    && command -v sdkmanager \
    && command -v adb \
    && command -v aapt2

# Stage 2: Project workspace verification target (copies only non-sensitive build inputs via .dockerignore)
FROM android-toolchain AS verify

COPY --chown=builder:builder . /workspace
RUN chmod +x ./gradlew

CMD ["./gradlew", ":core:model:test", ":core:engine:test", ":core:security:testDebugUnitTest", ":core:data:testDebugUnitTest", ":core:work:testDebugUnitTest", ":app:testDebugUnitTest", ":app:lintDebug", ":app:assembleDebug", ":app:assembleRelease", "--no-daemon", "--no-scan"]
