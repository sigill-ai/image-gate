# syntax=docker/dockerfile:1
# Multi-arch (amd64 + arm64): the jar is built once on the build machine's own architecture; the runtime stage only
# copies files, so no emulation is needed.
FROM --platform=$BUILDPLATFORM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY pom.xml .
COPY src src
# Tests run in CI (`mvn test`), not in the image build.
RUN --mount=type=cache,target=/root/.m2 mvn -q -B package -DskipTests \
 && mkdir /app && cp target/image-gate-*.jar /app/image-gate.jar && cp -r target/lib /app/lib

# No shell, no package manager, non-root.
FROM gcr.io/distroless/java21-debian12:nonroot
COPY --from=build /app /app
COPY LICENSE /app/LICENSE
# MaxRAMPercentage: the JVM's default heap is a quarter of the container's memory, too little to hold the EU trusted lists.
# The full JIT stays on: checking the lists' signatures is five to ten times slower without it.
ENTRYPOINT ["/usr/bin/java", "-XX:+UseSerialGC", "-XX:MaxRAMPercentage=70", "-jar", "/app/image-gate.jar"]
CMD ["serve"]
