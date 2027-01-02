FROM ubuntu:24.04

LABEL org.opencontainers.image.source="https://github.com/superradcompany/microsandbox"
LABEL org.opencontainers.image.description="Secure microVM sandboxes for running untrusted code"
LABEL org.opencontainers.image.licenses="Apache-2.0"

ARG TARGETARCH

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copies msb, msb-metrics, and (when present in the artifact) msb-jailer + msb-jail-runtime.
COPY build/${TARGETARCH}/msb* /usr/local/bin/
COPY build/${TARGETARCH}/libkrunfw.so.* /usr/local/lib/

ENTRYPOINT ["msb"]
CMD ["--help"]
