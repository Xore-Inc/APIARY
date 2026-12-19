# Derived base image (#3923): ghcr.io/xore-inc/base-ollama:0.40.24.
# Same image as the upstream ref below, with every Ubuntu fix applied at build
# time (login and passwd lag in the upstream image). The ollama binary and the
# bundled GPU runtimes are upstream's: 0.40.24 is built with a fixed Go, so no
# part of it needs a rebuild. The legacy ghidra ollama (0.34.4) is not derived:
# a version bump there is a model re-qualification (see its compose comment).
# See docs/CI-CD.md, "Derived base images".
FROM ollama/ollama:0.40.24@sha256:f9a92abdf334d4b28a0f4549ba42b155382ed8cfb154e9a88411daa61fad8c60

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && rm -rf /var/lib/apt/lists/*
