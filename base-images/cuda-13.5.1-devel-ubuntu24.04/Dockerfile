# Derived base image (#3923): ghcr.io/xore-inc/base-cuda:13.5.1-devel-ubuntu24.04.
# The 13.5.1 devel image (rex86-eval compiles llama.cpp inside it, so it needs nvcc) with the Ubuntu fixes applied at build time (almost all
# findings are the linux-libc-dev kernel headers, 705 CVE rows against the version
# the image pins). Upstream also ships Nsight Compute's EFA metrics sampler plugin
# (nsight-compute/*/host/target-linux-x64/plugins/efa_metrics/nic_sampler), a Go
# binary built with Go 1.26.5 that only profiles AWS EFA network adapters; this
# host has none, so the plugin directory is removed. The CUDA toolkit, nvcc, the
# libraries and the rest of Nsight Compute are unchanged.
# See docs/CI-CD.md, "Derived base images".
FROM nvidia/cuda:13.5.1-devel-ubuntu24.04@sha256:eb219cfc50a7073426a21de46fdd8756394ca71ed115b6a33963536ceb199971

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && rm -rf /var/lib/apt/lists/* /opt/nvidia/nsight-compute/*/host/target-linux-x64/plugins/efa_metrics \
    && nvcc --version
