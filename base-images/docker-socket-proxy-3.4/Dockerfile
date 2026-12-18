# Derived base image (#3923): ghcr.io/xore-inc/base-docker-socket-proxy:3.4.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
FROM tecnativa/docker-socket-proxy:3.4@sha256:0467aabfeed03217eda01a041ac7b207d764370658c6f3e1d48a08cbe2d8204d

RUN apk --no-cache -U upgrade
