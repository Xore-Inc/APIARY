# mushorg/redis — built from source (no published Docker Hub image)
# Mirrors the upstream docker/redis/Dockerfile from mushorg/tanner.
# #3720: redis 7 -> 8. This instance is a pure LRU cache (redis.conf:
# save "", appendonly no), so there is no on-disk data to migrate. Redis 8
# is RSALv2/SSPLv1/AGPLv3; private use only, never redistributed. The 8.x
# image bundles modules (search, json, bloom, timeseries) that load at
# start; tanner uses none of them and sets no ACLs.
FROM ghcr.io/xore-inc/base-redis:8.12.2-alpine3.23@sha256:e44f95c12d3f2456181748288a3f4481b619bbdb30bd86d08b9d5700313c3d67

LABEL maintainer="honeypot-stack"

# Upstream tanner redis uses a minimal read-only config.
COPY redis.conf /usr/local/etc/redis/redis.conf

USER redis
EXPOSE 6379
CMD ["redis-server", "/usr/local/etc/redis/redis.conf"]
