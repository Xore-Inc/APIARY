#!/usr/bin/env bash
# The feeds are developed in Xore-Inc/apiary-analysis now, and installed from there. The copies in
# this repository are older and would bring back Sigma rules that search the wrong fields (#5128).
echo "Run feeds/install-upstream-feeds.sh from a current checkout of Xore-Inc/apiary-analysis." >&2
exit 2
