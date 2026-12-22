#!/usr/bin/env bash
# Rebuilds the Function ID databases in this directory (#4631): the names of
# uClibc's functions, from the ARM and MIPS toolchains that most IoT malware
# is built with. Needs docker and about 50 minutes. The downloads are only
# read, never run.
#
#   analysis/ghidra/service/fid/build.sh IMAGE     (a ghidra service image)
set -euo pipefail

image="${1:?usage: build.sh GHIDRA_IMAGE}"
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

uclibc=https://www.uclibc.org/downloads/binaries/0.9.30.1/mini-native
# Aboriginal Linux 1.2.6 left its author's site; he links to this copy.
aboriginal=https://web.archive.org/web/20170904070131if_/http://www.landley.net/aboriginal/downloads/old/binaries/1.2.6/cross-compiler

build() {
	local version="$1" arch="$2" language="$3" url="$4" sha256="$5"
	local name="uclibc-${version}_$arch" library="uClibc@$version@$arch"
	local dir="$work/$name" archive member
	mkdir -p "$dir/unpacked" "$dir/lib/$library" "$dir/out"
	curl -fsSL -o "$dir/toolchain.tar.bz2" "$url-$arch.tar.bz2"
	echo "$sha256  $dir/toolchain.tar.bz2" | sha256sum -c -
	tar xjf "$dir/toolchain.tar.bz2" -C "$dir/unpacked"
	for member in c crypt gcc m pthread; do
		archive="$(find "$dir/unpacked" -name "lib$member.a" -size +1k | head -n 1)"
		mkdir "$dir/lib/$library/$member"
		(cd "$dir/lib/$library/$member" && ar x "$archive")
	done
	chmod -R a+rX "$work"
	chmod 777 "$dir/out"
	docker run --rm --network none --memory 6g --env _JAVA_OPTIONS=-Xmx4g \
		--volume "$dir/lib:/lib-in:ro,z" --volume "$dir/out:/out:z" --volume "$here:/scripts:ro,z" \
		--entrypoint sh "$image" -ec "
			cd /tmp
			ghidra=/opt/ghidra/support/analyzeHeadless
			\$ghidra /tmp fid -import '/lib-in/$library' -recursive \
				-scriptPath /opt/ghidra/Ghidra/Features/FunctionID/ghidra_scripts \
				-preScript FunctionIDHeadlessPrescript.java > import.log 2>&1
			\$ghidra /tmp fid -noanalysis -scriptPath /scripts \
				-preScript BuildLibraryFid.java /out/$name.fidbf $language > build.log 2>&1
			grep LIBRARY build.log
			chmod 644 /out/$name.fidbf"
	cp "$dir/out/$name.fidbf" "$here/"
}

build 0.9.30.1 armv4l ARM:LE:32:v8 "$uclibc" e58eb493d0e545c709640b28adfbc0044cfe2d8eb0e0fe6369c99fa107b167f6
build 0.9.30.1 armv5l ARM:LE:32:v8 "$uclibc" 62c41d49c0513af3ec1c67b242d7f76d9f5336b21b1a794f6f67cb2c7dabda33
build 0.9.30.1 mips MIPS:BE:32:default "$uclibc" b0575a0e69e91aa9d2a5735ecab894000ce44b33113cef261272b04e4a3611fa
build 0.9.30.1 mipsel MIPS:LE:32:default "$uclibc" d1806c8554491c8afbf87cd9442a8f499d7124a00410ae2ac2df2a822264b19a
# armv6l and armv7l carry the same objects as armv5l.
build 0.9.33.2 armv4l ARM:LE:32:v8 "$aboriginal" 0364b96b2e9035bfd8d82bbbfecaac15768c9e640cc1b67a354a22334a42a310
build 0.9.33.2 armv5l ARM:LE:32:v8 "$aboriginal" 0516e1fa84554c0b7ea2b2a3883b6c7899b37c53effbe483a8eaad2f562fe65c
build 0.9.33.2 mips MIPS:BE:32:default "$aboriginal" 2608b33596e24b5dee10229a34fed2861222137b9d3ab147f8edee401be4d1e0
build 0.9.33.2 mipsel MIPS:LE:32:default "$aboriginal" 60c3271ad30f0beb9c2e88cb5b2319eb458b1b25e55c5691557dd3bbf713d84e
