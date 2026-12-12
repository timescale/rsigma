#!/usr/bin/env bash
# Builds the guest programs the sandbox installs into its machines, in .bin/:
#   rsigma       a static aarch64-musl build of this checkout with every feature
#   bash         Debian's static aarch64 bash, for tab completion
#   jq           jq's static aarch64 release binary
#   nats-server  NATS Server's static aarch64 release binary
#   curl         a static aarch64-musl build of curl's release source, plain
#                HTTP only, for the docs' daemon API examples
#   programs.erofs  the five programs above in the image the page mounts at
#                /opt/sandbox
#
# rsigma builds in an arm64 Alpine container so the bundled C dependencies
# need no cross toolchain on the host. LTO is off and codegen units are
# raised because the workspace release profile exceeds Docker Desktop's
# default memory when linking the CLI. Set RSIGMA_BIN to an already built
# binary to skip the build. The build keeps its target dir and cargo registry
# in Docker volumes; set SANDBOX_CARGO_TARGET and SANDBOX_CARGO_REGISTRY to
# host directories to keep them there instead, so CI can cache them.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "$repo/rust-toolchain.toml")"
out="$here/.bin"

bash_deb="bash-static_5.2.37-2+b10_arm64.deb"
bash_sha256="7353d15a7160940496204ca38b6c00495995c389b4c3946d9b1f83b1b0b7a06e"
jq_version="1.8.2"
jq_sha256="8b85c817833814ddca00a144c33705546355afccf0cf39b188f3cdb48b852309"
nats_version="2.15.3"
nats_sha256="4a2088b3ec7103bf79d6484f55e80ab5d10204811d9ae6f7a33e8544d98dd45d"
curl_version="8.24.0"
curl_sha256="879678355aba249bff88332d297dae28c606dbd435720faa52d166c2abf15ef4"
alpine_image="alpine:3.22"
debian_image="debian:trixie-slim"

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
check() { echo "$1  $2" | sha256 -c - >/dev/null; }

mkdir -p "$out"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl -fsSL -o "$tmp/$bash_deb" "https://deb.debian.org/debian/pool/main/b/bash/$bash_deb"
check "$bash_sha256" "$tmp/$bash_deb"
(cd "$tmp" && ar x "$bash_deb" data.tar.xz && tar -xJf data.tar.xz ./usr/bin/bash-static)
install -m 755 "$tmp/usr/bin/bash-static" "$out/bash"

curl -fsSL -o "$tmp/jq" "https://github.com/jqlang/jq/releases/download/jq-$jq_version/jq-linux-arm64"
check "$jq_sha256" "$tmp/jq"
install -m 755 "$tmp/jq" "$out/jq"

nats_tar="nats-server-v$nats_version-linux-arm64.tar.gz"
curl -fsSL -o "$tmp/$nats_tar" "https://github.com/nats-io/nats-server/releases/download/v$nats_version/$nats_tar"
check "$nats_sha256" "$tmp/$nats_tar"
tar -xzf "$tmp/$nats_tar" -C "$tmp"
install -m 755 "$tmp/nats-server-v$nats_version-linux-arm64/nats-server" "$out/nats-server"

curl_tar="curl-$curl_version.tar.gz"
curl -fsSL -o "$tmp/$curl_tar" "https://curl.se/download/$curl_tar"
check "$curl_sha256" "$tmp/$curl_tar"
# The containers run as root, so they hand their output to the invoking user
# and remove their build tree; otherwise the cleanup trap cannot delete it.
owner="$(id -u):$(id -g)"
docker run --rm --platform linux/arm64 -v "$tmp:/work" -w /work "$alpine_image" sh -ec "
  apk add --no-cache build-base >/dev/null
  tar -xzf $curl_tar && cd curl-$curl_version
  ./configure --quiet --disable-shared --enable-static --without-ssl --without-libpsl --without-zlib \
    --without-brotli --without-zstd --without-nghttp2 --without-libidn2 --disable-ldap --disable-rtsp \
    --disable-dict --disable-telnet --disable-tftp --disable-pop3 --disable-imap --disable-smtp \
    --disable-gopher --disable-mqtt --disable-ntlm --disable-docs --disable-manual
  make -j\$(nproc) LDFLAGS=-all-static >/dev/null
  strip src/curl && cp src/curl /work/curl-static
  cd /work && rm -rf curl-$curl_version && chown $owner curl-static
"
install -m 755 "$tmp/curl-static" "$out/curl"

if [ -n "${RSIGMA_BIN:-}" ]; then
  install -m 755 "$RSIGMA_BIN" "$out/rsigma"
else
  docker run --rm --platform linux/arm64 \
    -v "$repo:/src:ro" \
    -v "${SANDBOX_CARGO_TARGET:-rsigma-sandbox-target}:/build" \
    -v "${SANDBOX_CARGO_REGISTRY:-rsigma-sandbox-cargo}:/usr/local/cargo/registry" \
    -v "$out:/out" \
    -e CARGO_TARGET_DIR=/build -e RUSTUP_TOOLCHAIN="$toolchain" \
    -e CARGO_PROFILE_RELEASE_LTO=false -e CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
    -w /src \
    "rust:$toolchain-alpine" sh -ec "
      apk add --no-cache musl-dev gcc g++ make perl cmake clang linux-headers >/dev/null
      cargo build --locked --release -p rsigma --bin rsigma --all-features
      cp /build/release/rsigma /out/rsigma
      chown $owner /out/rsigma
      chown -R $owner /build /usr/local/cargo/registry
    "
fi

# The page reads the programs from one erofs image over HTTP ranges, so a
# first start fetches only the parts of each program that run. lzma with
# 64 KiB clusters is the smallest image the kernel reads (it has no deflate
# decompressor); the fixed UUID and timestamps keep the image, and so its
# content-hashed URL, the same until a program changes.
mkdir "$tmp/programs"
for name in rsigma bash jq curl nats-server; do cp "$out/$name" "$tmp/programs/$name"; done
docker run --rm --platform linux/arm64 -v "$tmp/programs:/in:ro" -v "$out:/out" -e DEBIAN_FRONTEND=noninteractive "$debian_image" sh -ec "
  apt-get update -qq >/dev/null && apt-get install -y -qq erofs-utils >/dev/null
  mkfs.erofs --quiet -L programs -zlzma,109 -C65536 --all-root -T0 -U 00000000-0000-0000-0000-000000000000 /out/programs.erofs /in
  chown $owner /out/programs.erofs
"
ls -lh "$out"
