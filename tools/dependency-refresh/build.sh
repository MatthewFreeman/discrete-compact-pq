#!/usr/bin/env bash
set -Eeuo pipefail

if [[ $# != 1 ]]; then
  echo "Usage: bash build.sh WORK_DIRECTORY" >&2
  exit 2
fi
root=$(realpath "$1")
test -f "$root/source-manifest.json"
jobs=${JOBS:-4}
prefix="$root/dependencies"
ssl_stage="$prefix/openssl"
ssl="$ssl_stage/usr/local"
core="$root/sources/core"
build="$root/build"
mkdir -p "$prefix"

cd "$root/sources/openssl"
./Configure linux-x86_64 no-shared no-tests --prefix=/usr/local --libdir=lib64 --openssldir=/usr/lib/ssl
make -j"$jobs"
make DESTDIR="$ssl_stage" install_sw

cd "$root/sources/boost"
./bootstrap.sh --prefix="$prefix"
./b2 -j"$jobs" variant=release link=static runtime-link=static threading=multi \
  --with-coroutine --with-context --with-filesystem --with-thread --with-date_time \
  --with-chrono --with-serialization --with-program_options --with-atomic install

test -f "$prefix/lib/cmake/Boost-1.93.0/BoostConfig.cmake"
test -s "$ssl/lib64/libcrypto.a"
test -s "$ssl/lib64/libssl.a"

cmake -S "$core" -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH="$prefix" -DBoost_DIR="$prefix/lib/cmake/Boost-1.93.0" \
  -DOPENSSL_ROOT_DIR="$ssl" -DOPENSSL_INCLUDE_DIR="$ssl/include" \
  -DOPENSSL_SSL_LIBRARY="$ssl/lib64/libssl.a" -DOPENSSL_CRYPTO_LIBRARY="$ssl/lib64/libcrypto.a" \
  -DOPENSSL_USE_STATIC_LIBS=ON -DSTATIC=ON -DARCH=default -DBUILD_TESTS=ON -DBUILD_COMPACT_PQ=ON \
  -DCMAKE_EXE_LINKER_FLAGS_RELEASE=-static -DCMAKE_C_FLAGS="-ffile-prefix-map=$root=." \
  -DCMAKE_CXX_FLAGS="-ffile-prefix-map=$root=."
cmake --build "$build" -j"$jobs"
make -C "$core/external/liblmdb" -j"$jobs" mdb_copy mdb_dump mdb_load mdb_stat
