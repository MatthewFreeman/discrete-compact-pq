# Pinned native dependency build

This opt-in Linux x86-64 build stages an independent source tree and verifies each dependency archive against [sources.json](sources.json). The regular CMake build continues to select the in-tree libraries. The staged build enables Compact-PQ and links the pinned Boost and OpenSSL static libraries.

| Dependency | Version |
| --- | --- |
| [LMDB](https://gitlab.com/openldap/openldap/-/tags/LMDB_1.0.4) | 1.0.4 |
| [Boost](https://github.com/boostorg/boost/releases/tag/boost-1.93.0) | 1.93.0 |
| [OpenSSL](https://github.com/openssl/openssl/releases/tag/openssl-4.1.1) | 4.1.1 |
| [liboqs](https://github.com/open-quantum-safe/liboqs/releases/tag/0.17.0) | 0.17.0 |
| MiniUPnPc | 2.3.5 |
| parallel-hashmap | 2.1.0 |
| GoogleTest | 1.18.0 |

The staged liboqs build retains the explicit ML-DSA-65 seed contract used for wallet recovery. It namespaces the AVX512VL SHA-3 symbols that would otherwise collide with static OpenSSL. The build retains the runtime CPU dispatch and the ML-KEM-768 and ML-DSA-65 algorithm selection. The host supplies the compiler, CMake, Ninja, Perl, make, GMP and MPFR.

## Build and test

Use Python 3.12 or later and a Linux x86-64 toolchain. Run these commands from this Git checkout. Choose a new build directory. Add `--archives DIRECTORY` to use already downloaded archives. The same SHA-256 checks apply in either case.

```sh
recipe=tools/dependency-refresh
work=/tmp/discrete-dependency-build
python3 "$recipe/prepare.py" "$work"
JOBS=8 bash "$recipe/build.sh" "$work"
ctest --test-dir "$work/build" --output-on-failure
```

## Moving from the in-tree LMDB

The in-tree LMDB and LMDB 1.0.4 use different data formats. A staged binary probes the data under the application lock before the writable open. If the open fails, the staged binary stops before automatic salvage, database rotation or rebuild.

1. Stop the previous daemon. Preserve a closed backup and keep the previous executable and data directory available for rollback.
2. Use the previous checkout's `mdb_dump -a` to export the closed environment. Load that dump with the staged LMDB 1.0.4 `mdb_load` into an empty `blockchain.lmdb` directory under a separate data directory. LMDB lock files are created by the respective engines. The newer loader can warn about the legacy `duplicates` keyword. Verify the actual `dupsort` and `dupfixed` flags in the resulting dump.
3. Before using the new directory, compare all named-table records and table flags by dumping it again with LMDB 1.0.4. Start the staged daemon against the new directory in isolation. Verify the expected chain tip and reopen it before switching over.
4. To roll back, stop the staged daemon and point the previous executable at the preserved previous-format directory. If the staged daemon advanced the chain, let the previous daemon replay or synchronize the intervening blocks and verify the tip and finality before serving clients.

The [storage check](check-storage.py) exercises the wrong-format refusal, checks both old LMDB files by SHA-256, compares the converted records and table flags, and verifies reopen and rollback. Use an isolated network namespace with loopback enabled. Arguments are the old and new `discreted` binaries, the old and new `mdb_dump` binaries, and the new `mdb_load` binary.

## Wallet seed compatibility probe

Compile [check-oqs.c](check-oqs.c) against both Core builds. Set `old` and `new` to the `external/liboqs` directories under the respective CMake build directories. Perform the fixture check in a scratch directory. The deterministic RNG is confined to this synthetic test process.

```sh
cc -O2 -I"$old/include" "$recipe/check-oqs.c" "$old/lib/liboqs.a" -lpthread -lm -o oqs-old
cc -O2 -I"$new/include" "$recipe/check-oqs.c" "$new/lib/liboqs.a" -lpthread -lm -o oqs-new
./oqs-old generate old-fixtures.bin
./oqs-new generate new-fixtures.bin
./oqs-new verify old-fixtures.bin
./oqs-old verify new-fixtures.bin
cmp old-fixtures.bin new-fixtures.bin
```
