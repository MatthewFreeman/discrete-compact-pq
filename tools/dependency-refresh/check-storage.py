#!/usr/bin/env python3
"""Exercise the LMDB version boundary with a disposable offline testnet."""
import argparse
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time
from urllib.request import urlopen


def port():
    with socket.socket() as stream:
        stream.bind(("127.0.0.1", 0))
        return stream.getsockname()[1]


def command(binary, directory, rpc_port):
    return [str(binary), "--data-dir", str(directory), "--testnet", "--no-console",
            "--connections", "0", "--hide-my-port", "--rpc-bind-ip", "127.0.0.1",
            "--rpc-bind-port", str(rpc_port), "--p2p-bind-ip", "127.0.0.1",
            "--p2p-bind-port", "0", "--log-file", str(directory / "daemon.log")]


@contextmanager
def started(binary, directory):
    directory.mkdir(exist_ok=True)
    rpc_port = port()
    with tempfile.TemporaryFile() as log:
        process = subprocess.Popen(command(binary, directory, rpc_port), stdout=log, stderr=subprocess.STDOUT)
        try:
            for _ in range(160):
                if process.poll() is not None:
                    log.seek(0)
                    raise RuntimeError(log.read().decode(errors="replace"))
                try:
                    with urlopen(f"http://127.0.0.1:{rpc_port}/getinfo", timeout=1) as response:
                        info = json.load(response)
                    if info["status"] == "OK" and info["height"] > 0:
                        ready = info["height"], info["top_block_hash"]
                        break
                except OSError:
                    pass
                time.sleep(0.25)
            else:
                raise RuntimeError("Daemon did not reach RPC readiness")
            yield ready
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
                try:
                    process.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise
            if process.returncode != 0:
                log.seek(0)
                raise RuntimeError(log.read().decode(errors="replace"))


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(*argv, **kwargs):
    return subprocess.run(argv, check=True, timeout=35, **kwargs)


def records(dump):
    # Environment-global tuning and page size may legitimately change.
    metadata = (b"mapsize=", b"mapaddr=", b"maxreaders=", b"db_pagesize=")
    return [line for line in dump.splitlines() if not line.startswith(metadata)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("previous_daemon", "upgraded_daemon", "previous_mdb_dump", "upgraded_mdb_dump", "upgraded_mdb_load"):
        parser.add_argument(name, type=lambda value: Path(value).resolve(strict=True))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="discrete-lmdb-check-") as directory:
        root = Path(directory)
        old, new = root / "old", root / "converted"
        old_db, new_db = old / "blockchain.lmdb", new / "blockchain.lmdb"
        with started(args.previous_daemon, old) as baseline:
            pass
        protected = {name: digest(old_db / name) for name in ("data.mdb", "lock.mdb")}
        with started(args.upgraded_daemon, root / "fresh") as fresh:
            if fresh != baseline:
                raise RuntimeError("Fresh directory did not start at the expected genesis")
        failed = subprocess.run(command(args.upgraded_daemon, old, port()), stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=25)
        if failed.returncode == 0 or b"LMDB 1.x could not open" not in failed.stdout:
            raise RuntimeError(f"Expected format guard, got:\n{failed.stdout.decode(errors='replace')}")
        if protected != {name: digest(old_db / name) for name in protected} or list(old.glob("blockchain.lmdb.*")):
            raise RuntimeError("Format refusal changed or moved the original database")
        before = run(args.previous_mdb_dump, "-a", old_db, stdout=subprocess.PIPE).stdout
        new_db.mkdir(parents=True)
        run(args.upgraded_mdb_load, new_db, input=before)
        copied = run(args.upgraded_mdb_dump, "-a", new_db, stdout=subprocess.PIPE).stdout
        if records(before) != records(copied):
            raise RuntimeError("Converted records or table flags differ")
        with started(args.upgraded_daemon, new) as migrated:
            if migrated != baseline:
                raise RuntimeError("Converted tip differs")
        with started(args.upgraded_daemon, new) as reopened:
            if reopened != baseline:
                raise RuntimeError("Reopened tip differs")
        with started(args.previous_daemon, old) as rolled_back:
            if rolled_back != baseline:
                raise RuntimeError("Rollback tip differs")
        print(json.dumps({"legacy_refused_without_changes": True,
                          "fresh_directory_boot": True, "converted_tables": before.count(b"database="),
                          "isolated_tip_height": baseline[0] - 1, "reopen_and_rollback": True}))


if __name__ == "__main__":
    main()
