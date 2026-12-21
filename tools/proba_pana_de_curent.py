"""
Proba de pană de curent peste coada agentului: synchronous=NORMAL față de FULL.

Ce reproduce:
    Codul real din services/event_spool.py, pe o bază SQLite deschisă printr-un
    VFS apsw care ține, pentru fiecare fișier, scrierile făcute după ultimul
    xSync. „Pana de curent” e imaginea durabilă a fișierelor: scrierile
    nesincronizate se anulează, iar rezultatul se copiază alături și se
    deschide cu sqlite3. E cazul cel mai rău, în care sistemul de operare nu
    apucase să scrie nimic din cache. O cădere doar a procesului nu pierde
    nimic în niciun mod: scrierile sunt deja la sistemul de operare.

Scenariul:
    3000 de evenimente adăugate, 2000 livrate și confirmate, încă 20 adăugate,
    apoi pana. Opțional (--server-store), agentul repornește pe imaginea de
    după pană și golește coada în depozitul real al serverului
    (edr-server/app/services/event_store.py), care primise deja cele 2000.

Abaterile de la agent:
    - locking_mode=EXCLUSIVE, ca WAL să nu ceară fișierul -shm prin VFS. Nu
      schimbă durabilitatea: sincronizarea depinde doar de synchronous.
    - Pragma synchronous din coadă e înlocuită cu modul cerut prin --mode.
      Coada folosește FULL; --mode NORMAL reproduce comportamentul de dinainte.

Rulare (cere `pip install -r requirements-dev.txt`, pentru apsw):
    python tools/proba_pana_de_curent.py --mode NORMAL --work /tmp/pana_normal
    python tools/proba_pana_de_curent.py --mode FULL --work /tmp/pana_full \\
        --server-store ../edr-server/app/services/event_store.py
"""

import argparse
import importlib.util
import json
import logging
import os
import shutil
import sqlite3
import sys
import uuid
from pathlib import Path

import apsw

AGENT_DIR = Path(__file__).resolve().parent.parent
# Coada importă services.reported_events, iar scriptul pornește din tools/.
sys.path.insert(0, str(AGENT_DIR))

# Un eveniment real din rularea r2, fără câmpurile adăugate de server (554 B).
TEMPLATE = {
    "agent_id": "endpoint01-f48903fd",
    "agent_instance_id": "7e549b7a-f583-452b-9361-b4342ba8e74b",
    "event_type": "file_created",
    "file_path": "E:\\EDR_Test\\sistem\\System32\\BCP47mrm.dll",
    "sha256": "2d635225a56479c5b074096338f3f43f622e92724c8a313089f2fc9a5f01f837",
    "hash_status": "ok",
    "file_size": 176784,
    "measurements": {"settle_wait_ms": 1154, "hash_duration_ms": 31},
    "disclosure": {"tier": "T0", "content_bytes": 0},
    "description": None,
    "occurred_at": "2026-11-23T20:38:26.881736+00:00",
}


class CrashVFS(apsw.VFS):
    def __init__(self):
        self.files = {}
        self.syncs = 0
        super().__init__("pana", "")

    def xOpen(self, name, flags):
        return CrashFile(self, name, flags)


class CrashFile(apsw.VFSFile):
    def __init__(self, vfs, name, flags):
        self.path = name.filename() if hasattr(name, "filename") else name
        existed = os.path.exists(self.path)
        super().__init__("", name, flags)
        self.vfs = vfs
        self.state = vfs.files.setdefault(
            self.path,
            {"undo": [], "synced_size": os.path.getsize(self.path) if existed else 0},
        )

    def _read_os(self, offset, size):
        with open(self.path, "rb") as handle:
            handle.seek(offset)
            return handle.read(size)

    def xWrite(self, data, offset):
        size = os.path.getsize(self.path)
        length = memoryview(data).nbytes
        old = self._read_os(offset, length) if offset < size else b""
        self.state["undo"].append((offset, old))
        return super().xWrite(data, offset)

    def xTruncate(self, newsize):
        size = os.path.getsize(self.path)
        if newsize < size:
            self.state["undo"].append((newsize, self._read_os(newsize, size - newsize)))
        return super().xTruncate(newsize)

    def xSync(self, flags):
        result = super().xSync(flags)
        self.state["undo"].clear()
        self.state["synced_size"] = os.path.getsize(self.path)
        self.vfs.syncs += 1
        return result


def durable_image(vfs, source, destination):
    """Fișierul așa cum ar fi rămas pe disc: scrierile nesincronizate anulate."""
    data = bytearray(Path(source).read_bytes())
    state = vfs.files[source]
    for offset, old in reversed(state["undo"]):
        if offset + len(old) > len(data):
            data.extend(b"\0" * (offset + len(old) - len(data)))
        data[offset:offset + len(old)] = old
    del data[state["synced_size"]:]
    Path(destination).write_bytes(bytes(data))


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"nu pot încărca {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    parser = argparse.ArgumentParser(description=(__doc__ or "").strip().splitlines()[0])
    parser.add_argument("--mode", choices=("NORMAL", "FULL"), required=True)
    parser.add_argument("--work", required=True, help="director de lucru, golit la pornire")
    parser.add_argument("--server-store", help="calea spre edr-server/app/services/event_store.py")
    args = parser.parse_args()
    logging.basicConfig(level=logging.ERROR)

    vfs = CrashVFS()

    class Connection:
        """Cât folosește EventSpool din sqlite3.Connection: tranzacție implicită la DML."""

        def __init__(self, path, **_):
            self.inner = apsw.Connection(str(path), vfs="pana")
            self.inner.execute("PRAGMA locking_mode=EXCLUSIVE")
            self.in_transaction = False

        def execute(self, sql, parameters=()):
            if sql.strip().upper().startswith("PRAGMA SYNCHRONOUS="):
                sql = f"PRAGMA synchronous={args.mode}"
            if sql.lstrip().split()[0].upper() in ("INSERT", "DELETE", "UPDATE") and not self.in_transaction:
                self.inner.execute("BEGIN")
                self.in_transaction = True
            return self.inner.execute(sql, parameters)

        def commit(self):
            if self.in_transaction:
                self.inner.execute("COMMIT")
                self.in_transaction = False

        def close(self):
            self.inner.close()

    class SqliteThroughVFS:
        Error = apsw.Error
        connect = staticmethod(lambda path, **kwargs: Connection(path, **kwargs))

    spool_source = AGENT_DIR / "services" / "event_spool.py"
    spool_module = load_module("event_spool_pana", spool_source)
    # Coada își ia sqlite3 din modulul ei; îl înlocuim acolo, nu global.
    setattr(spool_module, "sqlite3", SqliteThroughVFS)

    work = Path(args.work)
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    spool = spool_module.EventSpool(db_path=work / "event_spool.db")
    (synchronous_read,) = spool._connection.inner.execute("PRAGMA synchronous").fetchone()

    enqueued, acknowledged = [], set()

    def enqueue(count):
        for _ in range(count):
            payload = dict(TEMPLATE, client_event_id=str(uuid.uuid4()))
            spool.enqueue(payload)
            enqueued.append(payload["client_event_id"])

    def deliver(count):
        for row_id, payload in spool.peek_batch(count):
            acknowledged.add(payload["client_event_id"])
            spool.mark_sent(row_id)

    enqueue(3000)
    deliver(2000)
    enqueue(20)

    after = work / "dupa_pana"
    after.mkdir()
    for path in list(vfs.files):
        if os.path.exists(path):
            durable_image(vfs, path, after / Path(path).name)

    survivor = sqlite3.connect(after / "event_spool.db")
    left = {json.loads(p)["client_event_id"] for (p,) in survivor.execute("SELECT payload FROM event_spool")}
    integrity = survivor.execute("PRAGMA integrity_check").fetchone()[0]
    survivor.close()
    lost = [e for e in enqueued if e not in acknowledged and e not in left]

    report = {
        "mod": args.mode,
        "synchronous_citit": synchronous_read,
        "sincronizari": vfs.syncs,
        "adaugate": len(enqueued),
        "confirmate_de_server": len(acknowledged),
        "ramase_in_coada_dupa_pana": len(left),
        "pierdute_fara_urma": len(lost),
        "pierdute_din_ultimele_20": sum(1 for e in enqueued[-20:] if e in lost),
        "retrimise_ca_dubluri": len(left & acknowledged),
        "integrity_check": integrity,
    }

    if args.server_store:
        os.environ["EDR_SERVER_DB"] = str(work / "edr_server.db")
        store = load_module("event_store_pana", args.server_store)

        def to_server(client_event_id):
            store.insert_event(dict(
                TEMPLATE, client_event_id=client_event_id,
                run_id="proba-pana", received_at="2026-12-10T00:00:00Z",
            ))

        for client_event_id in enqueued:
            if client_event_id in acknowledged:
                to_server(client_event_id)

        restarted = load_module("event_spool_repornit", spool_source).EventSpool(
            db_path=after / "event_spool.db"
        )
        resent = 0
        while batch := restarted.peek_batch(100):
            for row_id, payload in batch:
                to_server(payload["client_event_id"])
                restarted.mark_sent(row_id)
                resent += 1
        restarted.close()

        server = sqlite3.connect(work / "edr_server.db")
        on_server = {r[0] for r in server.execute("SELECT client_event_id FROM events")}
        rows = server.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        report.update({
            "retrimise_dupa_repornire": resent,
            "randuri_pe_server": rows,
            "lipsa_de_pe_server": len(set(enqueued) - on_server),
            "dubluri_pe_server": rows - len(on_server),
        })

    print(json.dumps(report, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
