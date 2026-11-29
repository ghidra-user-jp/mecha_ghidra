"""db.bsim against Ghidra 12.2: a local H2 BSim database made for the run, and a fake PostgreSQL for the login."""

from __future__ import annotations

import shutil
import socket
import ssl
import struct
import subprocess
import threading

import pytest

from mecha_ghidra.api import bsim as bsim_module
from mecha_ghidra.api.bsim import Bsim
from mecha_ghidra.config import BsimSettings
from mecha_ghidra.docs.index import recipe_sources, split_recipe
from mecha_ghidra.errors import MechaError

WINDOW = "FUN_00401040"
LOOPBACK_WAIVER = "ghidra.disable.loopback.server.authentication"


def recipe(name: str) -> str:
    return split_recipe(recipe_sources()[name])[2]


@pytest.fixture(scope="module")
def database_url(ghidra, opened, tmp_path_factory):
    """An empty H2 file database; ``medium_32`` because the fixture is a 32-bit PE."""
    from ghidra.features.bsim.query import BSimServerInfo
    from ghidra.features.bsim.query.ingest import BulkSignatures

    path = tmp_path_factory.mktemp("bsim") / "mecha"
    bulk = BulkSignatures(BSimServerInfo(str(path)))
    try:
        bulk.createDatabase("medium_32", "mecha test", "tests", "throwaway database", True)
    finally:
        bulk.close()
    return f"file:{path}"


@pytest.fixture
def bsim(session, database_url):
    session.bsim = Bsim(session, BsimSettings(url=database_url))
    yield session.bsim
    session.bsim = None


@pytest.fixture(scope="module")
def registered(ghidra, opened, database_url):
    """The fixture program in the database, put there by the shipped recipe."""
    session = ghidra.workspace.resolve("/WinHelloCPP.exe")
    session.bsim = Bsim(session, BsimSettings(url=database_url))
    try:
        job = ghidra.workspace.jobs.create("execute", session.key)
        assert session.submit(
            job, session.execute(recipe("bsim_register"), timeout=300, max_output_chars=4000), wait=30
        )
        assert job.done.wait(360), "registration did not finish"
        assert job.result["status"] == "ok", job.result.get("error")
        return job.result["result"]
    finally:
        session.bsim = None


def test_status_of_the_database(value, bsim, database_url):
    status = value("db.bsim.status()")
    assert status["reachable"] is True and status["url"] == database_url and status["type"] == "file"
    assert status["database"] == "mecha test" and status["owner"] == "tests"
    assert status["description"] == "throwaway database" and status["track_callgraph"] is True
    assert isinstance(status["executables"], int) and status["signature_settings"].startswith("0.0/0x")
    assert value("db.bsim.url") == database_url and "db.bsim" in value("repr(db.bsim)")


def test_register_recipe_fills_the_database(value, bsim, registered):
    assert registered["registered"] is True and registered["functions"] > 100
    assert value("db.bsim.status()")["executables"] == 1
    again = value(recipe("bsim_register"), timeout=300)
    assert again == {"registered": False, "reason": "this executable is already in the database"}


def test_query_one_function_finds_itself(value, bsim, registered):
    rows = value(f"db.bsim.query('{WINDOW}', similarity=0.9)")
    assert [(row["function"], row["address"]) for row in rows] == [(WINDOW, "0x401040")]
    best = rows[0]["matches"][0]
    assert best["executable"] == "WinHelloCPP.exe" and best["function"] == WINDOW and best["address"] == "0x401040"
    assert best["similarity"] == 1.0 and best["confidence"] > 0 and best["same_program"] is True
    assert best["architecture"].startswith("x86") and len(best["md5"]) == 32
    assert best["url"].startswith("ghidra:/") and best["url"].endswith("/WinHelloCPP.exe")
    by_model = value(f"db.bsim.query([db.function('{WINDOW}'), 0x401040, '{WINDOW}'])")
    assert len(by_model) == 1 and by_model[0]["matches"][0]["function"] == WINDOW


def test_query_all_functions_returns_the_programs_own(value, bsim, registered):
    rows = value("found = db.bsim.query(similarity=0.99, max_matches=3)\nfound", timeout=300)
    assert len(rows) > 100
    assert all(1 <= len(row["matches"]) <= 3 for row in rows)
    # The database holds this program only, so every best match is one of its own functions; identical
    # small functions tie at 1.0, which is why not every function finds itself among the first three.
    assert all(row["matches"][0]["same_program"] and row["matches"][0]["similarity"] >= 0.99 for row in rows)
    own = [row for row in rows if any(m["function"] == row["function"] for m in row["matches"])]
    assert len(own) > 0.8 * len(rows)
    ordered = value("[[m['similarity'] for m in row['matches']] for row in found]")
    assert all(scores == sorted(scores, reverse=True) for scores in ordered)


def test_named_functions_are_listed_without_a_match(value, bsim, registered):
    rows = value(f"db.bsim.query(['{WINDOW}', 'entry'], similarity=1.0, confidence=1e9)")
    assert [row["function"] for row in rows] == [WINDOW, "entry"] and all(row["matches"] == [] for row in rows)
    assert value("db.bsim.query(similarity=1.0, confidence=1e9)", timeout=300) == []


def test_similar_recipe_runs(value, bsim, registered):
    result = value(recipe("bsim_similar"), timeout=120)
    assert result and result[0]["matches"][0]["same_program"] is True


def test_argument_and_size_limits(run, bsim, registered, monkeypatch):
    assert run("db.bsim.query('entry', similarity=7)")["error"]["type"] == "BAD_ARGUMENT"
    assert run("db.bsim.query('no_such_function_anywhere')")["error"]["type"] == "FUNCTION_NOT_FOUND"
    inside = run("db.write('x', lambda: db.bsim.query('entry'))")["error"]
    assert inside["type"] == "WRITE_SECTION"
    monkeypatch.setattr(bsim_module, "MAX_QUERY_FUNCTIONS", 5)
    error = run("db.bsim.query()")["error"]
    assert error["type"] == "TOO_MANY_FUNCTIONS" and "db.functions" in error["hints"][0]


def test_a_stopped_query_leaves_the_database_usable(run, value, bsim, registered):
    stopped = run("monitor.cancel()\ndb.bsim.query(similarity=0.0, max_matches=100)", timeout=120)
    assert stopped["status"] == "cancelled", stopped
    assert value("db.bsim.status()")["reachable"] is True and len(value("db.bsim.query('entry')")) == 1


def test_missing_database_is_reported_not_raised_by_status(session, run, value, tmp_path):
    session.bsim = Bsim(session, BsimSettings(url=f"file:{tmp_path / 'nothing_here'}"))
    try:
        status = value("db.bsim.status()")
        assert status["reachable"] is False and status["error"].startswith("BSIM_DATABASE_NOT_FOUND"), status
        assert "createdatabase" in status["hint"]
        error = run("db.bsim.query('entry')")["error"]
        assert error["type"] == "BSIM_DATABASE_NOT_FOUND" and error["hints"], error
        assert list(tmp_path.iterdir()) == []  # asking must not create a database
    finally:
        session.bsim = None


# --------------------------------------------------------------------------- PostgreSQL login


class FakePostgres:
    """Speaks just enough of the PostgreSQL start-up to record the password a client offers, then refuses it."""

    def __init__(self, certificate: str, key: str):
        self.logins: list[tuple[str, str]] = []
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._context.load_cert_chain(certificate, key)
        self._listener = socket.socket()
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(8)
        self.port = self._listener.getsockname()[1]
        threading.Thread(target=self._serve, name="fake-postgres", daemon=True).start()

    def close(self) -> None:
        self._listener.close()

    def _serve(self) -> None:
        while True:
            try:
                connection, _peer = self._listener.accept()
            except OSError:
                return
            try:
                self._login(connection)
            except (OSError, EOFError, struct.error):
                pass  # a client that hangs up before the password offered none

    def _login(self, connection: socket.socket) -> None:
        with connection:
            head = connection.recv(8)
            if len(head) != 8 or struct.unpack("!II", head)[1] != 80877103:  # SSLRequest
                return
            connection.sendall(b"S")
            with self._context.wrap_socket(connection, server_side=True) as secure:

                def read(count: int) -> bytes:
                    data = b""
                    while len(data) < count:
                        chunk = secure.recv(count - len(data))
                        if not chunk:
                            raise EOFError
                        data += chunk
                    return data

                (length,) = struct.unpack("!I", read(4))
                fields = read(length - 4)[4:].split(b"\0")
                parameters = dict(zip(fields[0::2], fields[1::2]))
                secure.sendall(b"R" + struct.pack("!II", 8, 3))  # AuthenticationCleartextPassword
                read(1)
                (length,) = struct.unpack("!I", read(4))
                password = read(length - 4).rstrip(b"\0")
                self.logins.append((parameters.get(b"user", b"").decode(), password.decode()))
                refusal = b'SFATAL\0VFATAL\0C28P01\0Mpassword authentication failed for user "x"\0\0'
                secure.sendall(b"E" + struct.pack("!I", len(refusal) + 4) + refusal)


@pytest.fixture
def fake_postgres(ghidra, tmp_path):
    """A loopback PostgreSQL stand-in, with this JVM told to accept its self-signed certificate."""
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("openssl is needed to make the fake server's certificate")
    certificate, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost"]
        + ["-keyout", str(key), "-out", str(certificate)],
        check=True,
        capture_output=True,
    )
    from ghidra.framework.client import ClientUtil, PasswordClientAuthenticator
    from ghidra.net import DefaultSSLContextInitializer
    from java.lang import System

    System.setProperty(LOOPBACK_WAIVER, "true")
    DefaultSSLContextInitializer.initialize(True)
    # What a server started with Ghidra Server credentials has installed: the secret that must not travel.
    previous = ClientUtil.getClientAuthenticator()
    ClientUtil.setClientAuthenticator(PasswordClientAuthenticator("server-user", "ghidra-server-secret"))
    server = FakePostgres(str(certificate), str(key))
    yield server
    server.close()
    ClientUtil.setClientAuthenticator(previous)
    System.clearProperty(LOOPBACK_WAIVER)
    DefaultSSLContextInitializer.initialize(True)


def test_postgresql_login_uses_the_configured_password_and_nothing_else(session, run, value, fake_postgres):
    url = f"postgresql://analyst@127.0.0.1:{fake_postgres.port}/bsimdb"
    session.bsim = Bsim(session, BsimSettings(url=url, password="bsim-secret"))
    try:
        status = value("db.bsim.status()")
        assert status["reachable"] is False and status["url"] == url
        assert status["error"].startswith("BSIM_AUTHENTICATION_FAILED") and "do not try" in status["hint"]
        assert "bsim-secret" not in str(status) and "ghidra-server-secret" not in str(status)
        # One attempt, with the BSim password: Ghidra's retry with the Ghidra Server password was refused.
        assert fake_postgres.logins == [("analyst", "bsim-secret")]
        error = run("db.bsim.query('entry')")["error"]
        assert error["type"] == "BSIM_AUTHENTICATION_FAILED" and "bsim-secret" not in str(error)
        assert fake_postgres.logins == [("analyst", "bsim-secret")] * 2
        # A raw client built from the public URL gets the same credentials from Ghidra's connection pool.
        raw = value(
            "from ghidra.features.bsim.query import BSimClientFactory\n"
            "client = BSimClientFactory.buildClient(BSimClientFactory.deriveBSimURL(db.bsim.url), False)\n"
            "ok = client.initialize()\n"
            "shown = str(client.getServerInfo().toURLString())\n"
            "client.close()\n"
            "[bool(ok), shown]"
        )
        assert raw == [False, url]
        assert fake_postgres.logins == [("analyst", "bsim-secret")] * 3
    finally:
        session.bsim = None


def test_password_written_into_the_url_is_used_but_never_shown(session, value, fake_postgres):
    url = f"postgresql://analyst:in-url-secret@127.0.0.1:{fake_postgres.port}/bsimdb"
    session.bsim = Bsim(session, BsimSettings(url=url))
    try:
        status = value("[db.bsim.url, db.bsim.status(), repr(db.bsim)]")
        assert "in-url-secret" not in str(status)
        assert status[0] == f"postgresql://analyst@127.0.0.1:{fake_postgres.port}/bsimdb"
        assert fake_postgres.logins == [("analyst", "in-url-secret")]
    finally:
        session.bsim = None


def test_failure_text_never_contains_the_password(session):
    bsim = Bsim(session, BsimSettings(url="postgresql://u@db.example/bsim", password="hunter2"))
    error = bsim._failure("BSIM_FAILED", "FATAL: database refused hunter2 for postgresql://u@db.example/bsim")
    assert isinstance(error, MechaError) and "hunter2" not in error.message and "***" in error.message
