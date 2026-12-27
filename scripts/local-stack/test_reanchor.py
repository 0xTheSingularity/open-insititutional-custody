"""reanchor.py against a fake API on loopback: no install, no keys."""

import contextlib
import importlib.util
import io
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from unittest import mock

spec = importlib.util.spec_from_file_location("reanchor", os.path.join(os.path.dirname(__file__), "reanchor.py"))
assert spec and spec.loader
reanchor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reanchor)

TOKEN = "fake-bearer-token-0123456789"
SOL = "solana-profile"


def address(profile: str, wallet: str) -> dict[str, Any]:
    return {"address": {"chain_profile_id": profile, "network_id": f"net-{profile}", "chain_wallet_id": wallet, "address_display": f"addr-{wallet}"}}


class Fake:
    """The routes the script uses; a test changes the fields."""

    def __init__(self) -> None:
        self.supported = [SOL]
        self.enrollments = [address("evm-profile", "wallet-evm"), address(SOL, "wallet-sol")]
        self.chain, self.journal = 1500, 500
        self.state: dict[str, Any] = {"active": {}}
        # One entry per export read; the last repeats.
        self.views: list[tuple[int, int] | None] = [(1500, 500)]
        self.refusals: list[tuple[int, str]] = []
        self.posts: list[tuple[str, dict[str, Any]]] = []

    def export(self) -> dict[str, Any]:
        view = self.views.pop(0) if len(self.views) > 1 else self.views[0]
        checkpoints, cases = [], {}
        # Newest first, so list order cannot pass for age.
        for number, balances in ((10, view), (9, (7, 1))):
            chain, journal = balances or (500, 500)
            row = {"chain_wallet_id": "wallet-sol", "asset_id": "sol", "chain_balance": str(chain), "journal_balance": str(journal), "journal_shortfall": "0"}
            checkpoints.append({"body": {"checkpoint_id": f"checkpoint-{number}", "chain_profile_id": SOL, "balances": [row]}})
            if chain != journal:
                cases[f"case-{number}"] = {"case_id": f"case-{number}", "state": "open", "chain_profile_id": SOL, "checkpoint_id": f"checkpoint-{number}", "chain_wallet_id": "wallet-sol", "asset_id": "sol", "amount_base_units": str(abs(chain - journal))}
        return {"operations": {"enrollments": {str(i): e for i, e in enumerate(self.enrollments)}, "checkpoints": checkpoints, "cases": cases}}

    def answer(self, path: str, body: dict[str, Any] | None) -> tuple[int, Any]:
        if body is not None:
            self.posts.append((path, body))
        if path == "/local/v1/catalog":
            return 200, {"reanchorable_profiles": self.supported}
        if path == "/v1/export":
            return 200, self.export()
        if path == "/local/v1/status":
            return 200, {}
        if path == "/v1/reconciliation/reanchor":
            row = {"chain_wallet_id": "wallet-sol", "asset_id": "sol", "chain_balance": str(self.chain), "journal_balance": str(self.journal)}
            return 200, {"proposal_id": "p1", "change": {"reanchor": {"reanchor": {"last_scanned": [8, []], "new_anchor": [16, []], "balances": [row]}}}}
        if path == "/local/v1/reanchors/p1/approve":
            return 200, {"state": self.state}
        if path.startswith("/local/v1/cases/"):
            if self.refusals:
                status, code = self.refusals.pop(0)
                return status, {"code": code}
            return 200, "journal-2"
        return 404, {"code": "NOT_FOUND"}

    def signed(self) -> list[tuple[str, dict[str, Any]]]:
        return [(p, b) for p, b in self.posts if "/approve" in p or "/correct" in p]


class ReanchorTest(unittest.TestCase):
    def setUp(self) -> None:
        fake = self.fake = Fake()

        class Handler(BaseHTTPRequestHandler):
            def reply(self, body: dict[str, Any] | None) -> None:
                status, value = fake.answer(self.path, body) if self.headers["Authorization"] == f"Bearer {TOKEN}" else (401, {})
                self.send_response(status)
                self.end_headers()
                self.wfile.write(json.dumps(value).encode())

            def do_GET(self) -> None:
                self.reply(None)

            def do_POST(self) -> None:
                self.reply(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))

            def log_message(self, *_: Any) -> None:
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        install = tempfile.TemporaryDirectory()
        self.addCleanup(install.cleanup)
        self.install = install.name
        os.mkdir(os.path.join(self.install, "handoff"))
        with open(os.path.join(self.install, "handoff", "administrator.json"), "w", encoding="utf-8") as f:
            json.dump({"token": TOKEN}, f)
        env = mock.patch.dict(os.environ, {"OIC_API_PORT": str(server.server_address[1]), "http_proxy": "http://127.0.0.1:1"})
        fast = mock.patch.multiple(reanchor, SCAN_WAIT_SECONDS=0, POLL_SECONDS=0)
        for patch in (env, fast, mock.patch.object(reanchor.time, "sleep")):
            patch.start()
            self.addCleanup(patch.stop)

    def run_script(self, answers: list[str], *args: str) -> tuple[object, str]:
        """Exit code (0, a number or the exit message) and everything printed."""
        out = io.StringIO()
        questions: list[str] = []

        def typed(question: str) -> str:
            questions.append(question)
            if not answers:
                raise EOFError
            return answers.pop(0)

        code: object = 0
        with mock.patch("builtins.input", typed), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try:
                reanchor.main([self.install, *args])
            except SystemExit as e:
                code = e.code
        text = "\n".join([out.getvalue(), *questions, str(code)])
        self.assertNotIn(TOKEN, text)
        return code, text

    def test_bad_arguments(self) -> None:
        for args in (["--nonsense"], ["extra"]):
            self.assertEqual(self.run_script([], *args)[0], 2, args)
        self.install = os.path.join(self.install, "missing")
        self.assertIn("Cannot read the administrator credential", str(self.run_script([])[0]))
        self.assertEqual(self.fake.posts, [])

    def test_empty_answer_signs_nothing(self) -> None:
        for answers in ([""], ["gone", ""], ["gone", "1000", ""], []):
            code, _ = self.run_script(list(answers))
            self.assertIn("nothing was signed", str(code), answers)
        self.assertEqual(self.fake.signed(), [])
        code, _ = self.run_script(["1000", ""], "--correct")
        self.assertIn("nothing was signed", str(code))
        self.assertEqual(self.fake.signed(), [])

    def test_sends_what_was_typed_with_its_direction(self) -> None:
        code, text = self.run_script(["gone", "999", "gone again", "1000", "missed"])
        self.assertEqual(code, 0, text)
        self.assertIn("the chain holds 1000 MORE than the journal", text)
        self.assertIn(f"network net-{SOL}, wallet wallet-sol, address addr-wallet-sol", text)
        self.assertEqual(
            self.fake.signed(),
            [
                ("/local/v1/reanchors/p1/approve", {"reason": "gone again", "differences": [{"chain_wallet_id": "wallet-sol", "asset_id": "sol", "chain_has": "more", "amount": "999"}]}),
                # checkpoint-10, listed before checkpoint-9.
                ("/local/v1/cases/case-10/correct", {"reason": "missed", "chain_has": "more", "amount": "1000"}),
            ],
        )

    def test_chain_holding_less_is_said_and_sent(self) -> None:
        self.fake.chain, self.fake.views = 100, [(100, 500)]
        _, text = self.run_script(["gone", "400", "gone", "400", "paid"])
        self.assertIn("the chain holds 400 LESS than the journal", text)
        self.assertEqual([b.get("chain_has") or b["differences"][0]["chain_has"] for _, b in self.fake.signed()], ["less", "less"])

    def test_right_profile_whatever_the_wallet_order(self) -> None:
        for _ in range(2):
            self.fake.posts.clear()
            self.run_script(["gone", "1000", "gone", "1000", "why"])
            self.assertEqual(self.fake.posts[0], ("/v1/reconciliation/reanchor", {"chain_profile_id": SOL, "reason": "gone"}))
            self.fake.enrollments.reverse()

    def test_missing_or_ambiguous_profile_is_refused(self) -> None:
        self.fake.supported = []
        self.assertIn("nothing was proposed", str(self.run_script(["gone"])[0]))
        self.fake.supported = [SOL]
        self.assertIn("nothing was proposed", str(self.run_script(["gone"], "--profile", "evm-profile")[0]))
        self.fake.supported = [SOL, "evm-profile"]
        self.assertIn("nothing was proposed", str(self.run_script(["neither"])[0]))
        self.assertIn("nothing was signed", str(self.run_script([""])[0]))
        self.assertEqual(self.fake.posts, [])
        self.run_script([SOL, "gone"])
        self.assertEqual(self.fake.posts[0][1]["chain_profile_id"], SOL)

    def test_equal_balances_ask_no_amount(self) -> None:
        self.fake.chain = 500
        code, text = self.run_script(["gone", "gone"])
        self.assertEqual(code, 0, text)
        self.assertNotIn("Type the difference", text)
        self.assertEqual(self.fake.signed(), [("/local/v1/reanchors/p1/approve", {"reason": "gone", "differences": []})])

    def test_proposal_not_active_exits_non_zero(self) -> None:
        self.fake.state = {"rejected": {"reason": "a balance changed"}}
        code, _ = self.run_script(["gone", "1000", "gone"])
        self.assertIn("a balance changed", str(code))
        self.assertEqual(len(self.fake.signed()), 1)

    def test_refused_exits_non_zero(self) -> None:
        self.fake.refusals = [(400, "INVALID_REQUEST")]
        code, _ = self.run_script(["1", "why"], "--correct")
        self.assertIn("Refused", str(code))
        self.assertIn("INVALID_REQUEST", str(code))

    def test_no_server_exits_non_zero(self) -> None:
        os.environ["OIC_API_PORT"] = "1"
        self.assertIn("no usable answer", str(self.run_script([])[0]))

    def test_stale_evidence_is_retried(self) -> None:
        self.fake.refusals = [(503, "STALE_EVIDENCE")]
        code, text = self.run_script(["1000", "why"], "--correct")
        self.assertEqual(code, 0, text)
        self.assertEqual(len(self.fake.signed()), 2)

    def test_stale_evidence_gives_up_timed_from_the_first_attempt(self) -> None:
        self.fake.refusals = [(503, "STALE_EVIDENCE")] * 100
        clock = [0.0]

        def monotonic() -> float:
            clock[0] += 40.0
            return clock[0]

        with mock.patch.object(reanchor.time, "monotonic", monotonic):
            code, _ = self.run_script(["1000", "why"], "--correct")
        self.assertIn("STALE_EVIDENCE", str(code))
        # 90 s from the first attempt at 40 s a look: the attempt and two more.
        self.assertEqual(len(self.fake.signed()), 3)

    def test_changed_amount_or_direction_stops(self) -> None:
        for later, now in (((1700, 500), "1200 MORE"), ((500, 1500), "1000 LESS")):
            self.fake.views = [(1500, 500), later]
            code, _ = self.run_script(["1000", "why"], "--correct")
            self.assertIn(f"now the chain holds {now}", str(code))
        self.assertEqual(self.fake.signed(), [])

    def test_vanished_case_signs_nothing(self) -> None:
        self.fake.views = [(1500, 500), None]
        code, text = self.run_script(["1000", "why"], "--correct")
        self.assertEqual(code, 0)
        self.assertIn("The difference is gone", text)
        self.assertEqual(self.fake.signed(), [])

    def test_no_open_case_ends_cleanly(self) -> None:
        self.fake.views = [None]
        # checkpoint-9 still has an open case; only the newest counts.
        code, text = self.run_script([], "--correct")
        self.assertEqual(code, 0, text)
        self.assertIn("No open difference case", text)


if __name__ == "__main__":
    unittest.main()
