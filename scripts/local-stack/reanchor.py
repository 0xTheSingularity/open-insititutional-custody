#!/usr/bin/env python3
"""Restart a stuck Solana/Singularity scan, then book what it skipped.

    reanchor.py INSTALL_DIRECTORY [--profile ID]   re-anchor, then correct
    reanchor.py INSTALL_DIRECTORY --correct        only correct open difference cases

For an install on this machine that keeps development administrator keys: the
server signs with them only after you type the reason and each amount back.
Amounts are base units (lamports). The API port is OIC_API_PORT (8787).

Test: python3 -m unittest discover -s scripts/local-stack -p 'test_reanchor.py'
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Literal

SCAN_WAIT_SECONDS = 90
STALE_RETRY_SECONDS = 90
POLL_SECONDS = 5

ChainHas = Literal["more", "less"]


class Refused(Exception):
    """The server's OicError body, or no usable answer."""


class Api:
    def __init__(self, install: str) -> None:
        try:
            with open(os.path.join(install, "handoff", "administrator.json"), encoding="utf-8") as f:
                self.token: str = json.load(f)["token"]
        except (OSError, ValueError, KeyError) as e:
            sys.exit(f"Cannot read the administrator credential of {install} ({type(e).__name__}).")
        self.base = f"http://127.0.0.1:{int(os.environ.get('OIC_API_PORT', '8787'))}"
        # No proxy from the environment may see the bearer token.
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def call(self, path: str, body: dict[str, Any] | None = None) -> Any:
        request = urllib.request.Request(
            self.base + path,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
        )
        try:
            with self.opener.open(request, timeout=120) as reply:
                return json.load(reply)
        except urllib.error.HTTPError as e:
            raise Refused(f"{path}: {e.code} {e.read().decode(errors='replace')}") from e
        except (OSError, ValueError) as e:
            # The type only: a header error's message would repeat the token.
            raise Refused(f"{path}: no usable answer from {self.base} ({type(e).__name__})") from e


def ask(question: str) -> str:
    try:
        answer = input(f"{question}: ").strip()
    except (EOFError, KeyboardInterrupt):
        answer = ""
    if not answer:
        sys.exit("Nothing typed; nothing was signed.")
    return answer


def words(chain_has: ChainHas, amount: int) -> str:
    return f"the chain holds {amount} {chain_has.upper()} than the journal"


def enrolled(api: Api) -> list[dict[str, Any]]:
    """Every custody address the server watches."""
    return [e["address"] for e in api.call("/v1/export")["operations"]["enrollments"].values() if e["address"]["chain_wallet_id"]]


def show(addresses: list[dict[str, Any]]) -> None:
    for a in addresses:
        print(f"  {a['chain_profile_id']}: network {a['network_id']}, wallet {a['chain_wallet_id']}, address {a['address_display']}")


def choose_profile(api: Api, wanted: str | None) -> str:
    supported: list[str] = api.call("/local/v1/catalog").get("reanchorable_profiles") or []
    addresses = [a for a in enrolled(api) if a["chain_profile_id"] in supported]
    watched = sorted({a["chain_profile_id"] for a in addresses})
    if not watched:
        sys.exit("No watched wallet is on a chain that can be re-anchored; nothing was proposed.")
    print("Chains that can be re-anchored:")
    show(addresses)
    if wanted is None:
        wanted = watched[0] if len(watched) == 1 else ask("Type the chain profile to re-anchor")
    if wanted not in watched:
        sys.exit(f"{wanted} is not one of {', '.join(watched)}; nothing was proposed.")
    return wanted


def reanchor(api: Api, wanted: str | None) -> tuple[str, bool]:
    """Returns the profile and whether a difference is left to correct."""
    profile = choose_profile(api, wanted)
    reason = ask("Why is history being skipped")
    proposal = api.call("/v1/reconciliation/reanchor", {"chain_profile_id": profile, "reason": reason})
    facts = proposal["change"]["reanchor"]["reanchor"]
    print(f"\n{profile}: last scanned slot {facts['last_scanned'][0]}; new anchor slot {facts['new_anchor'][0]}.")
    print("Nothing in between will ever be scanned.\n")
    differences = []
    for row in facts["balances"]:
        chain, journal = int(row["chain_balance"]), int(row["journal_balance"])
        print(f"{row['chain_wallet_id']} {row['asset_id']}: chain {chain}, journal {journal}")
        if chain != journal:
            chain_has: ChainHas = "more" if chain > journal else "less"
            print(f"  {words(chain_has, abs(chain - journal))}.")
            differences.append({
                "chain_wallet_id": row["chain_wallet_id"],
                "asset_id": row["asset_id"],
                "chain_has": chain_has,
                "amount": ask(f"Type the difference for {row['asset_id']}"),
            })
    done = api.call(
        f"/local/v1/reanchors/{proposal['proposal_id']}/approve",
        {"reason": ask("Type the reason again"), "differences": differences},
    )
    if "active" not in done["state"]:
        sys.exit(f"Not applied: {json.dumps(done['state'])}")
    print("Re-anchored. The journal is unchanged.")
    return profile, bool(differences)


def checkpoint_number(checkpoint_id: str) -> int:
    """Ids are `checkpoint-N`, N counting up with every checkpoint."""
    return int(checkpoint_id.rsplit("-", 1)[1])


def open_cases(api: Api, profile: str | None) -> list[dict[str, Any]]:
    """Open difference cases of each profile's newest checkpoint, with their direction."""
    api.call("/local/v1/status")
    export = api.call("/v1/export")["operations"]
    newest: dict[str, dict[str, Any]] = {}
    for checkpoint in export["checkpoints"]:
        body = checkpoint["body"]
        held = newest.get(body["chain_profile_id"])
        if held is None or checkpoint_number(body["checkpoint_id"]) > checkpoint_number(held["checkpoint_id"]):
            newest[body["chain_profile_id"]] = body
    cases = []
    for case in export["cases"].values():
        body = newest.get(case["chain_profile_id"])
        if case["state"] != "open" or body is None or case.get("checkpoint_id") != body["checkpoint_id"]:
            continue
        if profile not in (None, case["chain_profile_id"]):
            continue
        row = next(b for b in body["balances"] if b["chain_wallet_id"] == case["chain_wallet_id"] and b["asset_id"] == case["asset_id"])
        # As the server computes it: a journal shortfall counts as money the chain holds.
        less = not int(row["journal_shortfall"]) and int(row["chain_balance"]) < int(row["journal_balance"])
        cases.append({**case, "chain_has": "less" if less else "more"})
    return cases


def sign_correction(api: Api, profile: str | None, shown: dict[str, Any], amount: str, reason: str) -> None:
    """Sign the case now open for `shown`'s wallet and asset, only if it still
    says what the operator read."""
    deadline = time.monotonic() + STALE_RETRY_SECONDS
    while True:
        # A scan may have published a newer checkpoint while you typed.
        case = next(
            (c for c in open_cases(api, profile) if (c["chain_profile_id"], c["chain_wallet_id"], c["asset_id"]) == (shown["chain_profile_id"], shown["chain_wallet_id"], shown["asset_id"])),
            None,
        )
        if case is None:
            print("The difference is gone; nothing was signed.")
            return
        now, before = int(case["amount_base_units"]), int(shown["amount_base_units"])
        if (now, case["chain_has"]) != (before, shown["chain_has"]):
            sys.exit(f"The difference changed: now {words(case['chain_has'], now)} (was {before} {shown['chain_has']}). Nothing was signed; run with --correct.")
        try:
            entry = api.call(f"/local/v1/cases/{case['case_id']}/correct", {"reason": reason, "chain_has": case["chain_has"], "amount": amount})
        except Refused as e:
            if "STALE_EVIDENCE" not in str(e) or time.monotonic() >= deadline:
                raise
            time.sleep(1)
            continue
        print(f"Booked: {entry}")
        return


def correct(api: Api, profile: str | None) -> None:
    deadline = time.monotonic() + SCAN_WAIT_SECONDS
    while not (cases := open_cases(api, profile)):
        if time.monotonic() >= deadline:
            print("No open difference case. If balances differ, check /local/v1/status for a scan error.")
            return
        time.sleep(POLL_SECONDS)
    addresses = enrolled(api)
    for case in cases:
        print()
        show([a for a in addresses if (a["chain_profile_id"], a["chain_wallet_id"]) == (case["chain_profile_id"], case["chain_wallet_id"])])
        print(f"{case['asset_id']}: {words(case['chain_has'], int(case['amount_base_units']))}.")
        amount = ask("Type the difference to sign its correction")
        sign_correction(api, profile, case, amount, ask("Why"))


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="reanchor.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("install", help="install directory, the one holding handoff/")
    parser.add_argument("--profile", help="chain profile to act on")
    parser.add_argument("--correct", action="store_true", help="only correct open difference cases")
    args = parser.parse_args(argv)
    api = Api(args.install)
    try:
        if args.correct:
            correct(api, args.profile)
            return
        profile, differs = reanchor(api, args.profile)
        if differs:
            correct(api, profile)
    except Refused as e:
        sys.exit(f"Refused: {e}")


if __name__ == "__main__":
    main()
