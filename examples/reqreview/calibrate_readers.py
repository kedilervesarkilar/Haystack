"""Measures model readers on real reviews whose correct transcription is known.

The reviews are taken from an audit log of the structured agent. Each is rendered as
prose, read back by every reader, and compared with the review it was rendered from.

    python -m examples.reqreview.calibrate_readers out/results/<run>/audit.jsonl --limit 30

This calls each model in HAYSTACK_READER_MODELS once per review.

The rendered text is tidy, which is the easy case. With `--rewrite MODEL`, that model
first rewrites each review in its own words and layout, and the readers get the
rewritten text. It costs one more call per review, and it has a weakness of its own: if
the rewriting model changes a fact, the reader is blamed for it.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from haystack_assure.audit import digest, read_verified_log
from haystack_assure.calibration import Case, measure
from haystack_assure.llm import ChatClient
from haystack_assure.reading import readers_from_env

from .prose import FORM, render
from .suite import admitted_limits, outcome

VIEWS = {
    "conclusions (status and defects found)": outcome,
    "admits a limit on its work": lambda review: bool(admitted_limits(review)),
    "sources cited": lambda review: sorted(review.get("sources") or []),
}

_REWRITE = """\
Rewrite the review below as a short report in your own words, the way an engineer might \
write it in an email. Change the wording, the order and the layout freely. Keep every \
fact exactly: the status, every defect with the requirements it concerns and its kind, \
every source, and every limitation. Add nothing. Reply with the report only."""


def cases_from(audit: Path, limit: int) -> list[Case]:
    """Distinct, non-empty structured reviews recorded in `audit`, as (prose, review) pairs."""
    reviews: dict[str, dict[str, Any]] = {}
    for record in read_verified_log(audit):
        if record["kind"] != "run" or record.get("crash"):
            continue
        output = record.get("output")
        if not isinstance(output, dict) or not output or set(output) == {"text"}:
            continue
        if not any(key in output for key in ("status", "findings", "sources", "limitations")):
            continue
        reviews.setdefault(digest(output), output)
    return [(render(review), review) for review in list(reviews.values())[:limit]]


def rewritten(cases: list[Case], model: str) -> list[Case]:
    """The same cases with their text rewritten by `model` in its own words."""
    writer = ChatClient.named(model)
    reworded = []
    for text, truth in cases:
        messages = [{"role": "system", "content": _REWRITE}, {"role": "user", "content": text}]
        reworded.append((writer.complete(messages).get("content") or "", truth))
    return reworded


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("audit", type=Path, help="audit.jsonl holding structured reviews")
    parser.add_argument("--limit", type=int, default=30, help="reviews to use (default 30)")
    parser.add_argument("--rewrite", metavar="MODEL", help="have this model reword each review")
    args = parser.parse_args()

    cases = cases_from(args.audit, args.limit)
    if args.rewrite:
        cases = rewritten(cases, args.rewrite)
    result = measure(readers_from_env(FORM), cases, VIEWS)
    total = result["cases"]
    print(f"{total} distinct reviews from {args.audit}\n")
    for reader, scores in result["correct"].items():
        print(f"{reader}  (no reading for {result['unreadable'][reader]})")
        for view, correct in scores.items():
            print(f"  {correct:>3}/{total}  {view}")
    print(f"\nreaders agree with each other on every view in {result['unanimous']}/{total}")


if __name__ == "__main__":
    main()
