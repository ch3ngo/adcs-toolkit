"""Command line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import constants as C
from .collection import ObjectIndex
from .edges import BuildOptions, build
from .validate import errors_only, validate_json_schema, validate_payload

SCHEMA_DIR = Path(__file__).resolve().parent.parent / "schema"


def _load_json(path: str) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        raise SystemExit(f"input not found: {path}")
    except json.JSONDecodeError as exc:
        raise SystemExit(f"{path}: invalid JSON ({exc})")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bh-adcs-graph",
        description=(
            "Turn an escaudit collection document into a BloodHound OpenGraph payload "
            "with ADCSESC2, ADCSESC5, ADCSESC17 and CA-side edges."
        ),
    )
    parser.add_argument("input", nargs="?", help="escaudit JSON (kind=collection)")
    parser.add_argument("-o", "--output", help="output path, '-' for stdout (default: stdout)")
    parser.add_argument(
        "--collection-zip",
        help="SharpHound or BloodHound CE certservices zip, used to reuse objectids",
    )
    parser.add_argument(
        "--validate",
        action="store_true",
        help="validate the generated payload (structure, endpoint kinds, properties)",
    )
    parser.add_argument(
        "--validate-existing",
        metavar="PAYLOAD",
        help="validate an existing OpenGraph payload instead of building one",
    )
    parser.add_argument(
        "--json-schema",
        action="store_true",
        help="also validate nodes and edges against the published JSON schemas",
    )
    parser.add_argument(
        "--drop-declared-bh-nodes",
        action="store_true",
        help="do not declare nodes whose objectid came from the collection (they already exist)",
    )
    parser.add_argument(
        "--include-high-priv",
        action="store_true",
        help="also emit edges from Domain Admins and other privileged principals",
    )
    parser.add_argument(
        "--no-source-kind",
        action="store_true",
        help="omit metadata.source_kind (payload is ingested as sourceless data)",
    )
    parser.add_argument(
        "--unrevocable-bits",
        type=lambda v: int(v, 0),
        default=C.TEMPLATE_FLAGS_UNREVOCABLE,
        help="template flags that mark a template unrevocable (default 0x1000)",
    )
    parser.add_argument(
        "--unrevocable-enrollment-bits",
        type=lambda v: int(v, 0),
        default=C.ENROLLMENT_FLAGS_UNREVOCABLE,
        help="enrollment flags that mark a template unrevocable (default 0x4000)",
    )
    parser.add_argument(
        "--renewal-bits",
        type=lambda v: int(v, 0),
        default=C.ENROLLMENT_FLAGS_RENEW,
        help="enrollment flags that allow renewal persistence (default 0x40|0x10000)",
    )
    parser.add_argument("--stats", action="store_true", help="print build statistics to stderr")
    parser.add_argument("-q", "--quiet", action="store_true", help="suppress warnings on stderr")
    return parser


def _print_problems(problems, stream=sys.stderr) -> int:
    for problem in problems:
        print(problem.format(), file=stream)
    return len(errors_only(problems))


def _load_index(path: str | None, quiet: bool) -> ObjectIndex | None:
    if not path:
        return None
    index = ObjectIndex.from_zip(path)
    if index.warnings and not quiet:
        for warning in index.warnings:
            print(f"WARNING collection: {warning}", file=sys.stderr)
    return index


def _emit(payload: dict[str, Any], output: str | None) -> None:
    text = json.dumps(payload, indent=2, sort_keys=False)
    if not output or output == "-":
        print(text)
    else:
        Path(output).write_text(text + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    index = _load_index(args.collection_zip, args.quiet)

    if args.validate_existing:
        payload = _load_json(args.validate_existing)
        external = {oid: obj.kind for oid, obj in index.objects.items()} if index else {}
        problems = validate_payload(payload, external_ids=external)
        if args.json_schema:
            problems += validate_json_schema(payload, SCHEMA_DIR)
        errors = _print_problems(problems)
        print(
            f"{len(problems)} problem(s), {errors} error(s)",
            file=sys.stderr,
        )
        return 2 if errors else 0

    if not args.input:
        _parser().error("input is required unless --validate-existing is used")

    document = _load_json(args.input)
    options = BuildOptions(
        include_high_priv=args.include_high_priv,
        declare_bh_nodes=not args.drop_declared_bh_nodes,
        unrevocable_template_bits=args.unrevocable_bits,
        unrevocable_enrollment_bits=args.unrevocable_enrollment_bits,
        renewal_bits=args.renewal_bits,
    )
    try:
        result = build(document, index=index, options=options)
    except ValueError as exc:
        print(f"ERROR input: {exc}", file=sys.stderr)
        return 1

    payload = result.graph.to_payload(
        source_kind=None if args.no_source_kind else C.OPENGRAPH_SOURCE_KIND
    )

    if not args.quiet:
        for warning in result.warnings:
            print(f"WARNING build: {warning}", file=sys.stderr)

    _emit(payload, args.output)

    if args.stats:
        print(json.dumps(result.stats, indent=2, sort_keys=True), file=sys.stderr)

    if args.validate:
        problems = validate_payload(
            payload,
            kind_by_id=result.graph.kind_by_id,
            external_ids=result.external_ids,
        )
        if args.json_schema:
            problems += validate_json_schema(payload, SCHEMA_DIR)
        errors = _print_problems(problems)
        print(f"{len(problems)} problem(s), {errors} error(s)", file=sys.stderr)
        if errors:
            return 2

    if len(result.graph.edges) == 0 and not args.quiet:
        print(
            "WARNING build: no edges emitted; the document is clean or the required "
            "attributes are absent (absence is not false)",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
