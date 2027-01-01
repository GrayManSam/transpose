"""Command line. ``transpose`` with no arguments opens the wizard."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__, aihelp, convert, deps, distros
from .compat import Verdict
from .formats import readable, writable
from .model import TransposeError

EXIT_OK, EXIT_ERROR, EXIT_RED = 0, 1, 3


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="transpose",
        description="Convert Linux packages between distros. Run with no arguments for the wizard.",
    )
    p.add_argument("--version", action="version", version=f"transpose {__version__}")
    sub = p.add_subparsers(dest="cmd")

    c = sub.add_parser("convert", help="convert a package file")
    c.add_argument("package", type=Path)
    c.add_argument(
        "--to",
        required=True,
        help="a format (deb, rpm, arch, apk, tarball) or a distro like ubuntu:24.04",
    )
    c.add_argument("-o", "--out", type=Path, default=Path.cwd(), help="output directory")
    c.add_argument("--no-scripts", action="store_true", help="drop maintainer scripts")
    c.add_argument("--force", action="store_true", help="write even when the report is red")
    c.add_argument(
        "--overwrite", action="store_true", help="replace an existing output file of the same name"
    )
    c.add_argument(
        "--map",
        action="append",
        default=[],
        metavar="OLD=NEW",
        help="rename a dependency (NEW may carry a bound: foo>=1.2); repeatable",
    )
    c.add_argument(
        "--drop-dep",
        action="append",
        default=[],
        metavar="NAME",
        help="remove a dependency; repeatable",
    )
    c.add_argument("--json", action="store_true", help="print the report as JSON")

    i = sub.add_parser("inspect", help="show what is inside a package")
    i.add_argument("package", type=Path)
    i.add_argument("--json", action="store_true")

    sub.add_parser("targets", help="list target distros and formats")
    sub.add_parser("wizard", help="open the TUI wizard")
    return p


def _plan_json(plan: convert.Plan, written: Path | None, blocked: bool) -> dict[str, object]:
    report = plan.report
    return {
        "source": str(plan.source),
        "source_format": plan.source_format.value,
        "target": report.target.key if report else None,
        "target_format": plan.target_format.value,
        "verdict": report.verdict.value if report else None,
        "findings": [
            {"verdict": f.verdict.value, "title": f.title, "detail": f.detail, "fix": f.fix}
            for f in (report.findings if report else [])
        ],
        "mapping": [
            {
                "relation": m.relation.value,
                "source": str(m.source),
                "target": str(m.target) if m.target else None,
                "how": m.how,
                "note": m.note,
            }
            for m in plan.mapping
        ],
        "written": str(written) if written else None,
        "notes": plan.write_notes,
        "install_command": (
            convert.install_command(written, plan.target, plan.target_format) if written else None
        ),
        "blocked": blocked,
    }


def _ai_help(plan: convert.Plan, out_dir: Path) -> Path | None:
    """On RED, write the AI-help prompt next to the output (SPEC 6b).

    A prompt that cannot be written is a warning, never a reason to lose the
    report or the package.
    """
    report = plan.report
    if report is None or not aihelp.needs_help(report):
        return None
    try:
        return aihelp.write_fix_prompt(plan.package, report, out_dir, plan.source)
    except (OSError, TransposeError) as e:
        print(f"transpose: could not write the AI help prompt: {e}", file=sys.stderr)
        return None


def _cmd_convert(a: argparse.Namespace) -> int:
    overrides = deps.Overrides.parse(a.map, a.drop_dep)
    with convert.prepare(a.package, a.to, overrides=overrides) as plan:
        red = plan.report is not None and plan.report.verdict is Verdict.RED
        keep = not a.no_scripts
        if a.json:
            blocked = red and not a.force
            out, error, code = None, None, EXIT_RED if blocked else EXIT_OK
            if not blocked:
                try:
                    out = plan.write(a.out, keep_scripts=keep, replace=a.overwrite)
                except TransposeError as e:
                    error, code = str(e), EXIT_ERROR
            prompt = _ai_help(plan, a.out)
            doc = _plan_json(plan, out, blocked)
            doc["error"] = error
            doc["ai_help"] = str(prompt) if prompt else None
            print(json.dumps(doc, indent=2))
            if prompt:  # stdout stays pure JSON
                print(aihelp.how_to_use(prompt), file=sys.stderr)
            return code
        if plan.report:
            print(f"Target {plan.report.target.label}: {plan.report.verdict.value.upper()}")
            for f in plan.report.findings:
                print(f"  [{f.verdict.value}] {f.title}")
                if f.detail:
                    print(f"      {f.detail}")
                if f.fix:
                    print(f"      -> {f.fix}")
            if prompt := _ai_help(plan, a.out):
                print(f"Repackaging alone cannot fix this. AI help prompt: {prompt}")
                print(aihelp.how_to_use(prompt))
            if red and not a.force:
                print("Not written: the report is red. Use --force to write anyway.")
                return EXIT_RED
        elif plan.package.notes or plan.package.info:  # no distro report (e.g. --to tarball)
            print("Notes:")
            for note in [*plan.package.notes, *plan.package.info]:
                print(f"  - {note}")
        existed = plan.output_path(a.out, keep_scripts=keep).exists()
        if existed and not a.overwrite:
            raise TransposeError(
                f"{plan.output_path(a.out, keep_scripts=keep)} already exists; "
                "use --overwrite or -o DIR"
            )
        out = plan.write(a.out, keep_scripts=keep, replace=a.overwrite)
        print(f"{'Replaced' if existed else 'Wrote'} {out}")
        if plan.write_notes:
            print("Notes from writing it:")
            for note in plan.write_notes:
                print(f"  - {note}")
        if command := convert.install_command(out, plan.target, plan.target_format):
            print(f"Install with: {command}")
    return EXIT_OK


def _cmd_inspect(a: argparse.Namespace) -> int:
    pkg = convert.inspect(a.package)
    info = {
        "format": pkg.source_format.value if pkg.source_format else None,
        "name": pkg.name,
        "version": pkg.full_version,
        "arch": pkg.arch,
        "summary": pkg.summary,
        "license": pkg.license,
        "url": pkg.url,
        "relations": {r.value: [str(d) for d in ds] for r, ds in pkg.relations.items() if ds},
        "scripts": sorted(pkg.scripts.present()),
        "files": len(pkg.files),
        "installed_size": pkg.installed_size(),
        "notes": pkg.notes,
        "info": pkg.info,
    }
    if a.json:
        print(json.dumps(info, indent=2))
    else:
        for k, v in info.items():
            print(f"{k:>15}: {v}")
    return EXIT_OK


def _cmd_targets() -> int:
    print("Reads :", ", ".join(f.value for f in readable()) or "(none yet)")
    print("Writes:", ", ".join(f.value for f in writable()) or "(none yet)")
    host = distros.detect_host()
    print("This machine:", host.label if host else "unknown")
    for d in distros.all_distros():
        print(f"  {d.key:<22} {d.format.value:<5} {d.label}")
    return EXIT_OK


def _cmd_wizard() -> int:
    try:
        from .tui.app import run
    except ImportError as e:
        if not (e.name or "").startswith("textual"):
            raise
        print("The wizard needs Textual: pip install 'transpose-pkg[tui]'", file=sys.stderr)
        return EXIT_ERROR
    return run()


def main(argv: list[str] | None = None) -> int:
    a = _parser().parse_args(argv)
    try:
        if a.cmd is None or a.cmd == "wizard":
            return _cmd_wizard()
        if a.cmd == "convert":
            return _cmd_convert(a)
        if a.cmd == "inspect":
            return _cmd_inspect(a)
        if a.cmd == "targets":
            return _cmd_targets()
    except TransposeError as e:
        print(f"transpose: {e}", file=sys.stderr)
        return EXIT_ERROR
    except BrokenPipeError:  # output piped into head/less that closed early
        sys.stderr.close()
        return EXIT_OK
    except Exception as e:  # last resort: a message, never a traceback
        if os.environ.get("TRANSPOSE_DEBUG"):
            raise
        kind = "" if isinstance(e, OSError | ValueError) else f"{type(e).__name__}: "
        print(
            f"transpose: unexpected error: {kind}{e} (TRANSPOSE_DEBUG=1 shows details; "
            "please report it at https://github.com/GrayManSam/transpose/issues)",
            file=sys.stderr,
        )
        return EXIT_ERROR
    return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
