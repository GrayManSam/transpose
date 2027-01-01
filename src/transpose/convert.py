"""The conversion pipeline, shared by the CLI and the TUI wizard.

    plan = prepare(path, target)   # read + map + assess; nothing written yet
    out  = plan.write(out_dir)     # only after the user has seen plan.report
    plan.close()                   # removes the staging directory

Splitting prepare from write is what lets the wizard show the compatibility
report and ask before producing a file.
"""

from __future__ import annotations

import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType

from . import compat, deps, distros, safety
from .distros import Distro
from .formats import WriteOptions, detect, reader_for, writer_for
from .model import Format, Package, TransposeError


@dataclass(slots=True)
class Plan:
    source: Path
    source_format: Format
    package: Package
    target: Distro | None
    target_format: Format
    mapping: list[deps.MappingResult]
    report: compat.Report | None
    staging: Path
    written: list[Path] = field(default_factory=list)

    def write(self, out_dir: Path, *, keep_scripts: bool = True) -> Path:
        """Build into a private temp dir inside ``out_dir`` and move the result
        into place only when the writer succeeded, so a failure never leaves a
        half-written package behind."""
        out_dir.mkdir(parents=True, exist_ok=True)
        writer = writer_for(self.target_format)
        opts = WriteOptions(target=self.target, out_dir=out_dir, keep_scripts=keep_scripts)
        planned = out_dir / writer.file_name(self.package, opts)
        if planned.resolve() == self.source.resolve():
            raise TransposeError(
                f"the output {planned.name} would replace the input; choose another folder (-o)"
            )
        tmp = Path(tempfile.mkdtemp(prefix=".transpose-", dir=out_dir))
        try:
            opts.out_dir = tmp
            try:
                built = writer.write(self.package, opts)
            except OSError as e:
                raise TransposeError(
                    f"writing the {self.target_format.value} package failed: {e}"
                ) from e
            final = out_dir / built.name
            built.replace(final)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        self.written.append(final)
        return final

    def close(self) -> None:
        shutil.rmtree(self.staging, ignore_errors=True)

    def __enter__(self) -> Plan:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()


def resolve_target(to: str) -> tuple[Format, Distro | None]:
    """``--to`` accepts a format (``deb``) or a distro key (``ubuntu:24.04``)."""
    try:
        fmt = Format(to)
    except ValueError:
        target = distros.get(to)
        return target.format, target
    return fmt, distros.default_for(fmt)


def prepare(
    path: Path,
    to: str,
    *,
    work_dir: Path | None = None,
    overrides: deps.Overrides | None = None,
) -> Plan:
    """Read ``path``, map its dependencies for ``to`` and assess it; nothing is written.

    ``overrides`` carries the user's --map / --drop-dep corrections.
    """
    if not path.is_file():
        raise TransposeError(f"{path}: no such file")
    target_format, target = resolve_target(to)
    source_format = detect(path)
    staging = Path(tempfile.mkdtemp(prefix="transpose-", dir=work_dir))
    try:
        pkg = reader_for(source_format).read(path, staging / "root")
        pkg.source_format = source_format
        _annotate(pkg)
        mapping = deps.map_relations(pkg, target, overrides) if target else []
        report = compat.assess(pkg, target, mapping) if target else None
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return Plan(path, source_format, pkg, target, target_format, mapping, report, staging)


def _annotate(pkg: Package) -> None:
    """Identity check plus the notes every reader of this package should see."""
    safety.check_identity(pkg)
    if not distros.is_known_arch(pkg.arch):
        pkg.note(f"architecture {pkg.arch!r} is unknown to transpose; check it by hand")
    for note in safety.privilege_notes(pkg):
        pkg.note(note)


def inspect(path: Path) -> Package:
    """Read metadata only (payload still staged, then removed)."""
    if not path.is_file():
        raise TransposeError(f"{path}: no such file")
    staging = Path(tempfile.mkdtemp(prefix="transpose-inspect-"))
    try:
        fmt = detect(path)
        pkg = reader_for(fmt).read(path, staging / "root")
        pkg.source_format = fmt
        _annotate(pkg)
        pkg.payload_root = None
        return pkg
    finally:
        shutil.rmtree(staging, ignore_errors=True)
