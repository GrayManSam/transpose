"""The conversion pipeline, shared by the CLI and the TUI wizard.

    plan = prepare(path, target)   # read + map + assess; nothing written yet
    out  = plan.write(out_dir)     # only after the user has seen plan.report
    plan.close()                   # removes the staging directory

Splitting prepare from write is what lets the wizard show the compatibility
report and ask before producing a file.
"""

from __future__ import annotations

import shlex
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType

from . import compat, deps, distros, safety, versions
from .distros import Distro
from .formats import WriteOptions, detect, reader_for, tarball, writer_for
from .model import Format, Package, TransposeError


class SameFileError(TransposeError):
    """The output would have the path of the package being converted."""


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
    # notes the writer added while building (name, version or relation
    # changes, how to install); shown after writing, as the report came before
    write_notes: list[str] = field(default_factory=list)

    def output_path(self, out_dir: Path, *, keep_scripts: bool = True) -> Path:
        """Where :meth:`write` will put the package."""
        writer = writer_for(self.target_format)
        opts = WriteOptions(target=self.target, out_dir=out_dir, keep_scripts=keep_scripts)
        return out_dir / writer.file_name(self.package, opts)

    def write(self, out_dir: Path, *, keep_scripts: bool = True, replace: bool = True) -> Path:
        """Build into a private temp dir inside ``out_dir`` and move the result
        into place only when the writer succeeded, so a failure never leaves a
        half-written package behind. With ``replace`` off an existing file of
        the same name is an error."""
        out_dir.mkdir(parents=True, exist_ok=True)
        writer = writer_for(self.target_format)
        opts = WriteOptions(target=self.target, out_dir=out_dir, keep_scripts=keep_scripts)
        planned = self.output_path(out_dir, keep_scripts=keep_scripts)
        if planned.resolve() == self.source.resolve():
            raise SameFileError(
                f"the output {planned.name} would replace the input file; "
                "choose another output folder"
            )
        if not replace and planned.exists():
            raise TransposeError(f"{planned} already exists")
        before = len(self.package.notes)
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
            if not replace and final.exists():
                raise TransposeError(f"{final} already exists")
            built.replace(final)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        self.write_notes = self.package.notes[before:]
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


def install_command(out: Path, target: Distro | None, fmt: Format) -> str:
    """The exact command a person runs to install ``out``; transpose never runs it."""
    if fmt is Format.TARBALL:
        return (
            f"cd {shlex.quote(str(out.parent.absolute()))} && tar xf {shlex.quote(out.name)}"
            f" && sudo ./{shlex.quote(tarball.top_dir(out.name))}/install.sh"
        )
    if target is None:
        return ""
    return distros.install_command(out, target)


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
        versions.retarget(pkg, target_format)
        # what the writer will have to change, known now so the report shows it
        opts = WriteOptions(target=target)
        writer = writer_for(target_format)
        for note in writer.preview(pkg, opts):
            pkg.note(note)
        if target is not None:  # SPEC 3: the report says how to install unsigned output
            # the file as it will sit in the output folder; apt needs the ./ to see a path
            local = shlex.quote("./" + writer.file_name(pkg, opts))
            command = target.install_local.format(path=local)
            pkg.note(f"The package is unsigned; install it with: {command}", info=True)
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
