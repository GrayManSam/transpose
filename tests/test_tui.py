"""The wizard, driven by keyboard through Textual's pilot, plus its adapter.

Every flow uses the portable tarball format (the one format the core ships),
so these tests do not depend on the deb/rpm/arch/apk units.
"""

from __future__ import annotations

import asyncio
import io
import json
import subprocess
import tarfile
import threading
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("textual")

from textual.app import App  # noqa: E402
from textual.geometry import Region  # noqa: E402
from textual.pilot import Pilot  # noqa: E402
from textual.widget import Widget  # noqa: E402
from textual.widgets import Button, DataTable, Input, OptionList, Static  # noqa: E402
from textual.worker import WorkerState  # noqa: E402

from transpose import convert, distros  # noqa: E402
from transpose.compat import Report, Verdict  # noqa: E402
from transpose.formats import _tar  # noqa: E402
from transpose.formats.base import WriteOptions  # noqa: E402
from transpose.formats.tarball import WRITER as TARBALL  # noqa: E402
from transpose.model import Format, Package, TransposeError  # noqa: E402
from transpose.tui import flow  # noqa: E402
from transpose.tui.app import WizardApp  # noqa: E402
from transpose.tui.screens import (  # noqa: E402
    DoneScreen,
    FileScreen,
    PackageScreen,
    ReportScreen,
    TargetScreen,
)
from transpose.tui.widgets import ConfirmModal, HelpModal, PackageTree, PathInput  # noqa: E402

SMALL = (80, 24)
FEDORA = distros.get("fedora:43")
OUT_NAME = "hello-1.2.3-1.x86_64.tar.gz"

# ── fixtures and helpers ─────────────────────────────────────────────────────


@pytest.fixture
def pkg_dir(tmp_path: Path, sample_package: Package) -> Path:
    """A folder with one transpose tarball and one file that is not a package."""
    d = tmp_path / "in"
    d.mkdir()
    TARBALL.write(sample_package, WriteOptions(out_dir=d))
    (d / "notes.txt").write_text("not a package\n")
    return d


@pytest.fixture
def pkg_file(pkg_dir: Path) -> Path:
    return pkg_dir / OUT_NAME


@pytest.fixture
def out_dir(tmp_path: Path) -> Path:
    return tmp_path / "out"


@pytest.fixture(autouse=True)
def no_subprocess(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The wizard never runs anything: any attempt fails the test."""

    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError(f"the wizard tried to run a program: {args!r}")

    monkeypatch.setattr(subprocess, "run", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    yield


def drive(
    app: WizardApp, body: Callable[[Pilot[int]], Awaitable[None]], size: tuple[int, int] = SMALL
) -> None:
    async def main() -> None:
        async with app.run_test(size=size) as pilot:
            await settle(pilot)
            await asyncio.wait_for(body(pilot), timeout=60)

    try:
        asyncio.run(main())
    finally:
        app.state.drop_plan()  # as transpose.tui.app.run does: no staging left in /tmp


def focused(app: WizardApp) -> Widget | None:
    """The focused widget, read fresh each call (no narrowing carried over)."""
    return app.screen.focused


async def settle(pilot: Pilot[int]) -> None:
    """Wait until background work (reading, checking, writing, folder loading) is done."""
    busy = (WorkerState.PENDING, WorkerState.RUNNING)
    for _ in range(500):
        await pilot.pause(0.01)
        # DirectoryTree's "_loader" is a queue consumer that runs for the widget's life.
        if not any(w.state in busy and w.group != "_loader" for w in pilot.app.workers):
            await pilot.pause()
            return
    raise AssertionError("background work did not finish")


def text(app: App[int]) -> str:
    """Everything the current screen shows as text."""
    parts: list[str] = []
    for w in app.screen.query("*"):
        if not w.display:
            continue
        if isinstance(w, Static):
            parts.append(str(w.render()))
        elif isinstance(w, Button):
            parts.append(str(w.label))
        elif isinstance(w, OptionList):
            parts.extend(str(w.get_option_at_index(i).prompt) for i in range(w.option_count))
        elif isinstance(w, DataTable):
            for r in range(w.row_count):
                parts.append(" ".join(str(c) for c in w.get_row_at(r)))
    return "\n".join(parts)


def make_app(pkg_dir: Path, out_dir: Path, host: distros.Distro | None = FEDORA) -> WizardApp:
    return WizardApp(start_dir=pkg_dir, out_dir=out_dir, host=host)


async def open_file(pilot: Pilot[int], path: Path) -> None:
    inp = pilot.app.screen.query_one("#path", PathInput)
    inp.value = str(path)
    await pilot.press("enter")
    await settle(pilot)


async def pick_target(pilot: Pilot[int], key: str) -> None:
    """Move the target list by keyboard until ``key`` is highlighted, then choose it."""
    screen = pilot.app.screen
    assert isinstance(screen, TargetScreen)
    targets = screen.query_one("#targets", OptionList)
    wanted = [c.key for c in screen.choices].index(key)
    await pilot.press("home")
    for _ in range(wanted):
        await pilot.press("down")
    assert targets.highlighted == wanted
    await pilot.press("enter")
    await settle(pilot)


async def to_report(pilot: Pilot[int], path: Path, key: str = "tarball") -> None:
    await open_file(pilot, path)
    assert isinstance(pilot.app.screen, PackageScreen)
    await pilot.press("enter")
    await settle(pilot)
    await pick_target(pilot, key)
    assert isinstance(pilot.app.screen, ReportScreen), text(pilot.app)


def inside(region: Region, size: tuple[int, int] = SMALL) -> bool:
    w, h = size
    return region.width > 0 and region.height > 0 and region.right <= w and region.bottom <= h


# ── the whole flow, keyboard only ────────────────────────────────────────────


def test_full_flow_tarball_to_done(pkg_dir: Path, pkg_file: Path, out_dir: Path) -> None:
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        assert isinstance(app.screen, FileScreen)
        shown = text(app)
        assert "[1 File]" in shown and "step 1 of 5" in shown
        await pilot.press(*"hello")
        await pilot.press("tab")  # completes to the only match
        assert app.screen.query_one("#path", Input).value == OUT_NAME
        await pilot.press("enter")
        await settle(pilot)

        assert isinstance(app.screen, PackageScreen)
        card = text(app)
        for fact in ("tarball", "hello", "1.2.3-1", "x86_64", "Say hello", "required"):
            assert fact in card
        assert "[2 Package]" in card
        await pilot.press("enter")
        await settle(pilot)

        assert isinstance(app.screen, TargetScreen)
        assert "This machine: Fedora 43" in text(app)
        await pick_target(pilot, "tarball")

        assert isinstance(app.screen, ReportScreen)
        report = text(app)
        assert "NO CHECK" in report
        assert f"Will write: {out_dir / OUT_NAME}" in report
        assert not (out_dir / OUT_NAME).exists()  # the report alone writes nothing
        await pilot.press("w")
        await settle(pilot)

        assert isinstance(app.screen, DoneScreen)
        done = text(app)
        out = out_dir / OUT_NAME
        assert out.is_file()
        assert f"Wrote  {out}" in done
        assert f"cd {out_dir} && tar xf {OUT_NAME}" in done
        assert "sudo ./hello-1.2.3-1.x86_64/install.sh" in done
        assert "installed nothing" in done
        await pilot.press("c")
        assert app.clipboard.startswith("cd ")
        await pilot.press("q")  # nothing would be lost: no question asked
        await pilot.pause()

    drive(app, body)
    assert app.return_code == 0


def test_report_against_a_distro_shows_verdict_findings_and_mapping(
    pkg_dir: Path, pkg_file: Path, out_dir: Path
) -> None:
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await to_report(pilot, pkg_file, "ubuntu:24.04")
        shown = text(app)
        assert "YELLOW  installs; some things need a human look" in shown
        assert "dependencies kept under their original names" in shown
        assert "Maintainer scripts call no source-distro tools" in shown
        assert "Fix:" in shown
        # the --map advice comes with the command that does it
        assert f"Command line only: transpose convert {pkg_file} --to ubuntu:24.04 --map " in shown
        table = app.screen.query_one("#mapping", DataTable)
        plan = app.state.plan
        assert plan is not None and table.row_count == len(plan.mapping) > 0
        assert "glibc >= 2.31" in shown
        verdict = app.screen.query_one("#verdict", Static)
        assert verdict.has_class("yellow")

    drive(app, body)


def test_no_writer_blocks_writing_and_says_why(
    pkg_dir: Path, pkg_file: Path, out_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_writer(fmt: Format) -> object:
        raise TransposeError(f"writing {fmt.value} packages is not supported yet")

    monkeypatch.setattr(flow, "writer_for", no_writer)
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await to_report(pilot, pkg_file, "ubuntu:24.04")
        assert "Cannot write: writing deb packages is not supported yet" in text(app)
        assert app.screen.query_one("#write", Button).disabled
        await pilot.press("w")
        await settle(pilot)
        assert isinstance(app.screen, ReportScreen)
        assert not out_dir.exists()

    drive(app, body)


# ── back, help, quit ─────────────────────────────────────────────────────────


def test_escape_walks_back_and_discards_the_check(
    pkg_dir: Path, pkg_file: Path, out_dir: Path
) -> None:
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await to_report(pilot, pkg_file)
        plan = app.state.plan
        assert plan is not None and plan.staging.exists()
        await pilot.press("escape")
        assert isinstance(app.screen, TargetScreen)
        assert app.state.plan is None and not plan.staging.exists()
        await pilot.press("escape")
        assert isinstance(app.screen, PackageScreen)
        await pilot.press("escape")
        assert isinstance(app.screen, FileScreen)
        assert app.state.path is None
        await pilot.press("escape")  # first step: nothing to go back to
        assert isinstance(app.screen, FileScreen)

    drive(app, body)


def test_done_back_and_convert_another(pkg_dir: Path, pkg_file: Path, out_dir: Path) -> None:
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await to_report(pilot, pkg_file)
        await pilot.press("w")
        await settle(pilot)
        assert isinstance(app.screen, DoneScreen)
        await pilot.press("escape")
        assert isinstance(app.screen, ReportScreen)
        assert "exists: will ask before replacing" in text(app)
        await pilot.press("w")
        await settle(pilot)
        assert isinstance(app.screen, ConfirmModal)
        await pilot.press("y")
        await settle(pilot)
        assert isinstance(app.screen, DoneScreen)
        plan = app.state.plan
        assert plan is not None
        await pilot.press("n")
        await settle(pilot)
        assert isinstance(app.screen, FileScreen)
        assert app.state.plan is None and not plan.staging.exists()

    drive(app, body)


def test_f1_help_on_every_step(pkg_dir: Path, pkg_file: Path, out_dir: Path) -> None:
    app = make_app(pkg_dir, out_dir)

    async def check(pilot: Pilot[int], step: int) -> None:
        await pilot.press("f1")  # works even while typing in a box
        assert isinstance(app.screen, HelpModal)
        assert f"Step {step} of 5" in text(app)
        assert "esc          back one step" in text(app)
        await pilot.press("escape")
        assert not isinstance(app.screen, HelpModal)

    async def body(pilot: Pilot[int]) -> None:
        await check(pilot, 1)
        await open_file(pilot, pkg_file)
        await check(pilot, 2)
        await pilot.press("question_mark")
        assert isinstance(app.screen, HelpModal)
        await pilot.press("f1")
        await pilot.press("enter")
        await settle(pilot)
        await check(pilot, 3)
        await pick_target(pilot, "tarball")
        await check(pilot, 4)
        await pilot.press("w")
        await settle(pilot)
        await check(pilot, 5)

    drive(app, body)


def test_quit_asks_only_when_a_check_would_be_lost(
    pkg_dir: Path, pkg_file: Path, out_dir: Path
) -> None:
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await pilot.press("q")  # typing in the path box: q is a letter
        assert app.screen.query_one("#path", Input).value == "q"
        app.screen.query_one("#path", Input).value = ""
        await to_report(pilot, pkg_file)
        plan = app.state.plan
        assert plan is not None
        await pilot.press("q")
        assert isinstance(app.screen, ConfirmModal)
        assert "Quit without writing?" in text(app)
        await pilot.press("n")
        assert isinstance(app.screen, ReportScreen)
        await pilot.press("q")
        await pilot.press("y")
        await pilot.pause()
        assert not plan.staging.exists()

    drive(app, body)
    assert app.return_code == 0
    assert not out_dir.exists()


def test_quit_after_writing_needs_no_confirm(pkg_dir: Path, pkg_file: Path, out_dir: Path) -> None:
    """Back from Done to the report: the file is written, so quitting loses nothing."""
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await to_report(pilot, pkg_file)
        await pilot.press("w")
        await settle(pilot)
        assert isinstance(app.screen, DoneScreen)
        await pilot.press("escape")
        assert isinstance(app.screen, ReportScreen)
        await pilot.press("q")
        await pilot.pause()
        assert not isinstance(app.screen, ConfirmModal)

    drive(app, body)
    assert app.return_code == 0
    assert (out_dir / OUT_NAME).is_file()


def test_quit_on_package_step_needs_no_confirm(
    pkg_dir: Path, pkg_file: Path, out_dir: Path
) -> None:
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await open_file(pilot, pkg_file)
        assert isinstance(app.screen, PackageScreen)
        await pilot.press("q")
        await pilot.pause()

    drive(app, body)
    assert app.return_code == 0


# ── File step: completion, paste, browser, errors ────────────────────────────


def test_tab_lists_matches_when_ambiguous(pkg_dir: Path, out_dir: Path) -> None:
    (pkg_dir / "hello-2.0-1.x86_64.tar.gz").write_bytes(b"")
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await pilot.press(*"he", "tab")
        inp = app.screen.query_one("#path", Input)
        assert inp.value == "hello-"
        assert "Matches: hello-1.2.3-1.x86_64.tar.gz  hello-2.0-1.x86_64.tar.gz" in text(app)

    drive(app, body)


def test_pasted_drag_and_drop_path_is_cleaned(
    tmp_path: Path, sample_package: Package, out_dir: Path
) -> None:
    spaced = tmp_path / "my packages"
    spaced.mkdir()
    TARBALL.write(sample_package, WriteOptions(out_dir=spaced))
    app = make_app(tmp_path, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        inp = app.screen.query_one("#path", PathInput)
        from textual import events

        inp.post_message(events.Paste(f"'{spaced / OUT_NAME}' \n"))
        await pilot.pause()
        assert inp.value == str(spaced / OUT_NAME)
        await pilot.press("enter")
        await settle(pilot)
        assert isinstance(app.screen, PackageScreen)

    drive(app, body)


def test_browser_shows_packages_and_opens_by_keyboard(pkg_dir: Path, out_dir: Path) -> None:
    (pkg_dir / "sub").mkdir()
    app = make_app(pkg_dir, out_dir)

    def labels() -> list[str]:
        tree = app.screen.query_one("#tree", PackageTree)
        return [str(n.label) for n in tree.root.children]

    async def body(pilot: Pilot[int]) -> None:
        assert "sub" in labels() and OUT_NAME in labels()
        assert "notes.txt" not in labels()
        await pilot.press("down")  # from the path box into the browser
        await pilot.press("a")
        await settle(pilot)
        assert "notes.txt" in labels()
        await pilot.press("a")
        await settle(pilot)
        tree = app.screen.query_one("#tree", PackageTree)
        wanted = labels().index(OUT_NAME)
        for _ in range(wanted + 1):  # root, then its children
            await pilot.press("down")
        node = tree.cursor_node
        assert node is not None and str(node.label) == OUT_NAME
        await pilot.press("enter")
        await settle(pilot)
        assert isinstance(app.screen, PackageScreen)

    drive(app, body)


def test_typing_a_folder_shows_it_in_the_browser(
    pkg_dir: Path, tmp_path: Path, out_dir: Path
) -> None:
    app = make_app(tmp_path, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await pilot.press(*"in", "enter")
        await settle(pilot)
        assert f"Folder: {pkg_dir}" in text(app)
        assert app.screen.focused is app.screen.query_one("#tree")

    drive(app, body)


def test_a_folder_picked_in_the_browser_is_where_typed_names_resolve(
    pkg_dir: Path, tmp_path: Path, out_dir: Path
) -> None:
    app = make_app(tmp_path, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await pilot.press("down")  # into the browser, on the root folder
        await pilot.press("down", "enter")  # pick "in"
        await settle(pilot)
        assert f"Folder: {pkg_dir}" in text(app)
        inp = app.screen.query_one("#path", PathInput)
        inp.focus()
        await pilot.press(*"hello-1", "tab")  # completes inside the picked folder
        assert inp.value == OUT_NAME
        await pilot.press("enter")  # and the name opens from there
        await settle(pilot)
        assert isinstance(app.screen, PackageScreen)

    drive(app, body)


def test_missing_file_says_what_why_next(pkg_dir: Path, out_dir: Path) -> None:
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await pilot.press(*"nope.deb", "enter")
        await settle(pilot)
        shown = text(app)
        assert isinstance(app.screen, FileScreen)
        assert f"ERROR  {pkg_dir / 'nope.deb'}: no such file" in shown
        assert "Why:" in shown and "Next:" in shown

    drive(app, body)


def test_not_a_package_is_an_error_not_a_crash(pkg_dir: Path, out_dir: Path) -> None:
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await open_file(pilot, pkg_dir / "notes.txt")
        shown = text(app)
        assert isinstance(app.screen, FileScreen)
        assert "not a package format transpose can read" in shown
        assert "can read:" in shown and "tarball" in shown

    drive(app, body)


def _hostile_tarball(path: Path) -> None:
    with tarfile.open(path, "w:gz") as tar:
        manifest = json.dumps({"name": "evil", "version": "1", "files": []}).encode()
        for name, data in (("evil/transpose.json", manifest), ("evil/payload/../../x", b"boom")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))


def test_hostile_package_is_refused_with_advice(tmp_path: Path, out_dir: Path) -> None:
    bad = tmp_path / "evil.tar.gz"
    _hostile_tarball(bad)
    app = make_app(tmp_path, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await open_file(pilot, bad)
        assert isinstance(app.screen, FileScreen)
        assert "Do not install it" in text(app)

    drive(app, body)


# ── Target step ──────────────────────────────────────────────────────────────


def test_host_is_preselected_and_marked(pkg_dir: Path, pkg_file: Path, out_dir: Path) -> None:
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await open_file(pilot, pkg_file)
        await pilot.press("enter")
        screen = app.screen
        assert isinstance(screen, TargetScreen)
        targets = screen.query_one("#targets", OptionList)
        assert targets.highlighted is not None
        assert screen.choices[targets.highlighted].key == "fedora:43"
        assert "this machine" in str(targets.get_option_at_index(targets.highlighted).prompt)
        assert "Fedora 43" in str(screen.query_one("#describe", Static).render())
        shown = text(app)
        for d in distros.all_distros():
            assert d.label[:20] in shown
        assert "tarball (portable, any distro)" in shown
        here = targets.highlighted
        await pilot.press("j")
        assert targets.highlighted == here + 1
        await pilot.press("k")
        assert targets.highlighted == here

    drive(app, body)


def test_unknown_host_starts_at_the_top(pkg_dir: Path, pkg_file: Path, out_dir: Path) -> None:
    app = make_app(pkg_dir, out_dir, host=None)

    async def body(pilot: Pilot[int]) -> None:
        await open_file(pilot, pkg_file)
        await pilot.press("enter")
        assert "This machine: not recognised" in text(app)
        assert app.screen.query_one("#targets", OptionList).highlighted == 0

    drive(app, body)


def test_target_step_shows_its_main_key(pkg_dir: Path, pkg_file: Path, out_dir: Path) -> None:
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await open_file(pilot, pkg_file)
        await pilot.press("enter")
        await settle(pilot)
        assert isinstance(app.screen, TargetScreen)
        assert "enter check this target (nothing is written)" in text(app)
        hint = app.screen.query_one(".keys", Static)
        assert inside(hint.region)  # visible at 80x24

    drive(app, body)


def test_check_failure_stays_on_target_with_error(
    pkg_dir: Path, pkg_file: Path, out_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(path: Path, to: str, **kwargs: object) -> convert.Plan:
        raise TransposeError("the mapping table is damaged")

    monkeypatch.setattr(convert, "prepare", broken)
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await open_file(pilot, pkg_file)
        await pilot.press("enter")
        await pick_target(pilot, "tarball")
        assert isinstance(app.screen, TargetScreen)
        assert "ERROR  the mapping table is damaged" in text(app)

    drive(app, body)


# ── Report step: confirmations and write errors ──────────────────────────────


def test_red_report_needs_confirmation_before_writing(
    pkg_dir: Path, pkg_file: Path, out_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = convert.prepare

    def red(path: Path, to: str, **kwargs: object) -> convert.Plan:
        plan = real(path, to)
        plan.report = Report(distros.get("alpine:3.21"))
        plan.report.add(Verdict.RED, "glibc binary on a musl system", "usr/bin/hello", "gcompat")
        return plan

    monkeypatch.setattr(convert, "prepare", red)
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await to_report(pilot, pkg_file)
        shown = text(app)
        assert "RED  will not run as-is" in shown
        assert "RED     glibc binary on a musl system" in shown
        await pilot.press("w")
        assert isinstance(app.screen, ConfirmModal)
        assert "The report is RED" in text(app)
        await pilot.press("enter")  # Cancel has focus: a stray enter writes nothing
        await settle(pilot)
        assert isinstance(app.screen, ReportScreen)
        assert not (out_dir / OUT_NAME).exists()
        await pilot.press("w", "y")
        await settle(pilot)
        assert isinstance(app.screen, DoneScreen)
        assert (out_dir / OUT_NAME).is_file()

    drive(app, body)


@pytest.fixture
def red_prepare(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every check comes back RED against Alpine (glibc binary on musl)."""
    real = convert.prepare

    def red(path: Path, to: str, **kwargs: object) -> convert.Plan:
        plan = real(path, to)
        plan.report = Report(distros.get("alpine:3.21"))
        plan.report.add(Verdict.RED, "glibc binary on a musl system", "usr/bin/hello", "gcompat")
        return plan

    monkeypatch.setattr(convert, "prepare", red)


PROMPT_NAME = "hello-1.2.3.fix-for-alpine-3.21.md"


def test_red_report_offers_ai_help(
    pkg_dir: Path, pkg_file: Path, out_dir: Path, red_prepare: None
) -> None:
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await to_report(pilot, pkg_file)
        button = app.screen.query_one("#ai-help", Button)
        assert str(button.label) == "Get AI help" and inside(button.region)  # fits 80x24
        await pilot.press("a")
        await pilot.pause()
        assert isinstance(app.screen, HelpModal)
        shown = text(app)
        prompt = out_dir / PROMPT_NAME
        assert "AI help prompt written" in shown and str(prompt) in shown
        assert 'claude "$(cat --' in shown
        assert "glibc binary on a musl system" in prompt.read_text()
        await pilot.press("escape")
        await pilot.pause()
        assert isinstance(app.screen, ReportScreen)
        assert PROMPT_NAME in str(app.screen.query_one("#ai-help", Button).label)
        assert not (out_dir / OUT_NAME).exists()  # asking for help writes no package

    drive(app, body)


def test_done_after_red_offers_ai_help_next_to_the_package(
    pkg_dir: Path, pkg_file: Path, tmp_path: Path, red_prepare: None
) -> None:
    out_dir = tmp_path / "elsewhere"
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await to_report(pilot, pkg_file)
        await pilot.press("w", "y")
        await settle(pilot)
        assert isinstance(app.screen, DoneScreen)
        assert "The report was RED" in text(app)
        assert inside(app.screen.query_one("#ai-help", Button).region)  # fits 80x24
        await pilot.click("#ai-help")
        await pilot.pause()
        assert isinstance(app.screen, HelpModal)
        assert (out_dir / PROMPT_NAME).is_file() and (out_dir / OUT_NAME).is_file()

    drive(app, body)


def test_no_ai_help_unless_red(pkg_dir: Path, pkg_file: Path, out_dir: Path) -> None:
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await to_report(pilot, pkg_file, "ubuntu:24.04")  # YELLOW
        assert not app.screen.query("#ai-help")
        await pilot.press("a")
        await pilot.pause()
        assert isinstance(app.screen, ReportScreen)
        assert "Get AI help" not in text(app)

    drive(app, body)
    assert not out_dir.exists() or not list(out_dir.glob("*.fix-for-*"))


def test_ai_help_that_cannot_be_written_says_why(
    pkg_dir: Path, pkg_file: Path, tmp_path: Path, red_prepare: None
) -> None:
    blocker = tmp_path / "not-a-folder"
    blocker.write_text("x")
    app = make_app(pkg_dir, blocker)

    async def body(pilot: Pilot[int]) -> None:
        await to_report(pilot, pkg_file)
        await pilot.press("a")
        await pilot.pause()
        assert isinstance(app.screen, HelpModal)
        assert "Could not write the AI help prompt" in text(app)

    drive(app, body)
    assert blocker.read_text() == "x"


def test_write_ai_help_refuses_a_plan_that_is_not_red(
    pkg_dir: Path, pkg_file: Path, tmp_path: Path
) -> None:
    with convert.prepare(pkg_file, "ubuntu:24.04") as plan:
        assert not flow.needs_ai_help(plan)
        with pytest.raises(TransposeError, match="not RED"):
            flow.write_ai_help(plan, tmp_path)


def test_existing_file_is_not_replaced_without_asking(
    pkg_dir: Path, pkg_file: Path, out_dir: Path
) -> None:
    out_dir.mkdir()
    (out_dir / OUT_NAME).write_text("keep me")
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await to_report(pilot, pkg_file)
        await pilot.press("w")
        assert isinstance(app.screen, ConfirmModal)
        assert "Replace the existing file?" in text(app)
        await pilot.press("escape")
        await settle(pilot)
        assert (out_dir / OUT_NAME).read_text() == "keep me"

    drive(app, body)


def test_output_folder_can_be_changed_and_write_errors_are_shown(
    pkg_dir: Path, pkg_file: Path, tmp_path: Path, out_dir: Path
) -> None:
    blocker = tmp_path / "a-file"
    blocker.write_text("")
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await to_report(pilot, pkg_file)
        box = app.screen.query_one("#out-dir", Input)
        box.value = str(blocker)
        await pilot.pause()
        assert f"Will write: {blocker / OUT_NAME}" in text(app)
        await pilot.press("w")
        await settle(pilot)
        assert isinstance(app.screen, ReportScreen)
        shown = text(app)
        assert "ERROR" in shown and "The system refused" in shown
        other = tmp_path / "elsewhere"
        box.value = str(other)
        await pilot.pause()
        await pilot.press("w")
        await settle(pilot)
        assert isinstance(app.screen, DoneScreen)
        assert (other / OUT_NAME).is_file()

    drive(app, body)


def test_keep_scripts_checkbox_drops_scripts(pkg_dir: Path, pkg_file: Path, out_dir: Path) -> None:
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await to_report(pilot, pkg_file)
        from textual.widgets import Checkbox

        app.screen.query_one("#keep-scripts", Checkbox).value = False
        await pilot.press("w")
        await settle(pilot)
        assert isinstance(app.screen, DoneScreen)

    drive(app, body)
    with tarfile.open(out_dir / OUT_NAME) as tar:
        assert not [n for n in tar.getnames() if "/scripts/" in n]


# ── 80x24 ────────────────────────────────────────────────────────────────────


def test_every_step_fits_80x24(pkg_dir: Path, pkg_file: Path, out_dir: Path) -> None:
    app = make_app(pkg_dir, out_dir)

    def visible(*selectors: str) -> None:
        for sel in selectors:
            w = app.screen.query_one(sel)
            assert inside(w.region), f"{type(app.screen).__name__} {sel} at {w.region}"

    async def help_fits() -> None:
        await pilot_ref[0].press("f1")
        assert isinstance(app.screen, HelpModal)
        visible(".modal-title", ".modal-text", ".modal-hint")
        box = app.screen.query_one(".modal-box").content_region
        hint = app.screen.query_one(".modal-hint").region
        assert hint.height == 1 and hint.bottom <= box.bottom, f"hint {hint} box {box}"
        await pilot_ref[0].press("escape")

    pilot_ref: list[Pilot[int]] = []

    async def body(pilot: Pilot[int]) -> None:
        pilot_ref.append(pilot)
        visible("#stepbar", "#path", "#tree", "Footer")
        await help_fits()
        await open_file(pilot, pkg_file)
        visible("#stepbar", "#card", "Footer")
        await pilot.press("enter")
        visible("#stepbar", "#targets", "#describe", "Footer")
        await pick_target(pilot, "ubuntu:24.04")
        visible("#stepbar", "#verdict", "#out-dir", "#will-write", "#write", "Footer")
        await help_fits()
        await pilot.press("escape")
        await pick_target(pilot, "tarball")
        await pilot.press("w")
        await settle(pilot)
        visible("#stepbar", "#wrote", "#command", "Footer")

    drive(app, body)


# ── the adapter, without a terminal ──────────────────────────────────────────


@pytest.mark.parametrize(
    ("pasted", "expected"),
    [
        ("'/a b/x.deb' ", "/a b/x.deb"),
        ('"/a b/x.deb"', "/a b/x.deb"),
        ("/a\\ b/x.deb", "/a b/x.deb"),
        ("file:///a%20b/x.deb\r\n", "/a b/x.deb"),
        ("/one.rpm\n/two.rpm", "/one.rpm"),
        ("", ""),
    ],
)
def test_normalize_path_text(pasted: str, expected: str) -> None:
    assert flow.normalize_path_text(pasted) == expected


def test_complete_path(tmp_path: Path) -> None:
    (tmp_path / "pkgs").mkdir()
    (tmp_path / ".hidden").mkdir()
    assert flow.complete_path("pk", tmp_path) == flow.Completion("pkgs/", ("pkgs",))
    assert flow.complete_path("zz", tmp_path) == flow.Completion("zz", ())
    assert flow.complete_path("", tmp_path).matches == ("pkgs",)
    assert flow.complete_path(".h", tmp_path).text == ".hidden/"
    assert flow.complete_path(f"{tmp_path}/p", Path("/")).text == f"{tmp_path}/pkgs/"


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        ("ubuntu:24.04", "sudo apt install /o/x"),
        ("debian:12", "sudo apt install /o/x"),
        ("fedora:43", "sudo dnf install /o/x"),
        ("rhel:9", "sudo dnf install /o/x"),
        ("opensuse:tumbleweed", "sudo zypper install --allow-unsigned-rpm /o/x"),
        ("arch:rolling", "sudo pacman -U /o/x"),
        ("alpine:3.21", "sudo apk add --allow-untrusted /o/x"),
    ],
)
def test_install_command_per_family(key: str, expected: str) -> None:
    d = distros.get(key)
    assert flow.install_command(Path("/o/x"), d, d.format) == expected


def test_install_command_quotes_paths() -> None:
    d = distros.get("ubuntu:24.04")
    assert flow.install_command(Path("/my dir/x.deb"), d, d.format) == (
        "sudo apt install '/my dir/x.deb'"
    )


def test_every_target_family_has_an_install_command() -> None:
    for d in distros.all_distros():
        assert flow.install_command(Path("/o/x"), d, d.format), d.key


def test_target_choices_cover_every_distro_and_format() -> None:
    choices = flow.target_choices(FEDORA)
    keys = [c.key for c in choices]
    assert keys == [d.key for d in distros.all_distros()] + [f.value for f in Format]
    assert [c.key for c in choices if c.is_host] == ["fedora:43"]
    tar = choices[keys.index("tarball")]
    assert tar.distro is None and tar.can_write
    assert "no compatibility check" in tar.describe()
    assert flow.default_index(choices) == keys.index("fedora:43")
    assert flow.default_index(flow.target_choices(None)) == 0


def test_package_rows(sample_package: Package, pkg_file: Path) -> None:
    rows = dict(flow.package_rows(sample_package, pkg_file))
    assert rows["Name"] == "hello"
    assert rows["Version"] == "1.2.3-1"
    assert rows["Scripts"] != "none"
    assert rows["Files"] == "3 files, 6 folders, 1 link; 1 marked as config"
    assert rows["Size"].startswith(f"{flow.human_size(sample_package.installed_size())} installed")


def test_human_size() -> None:
    assert flow.human_size(5) == "5 bytes"
    assert flow.human_size(2048) == "2.0 KiB"
    assert flow.human_size(3 * 1024**3) == "3.0 GiB"


def test_explain_covers_bugs_and_os_errors() -> None:
    bug = flow.explain(KeyError("x"), "read")
    assert "bug in transpose" in bug.why
    assert "refused" in flow.explain(PermissionError("denied"), "write").why
    assert "can read:" in flow.explain(TransposeError("nope"), "read").why
    same = flow.explain(convert.SameFileError("x"), "write")
    assert same.why == "The output name equals the input file."
    assert "press o" in same.next.lower() and "-o" not in same.next


def test_writing_over_the_source_file_is_called_out(pkg_dir: Path, pkg_file: Path) -> None:
    app = make_app(pkg_dir, pkg_dir)  # output folder = the package's own folder

    async def body(pilot: Pilot[int]) -> None:
        await to_report(pilot, pkg_file)
        assert "is the file you are converting" in text(app)
        assert "Press o to choose another output folder" in text(app)
        assert app.screen.query_one("#write", Button).disabled
        await pilot.press("w")  # Write is off: no Replace dialog that would always fail
        assert not isinstance(app.screen, ConfirmModal)

    before = pkg_file.read_bytes()
    drive(app, body)
    assert pkg_file.read_bytes() == before


def test_help_reflows_prose_but_keeps_key_tables() -> None:
    from transpose.tui.widgets import reflow

    assert reflow("one\ntwo\n\n  a   b\n  c   d\nthree") == "one two\n\n  a   b\n  c   d\nthree"


def test_o_jumps_to_the_output_folder(pkg_dir: Path, pkg_file: Path, tmp_path: Path) -> None:
    app = make_app(pkg_dir, pkg_dir)
    other = tmp_path / "other"

    async def body(pilot: Pilot[int]) -> None:
        await to_report(pilot, pkg_file)
        await pilot.press("o")
        box = app.screen.query_one("#out-dir", Input)
        assert focused(app) is box
        await pilot.press("ctrl+a", "ctrl+k", *str(other), "enter")
        assert focused(app) is app.screen.query_one("#write", Button)
        assert f"Will write: {other / OUT_NAME}" in text(app)
        await pilot.press("enter")  # on the focused Write button
        await settle(pilot)
        assert isinstance(app.screen, DoneScreen)

    drive(app, body)
    assert (other / OUT_NAME).is_file()


# ── work in progress: no double starts, no pulling the plan out from under it ─


class Gate:
    """Holds a worker thread at one point until the test lets it go."""

    def __init__(self) -> None:
        self.reached = threading.Event()
        self.go = threading.Event()
        self.calls = 0

    def hold(self) -> None:
        self.calls += 1
        self.reached.set()
        assert self.go.wait(10), "the test never released the worker"

    async def wait_reached(self, pilot: Pilot[int]) -> None:
        for _ in range(500):
            if self.reached.is_set():
                return
            await pilot.pause(0.01)
        raise AssertionError("the worker never reached the gate")


@pytest.fixture
def slow_payload(monkeypatch: pytest.MonkeyPatch) -> Gate:
    """The tarball writer stops after the metadata, before the payload."""
    from transpose.formats import tarball

    gate = Gate()
    real = _tar.add_payload  # the function tarball imported

    def held(*args: Any, **kwargs: Any) -> None:
        gate.hold()
        real(*args, **kwargs)

    monkeypatch.setattr(tarball, "add_payload", held)
    return gate


def members(path: Path) -> list[str]:
    with tarfile.open(path) as tar:
        return tar.getnames()


def test_escape_during_a_write_waits_and_the_file_is_whole(
    pkg_dir: Path, pkg_file: Path, out_dir: Path, slow_payload: Gate
) -> None:
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await to_report(pilot, pkg_file)
        plan = app.state.plan
        assert plan is not None
        await pilot.press("w")
        await slow_payload.wait_reached(pilot)
        assert f"Writing {OUT_NAME} …  ·  esc and q wait until this is done" in text(app)
        assert app.screen.query_one("#write", Button).disabled
        await pilot.press("escape")
        await pilot.pause()
        assert isinstance(app.screen, ReportScreen)  # held back, not gone
        assert app.state.plan is plan and plan.staging.exists()
        slow_payload.go.set()
        await settle(pilot)
        assert isinstance(app.screen, DoneScreen)

    drive(app, body)
    assert "hello-1.2.3-1.x86_64/payload/usr/bin/hello" in members(out_dir / OUT_NAME)


def test_quit_during_a_write_waits_for_it_then_quits(
    pkg_dir: Path, pkg_file: Path, out_dir: Path, slow_payload: Gate
) -> None:
    app = make_app(pkg_dir, out_dir)
    staging: list[Path] = []

    async def body(pilot: Pilot[int]) -> None:
        await to_report(pilot, pkg_file)
        assert app.state.plan is not None
        staging.append(app.state.plan.staging)
        await pilot.press("w")
        await slow_payload.wait_reached(pilot)
        await pilot.press("ctrl+q")
        await pilot.pause()
        assert not isinstance(app.screen, ConfirmModal)  # no "nothing is saved" promise
        assert "quitting when this is done" in text(app)
        assert app.return_code is None and staging[0].exists()
        slow_payload.go.set()
        for _ in range(500):
            if app.return_code is not None:
                return
            await asyncio.sleep(0.01)
        raise AssertionError("the wizard did not quit after the write")

    drive(app, body)
    assert app.return_code == 0
    assert not staging[0].exists()
    assert "hello-1.2.3-1.x86_64/payload/usr/bin/hello" in members(out_dir / OUT_NAME)


def test_a_failed_write_leaves_no_half_written_file(
    pkg_dir: Path, pkg_file: Path, out_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from transpose.formats import tarball

    def broken(*args: Any, **kwargs: Any) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(tarball, "add_payload", broken)
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await to_report(pilot, pkg_file)
        await pilot.press("w")
        await settle(pilot)
        assert isinstance(app.screen, ReportScreen)
        shown = text(app)
        assert "ERROR" in shown and "No file was written." in shown
        assert not app.screen.query_one("#write", Button).disabled

    drive(app, body)
    assert not (out_dir / OUT_NAME).exists()
    assert not list(out_dir.glob(".transpose-*"))  # Plan.write's temp folder is gone too


def test_quit_during_a_write_that_fails_shows_the_error_and_stays(
    pkg_dir: Path, pkg_file: Path, out_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Quit was asked for after the write; the write failed, so the person must
    see why and must not be left thinking the package was saved."""
    from transpose.formats import tarball

    gate = Gate()

    def held_then_broken(*args: Any, **kwargs: Any) -> None:
        gate.hold()
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(tarball, "add_payload", held_then_broken)
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await to_report(pilot, pkg_file)
        await pilot.press("w")
        await gate.wait_reached(pilot)
        await pilot.press("ctrl+q")
        await pilot.pause()
        assert "quitting when this is done" in text(app)
        gate.go.set()
        await settle(pilot)
        assert app.return_code is None  # still running, not a silent exit 0
        assert isinstance(app.screen, ReportScreen)
        shown = text(app)
        assert "No space left on device" in shown and "No file was written." in shown
        assert "quitting when this is done" not in shown
        assert not app.screen.query_one("#write", Button).disabled

    drive(app, body)
    assert not (out_dir / OUT_NAME).exists()


def test_pressing_enter_twice_on_a_target_checks_once(
    pkg_dir: Path, pkg_file: Path, out_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate = Gate()
    real = convert.prepare

    def slow(path: Path, to: str, **kwargs: Any) -> convert.Plan:
        gate.hold()
        return real(path, to, **kwargs)

    monkeypatch.setattr(convert, "prepare", slow)
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await open_file(pilot, pkg_file)
        await pilot.press("enter")
        await settle(pilot)
        assert isinstance(app.screen, TargetScreen)
        await pilot.press("enter")
        await gate.wait_reached(pilot)
        assert "Checking hello for" in text(app)
        assert app.screen.query_one("#targets", OptionList).disabled
        await pilot.press("enter")
        await pilot.press("escape")  # held back too
        await pilot.pause()
        assert isinstance(app.screen, TargetScreen)
        gate.go.set()
        await settle(pilot)
        kinds = [type(s).__name__ for s in app.screen_stack]
        assert kinds.count("ReportScreen") == 1, kinds
        assert gate.calls == 1
        await pilot.press("escape")
        assert isinstance(app.screen, TargetScreen)
        assert app.screen.focused is app.screen.query_one("#targets", OptionList)

    drive(app, body)


def test_pressing_w_twice_writes_once(
    pkg_dir: Path, pkg_file: Path, out_dir: Path, slow_payload: Gate
) -> None:
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await to_report(pilot, pkg_file)
        await pilot.press("w")
        await slow_payload.wait_reached(pilot)
        await pilot.press("w")
        await pilot.press("tab", "enter")  # nothing else starts a write either
        slow_payload.go.set()
        await settle(pilot)
        kinds = [type(s).__name__ for s in app.screen_stack]
        assert kinds.count("DoneScreen") == 1, kinds
        assert slow_payload.calls == 1

    drive(app, body)


# ── display details ─────────────────────────────────────────────────────────


def test_package_card_shows_the_resolved_path(pkg_dir: Path, pkg_file: Path, out_dir: Path) -> None:
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await open_file(pilot, out_dir / ".." / "in" / OUT_NAME)
        assert isinstance(app.screen, PackageScreen)
        shown = text(app)
        assert str(pkg_file.resolve()) in shown
        assert "/../" not in shown

    drive(app, body)


def test_tarball_report_lists_dependencies_as_not_mapped(
    pkg_dir: Path, pkg_file: Path, out_dir: Path
) -> None:
    app = make_app(pkg_dir, out_dir)

    async def body(pilot: Pilot[int]) -> None:
        await to_report(pilot, pkg_file)
        shown = text(app)
        assert "none to map" not in shown
        assert "Dependencies: not mapped." in shown
        assert "glibc >= 2.31" in shown and "(not mapped)" in shown

    drive(app, body)


def test_report_footer_shows_ctrl_q_while_typing_the_folder(
    pkg_dir: Path, pkg_file: Path, out_dir: Path
) -> None:
    app = make_app(pkg_dir, out_dir)

    def shown_quit_keys() -> set[str]:
        return {
            key
            for key, active in app.screen.active_bindings.items()
            if active.binding.show and active.binding.description == "Quit"
        }

    async def body(pilot: Pilot[int]) -> None:
        assert shown_quit_keys() == {"ctrl+q"}  # File step: typing in the path box
        await to_report(pilot, pkg_file)
        assert shown_quit_keys() == {"q"}
        await pilot.press("o")
        await pilot.pause()
        assert shown_quit_keys() == {"ctrl+q"}
        await pilot.press("q")
        assert app.screen.query_one("#out-dir", Input).value.endswith("q")
        await pilot.press("ctrl+q")
        assert isinstance(app.screen, ConfirmModal)

    drive(app, body)
