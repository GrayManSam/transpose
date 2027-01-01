"""The five wizard steps, one decision per screen.

File → Package → Target → Report → Done. Each screen shows where you are
(step bar), what was found, what will happen next, and its keys (footer).
Reading, checking and writing run in worker threads through the adapter in
``flow`` and the shared pipeline in ``transpose.convert``.
"""

from __future__ import annotations

import contextlib
import dataclasses
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widgets import (
    Button,
    Checkbox,
    DataTable,
    DirectoryTree,
    Footer,
    Input,
    OptionList,
    Static,
)
from textual.widgets.option_list import Option

from .. import convert
from ..compat import Verdict
from ..model import Package, TransposeError
from . import flow
from .widgets import ConfirmModal, HelpModal, PackageTree, PathInput, ProblemBox, StepBar

if TYPE_CHECKING:
    from .app import WizardApp


class WizardScreen(Screen[None]):
    """Common frame: title, step bar, body, footer with the keys."""

    STEP = 1
    HELP = ""
    BINDINGS = [
        Binding("escape", "back", "Back"),
        # q types a letter in a text box, so there the footer shows the quit key
        # that always works. Priority, so this shown binding wins over the app's
        # hidden ctrl+q while a box has focus; both do the same thing.
        Binding("ctrl+q", "typing_quit", "Quit", priority=True),
    ]

    @property
    def wizard(self) -> WizardApp:
        from .app import WizardApp

        app = self.app
        assert isinstance(app, WizardApp)
        return app

    def compose(self) -> ComposeResult:
        yield Static("transpose  ·  convert a Linux package for another distro", id="title")
        yield StepBar(self.STEP)
        with Vertical(id="body"):
            yield from self.body()
        yield Footer()

    def body(self) -> ComposeResult:
        yield from ()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action == "back":
            if self.STEP == 1:
                return False
            return None if self.wizard.working else True  # shown dimmed while busy
        if action == "typing_quit":
            return isinstance(self.focused, Input)
        if action == "ai_help":
            if not flow.needs_ai_help(self.wizard.state.plan):
                return False
            return None if self.wizard.working else True
        return True

    def action_back(self) -> None:
        self.wizard.go_back()

    def action_typing_quit(self) -> None:
        self.wizard.action_request_quit()

    def on_descendant_focus(self) -> None:
        self.refresh_bindings()

    def on_descendant_blur(self) -> None:
        self.refresh_bindings()

    def work_changed(self) -> None:
        """Show what is running and hold back the keys that would disturb it."""
        w = self.wizard
        status = self.query_one("#status", Static)
        if w.working:
            then = (
                "quitting when this is done"
                if w.quit_pending
                else "esc and q wait until this is done"
            )
            status.update(f"{w.working}  ·  {then}")
        status.display = bool(w.working)
        self.hold_controls(bool(w.working))
        self.refresh_bindings()

    def hold_controls(self, busy: bool) -> None:
        """Disable this step's controls while work runs (screens override)."""

    # AI help on RED (SPEC 6b): Report and Done offer it, both write the same file.

    def ai_help_dir(self) -> Path | None:
        """Where the AI-help prompt goes: next to the output (screens override)."""
        return None

    def ai_help_button(self) -> ComposeResult:
        if flow.needs_ai_help(self.wizard.state.plan):
            yield Button("Get AI help", id="ai-help")

    @on(Button.Pressed, "#ai-help")
    def _ai_help_pressed(self, event: Button.Pressed) -> None:
        self.action_ai_help()

    def action_ai_help(self) -> None:
        plan, out_dir = self.wizard.state.plan, self.ai_help_dir()
        if plan is None or out_dir is None or self.wizard.working:
            return
        try:
            path, how = flow.write_ai_help(plan, out_dir)
        except (OSError, TransposeError) as e:
            problem = flow.explain(e, "write")
            self.app.push_screen(
                HelpModal("Could not write the AI help prompt", f"{problem.why}\n\n{e}")
            )
            return
        self.app.push_screen(HelpModal("AI help prompt written", how))
        self.query_one("#ai-help", Button).label = f"AI help: {path.name}"


# ── 1 File ───────────────────────────────────────────────────────────────────


class FileScreen(WizardScreen):
    STEP = 1
    HELP = """\
Step 1 of 5: choose the package file to convert.

Type or paste a path in the box, or drag a file from your file manager into
the terminal: the pasted path is cleaned up (quotes, file://, escapes).

  tab          complete the path (again: go to the browser)
  enter        open the file, or show that folder in the browser
  ↓ / tab      move to the folder browser
  ↑ ↓ enter    browser: move, open a folder, choose a file
  backspace    browser: up one folder
  a            browser: all files / package files only

The browser shows .deb, .rpm, .apk, .pkg.tar.zst/.xz and .tar.gz/.tar.zst
files by default. transpose still checks what a file really is by its
content, not its name. Nothing is changed in this step."""

    BINDINGS = [
        Binding("down", "browse", "Browse"),
    ]

    def body(self) -> ComposeResult:
        cwd = self.wizard.start_dir
        self.folder = cwd  # the one active folder: shown, completed in, typed paths resolve here
        yield Static("Which package do you want to convert?", classes="question")
        yield PathInput(cwd, placeholder="path to a package file (tab completes)", id="path")
        yield Static("", id="matches", markup=False)
        yield Static(f"Folder: {cwd}", id="folder", markup=False)
        yield PackageTree(cwd, id="tree")
        yield Static(
            "tab complete · enter open · ↓ browse · F1 help · ctrl+q quit",
            classes="keys",
            markup=False,
        )
        yield ProblemBox(id="problem")
        yield Static("", id="status", markup=False)

    def on_mount(self) -> None:
        self.query_one("#status", Static).display = False
        self.query_one("#matches", Static).display = False
        self.query_one("#path", PathInput).focus()

    def action_browse(self) -> None:
        if isinstance(self.focused, PathInput):
            self.query_one("#tree", PackageTree).focus()

    @on(Input.Changed, "#path")
    def _typed(self, event: Input.Changed) -> None:
        inp = self.query_one("#path", PathInput)
        hint = self.query_one("#matches", Static)
        if inp.matches:
            shown = "  ".join(inp.matches[:8]) + ("  …" if len(inp.matches) > 8 else "")
            hint.update(f"Matches: {shown}")
            hint.display = True
        else:
            hint.display = False

    @on(Input.Submitted, "#path")
    def _submitted(self, event: Input.Submitted) -> None:
        tree = self.query_one("#tree", PackageTree)
        if not event.value.strip():
            tree.focus()
            return
        path = flow.resolve_input(event.value, self.folder)
        if path.is_dir():
            self._show_folder(path)
            tree.focus()
            return
        self.open(path)

    def _show_folder(self, path: Path) -> None:
        self.query_one("#tree", PackageTree).path = path
        self.query_one("#path", PathInput).value = ""
        self._use_folder(path)

    def _use_folder(self, path: Path) -> None:
        self.folder = path
        self.query_one("#path", PathInput).cwd = path
        self.query_one("#folder", Static).update(f"Folder: {path}")

    @on(DirectoryTree.FileSelected, "#tree")
    def _picked(self, event: DirectoryTree.FileSelected) -> None:
        self.query_one("#path", PathInput).value = str(event.path)
        self.open(event.path)

    @on(DirectoryTree.DirectorySelected, "#tree")
    def _folder(self, event: DirectoryTree.DirectorySelected) -> None:
        self._use_folder(Path(event.path))

    def open(self, path: Path) -> None:
        if self.wizard.working:  # already reading a file
            return
        with contextlib.suppress(OSError, RuntimeError):  # else shown as typed
            path = path.resolve()
        problem = self.query_one("#problem", ProblemBox)
        problem.show(None)
        if not path.is_file():
            problem.show(
                flow.Problem(
                    f"{path}: no such file",
                    "Nothing exists at that path, or it is not a regular file.",
                    "Check the spelling, or press tab to complete, or pick it in the browser.",
                )
            )
            return
        if self.wizard.begin_work(f"Reading {path.name} …"):
            self._read(path)

    @work(thread=True, exclusive=True, group="read")
    def _read(self, path: Path) -> None:
        try:
            pkg = convert.inspect(path)
        except Exception as e:  # shown to the person, never a crash
            self.app.call_from_thread(self._failed, e)
            return
        self.app.call_from_thread(self._opened, path, pkg)

    def _failed(self, exc: Exception) -> None:
        if self.wizard.end_work():
            return
        self.query_one("#problem", ProblemBox).show(flow.explain(exc, "read"))

    def _opened(self, path: Path, pkg: Package) -> None:
        if self.wizard.end_work():
            return
        self.wizard.opened(path, pkg)


# ── 2 Package ────────────────────────────────────────────────────────────────


class PackageScreen(WizardScreen):
    STEP = 2
    HELP = """\
Step 2 of 5: check this is the package you meant.

The card shows what transpose read from the file: its format, name,
version, architecture, dependencies, maintainer scripts and files.
Nothing has been converted or written yet.

  enter    continue to choose a target
  esc      back to choose another file"""

    BINDINGS = [Binding("enter", "next", "Continue", priority=True)]

    def body(self) -> ComposeResult:
        st = self.wizard.state
        assert st.path is not None and st.package is not None
        yield Static("Is this the package you want to convert?", classes="question")
        table = Text()
        for label, value in flow.package_rows(st.package, st.path):
            table.append(f"{label:>13}  ", style="bold")
            table.append(f"{value}\n")
        table.append(f"{'From':>13}  ", style="bold")
        table.append(str(st.path))
        with VerticalScroll(id="card"):
            yield Static(table, id="card-text")
        yield Static("enter continue  ·  esc choose another file", classes="hint")

    def action_next(self) -> None:
        self.wizard.push_screen(TargetScreen())


# ── 3 Target ─────────────────────────────────────────────────────────────────


class TargetScreen(WizardScreen):
    STEP = 3
    HELP = """\
Step 3 of 5: choose the system the package should install on.

This machine's distro is selected when transpose recognises it. The list
has every distro profile transpose knows, then the plain formats: a format
name uses that format's usual distro for the check (deb: Ubuntu 24.04),
and tarball is a portable archive with install.sh for any distro.

"no writer" means this build cannot write that format yet: you can still
see the compatibility report, but nothing can be written.

  ↑ ↓ or j k   move
  enter        check against this target (nothing is written)
  esc          back to the package card"""

    BINDINGS = [
        Binding("j", "cursor('down')", show=False),
        Binding("k", "cursor('up')", show=False),
    ]

    LABEL_WIDTH = 38

    def body(self) -> ComposeResult:
        w = self.wizard
        self.choices = flow.target_choices(w.host)
        host = w.host.label if w.host else "not recognised"
        yield Static("Convert it for which system?", classes="question")
        yield Static(f"This machine: {host}", id="host", markup=False)
        options = []
        for c in self.choices:
            label = (
                c.label
                if len(c.label) <= self.LABEL_WIDTH
                else c.label[: self.LABEL_WIDTH - 1] + "…"
            )
            row = Text(f"{label:<{self.LABEL_WIDTH}} {c.format.value:<7} ")
            row.append(c.flags, style="bold" if c.is_host else "dim")
            options.append(Option(row, id=c.key))
        yield OptionList(*options, id="targets")
        yield Static("", id="describe", markup=False)
        yield Static(
            "↑ ↓ choose · enter check this target (nothing is written) · esc back · F1 help",
            classes="keys",
            markup=False,
        )
        yield ProblemBox(id="problem")
        yield Static("", id="status", markup=False)

    def on_mount(self) -> None:
        self.query_one("#status", Static).display = False
        targets = self.query_one("#targets", OptionList)
        targets.highlighted = flow.default_index(self.choices)
        targets.focus()
        self._describe(targets.highlighted)

    def action_cursor(self, direction: str) -> None:
        targets = self.query_one("#targets", OptionList)
        if direction == "down":
            targets.action_cursor_down()
        else:
            targets.action_cursor_up()

    def _describe(self, index: int | None) -> None:
        text = self.choices[index].describe() if index is not None else ""
        self.query_one("#describe", Static).update(text)

    @on(OptionList.OptionHighlighted, "#targets")
    def _highlighted(self, event: OptionList.OptionHighlighted) -> None:
        self._describe(event.option_index)

    @on(OptionList.OptionSelected, "#targets")
    def _selected(self, event: OptionList.OptionSelected) -> None:
        choice = self.choices[event.option_index]
        st = self.wizard.state
        assert st.path is not None
        name = st.package.name if st.package else st.path.name
        if not self.wizard.begin_work(f"Checking {name} for {choice.label} …"):
            return  # a check is already running
        self.query_one("#problem", ProblemBox).show(None)
        self._prepare(st.path, choice)

    def hold_controls(self, busy: bool) -> None:
        targets = self.query_one("#targets", OptionList)
        targets.disabled = busy
        if not busy:
            targets.focus()

    @work(thread=True, exclusive=True, group="prepare")
    def _prepare(self, path: Path, choice: flow.TargetChoice) -> None:
        try:
            plan = convert.prepare(path, choice.key)
        except Exception as e:  # shown to the person, never a crash
            self.app.call_from_thread(self._failed, e)
            return
        self.app.call_from_thread(self._prepared, choice, plan)

    def _failed(self, exc: Exception) -> None:
        if self.wizard.end_work():
            return
        self.query_one("#problem", ProblemBox).show(flow.explain(exc, "prepare"))

    def _prepared(self, choice: flow.TargetChoice, plan: convert.Plan) -> None:
        if self.wizard.end_work():  # quitting: this check is never shown
            plan.close()
            return
        self.wizard.prepared(choice, plan)


# ── 4 Report ─────────────────────────────────────────────────────────────────


class ReportScreen(WizardScreen):
    STEP = 4
    HELP = """\
Step 4 of 5: read the report, then decide whether to write the file.

  GREEN   expected to install and run
  YELLOW  installs; some things need a human look
  RED     will not run as-is; writing asks you to confirm first

Findings say what was seen, the detail, and what to do about it. The
dependency table shows each dependency of the original package and the
name it will have on the target, and how that was decided.

The bottom shows exactly which file will be written and where. Nothing is
written until you press w (or the Write button). Nothing is ever installed.

  w             write the file
  o             change the output folder (enter: back to Write)
  a             RED only: write a prompt for an AI coding assistant
  tab           move: report, output folder, Write button
  esc           back to the targets (this check is discarded)"""

    BINDINGS = [
        Binding("w", "write", "Write"),
        Binding("o", "folder", "Output folder"),
        Binding("a", "ai_help", "Get AI help"),
    ]

    def body(self) -> ComposeResult:
        st = self.wizard.state
        plan, choice = st.plan, st.target
        assert plan is not None and choice is not None
        pkg = plan.package
        with VerticalScroll(id="report"):
            yield Static(
                f"{pkg.name} {pkg.full_version}  →  {choice.label}"
                + (f" ({plan.target_format.value})" if choice.distro else ""),
                classes="question",
                markup=False,
            )
            yield from self._verdict(plan)
            if plan.mapping:
                yield Static("Dependencies", classes="section")
                table: DataTable[str] = DataTable(
                    id="mapping", cursor_type="row", zebra_stripes=False
                )
                table.add_columns("Relation", "Original", "On target", "How", "Note")
                for row in flow.mapping_rows(plan):
                    table.add_row(*row)
                yield table
            elif plan.target is None and (unmapped := flow.unmapped_rows(pkg)):
                yield Static(
                    "Dependencies: not mapped. A plain tarball has no target distro, so these"
                    " keep their original names; make sure the target system provides them.",
                    classes="section",
                    markup=False,
                )
                table = DataTable(id="mapping", cursor_type="row", zebra_stripes=False)
                table.add_columns("Relation", "Original", "On target", "How", "Note")
                for row in unmapped:
                    table.add_row(*row)
                yield table
            else:
                yield Static("Dependencies: none to map.", classes="section", markup=False)
        with Vertical(id="output"):
            with Horizontal(id="out-row"):
                yield Static("Output folder ", classes="label")
                yield Input(str(self.wizard.out_dir), id="out-dir", compact=True)
            if pkg.scripts.present():
                yield Checkbox("Carry maintainer scripts over", value=True, id="keep-scripts")
            yield Static("", id="will-write", markup=False)
            with Horizontal(id="actions"):
                yield Button("Write", id="write")
                yield from self.ai_help_button()
            yield ProblemBox(id="problem")
            yield Static("", id="status", markup=False)

    def _verdict(self, plan: convert.Plan) -> ComposeResult:
        report = plan.report
        if report is None:
            yield Static(
                "NO CHECK  A plain tarball has no target distro, so there is nothing to check"
                " it against. Its install.sh copies the files; dependencies are up to you.",
                id="verdict",
                classes="verdict none",
                markup=False,
            )
            return
        v = report.verdict
        yield Static(
            f"{v.value.upper()}  {flow.VERDICT_MEANING[v]}",
            id="verdict",
            classes=f"verdict {v.value}",
            markup=False,
        )
        if not report.findings:
            yield Static("No findings.", classes="finding", markup=False)
        for f in report.findings:
            yield Static(
                f"{f.verdict.value.upper():<6}  {f.title}",
                classes=f"finding {f.verdict.value}",
                markup=False,
            )
            cli = flow.cli_only_fix(plan, f.fix) if plan and f.fix else ""
            more = "\n".join(
                [
                    *([f.detail] if f.detail else []),
                    *([f"Fix: {f.fix}"] if f.fix else []),
                    *([cli] if cli else []),
                ]
            )
            if more:
                yield Static(more, classes="finding-more", markup=False)

    def on_mount(self) -> None:
        self.query_one("#status", Static).display = False
        self._refresh_target()
        self.query_one("#write", Button).focus()

    def action_folder(self) -> None:
        self.query_one("#out-dir", Input).focus()

    def on_screen_resume(self) -> None:
        self._refresh_target()  # coming back from Done: the file now exists

    def _out_dir(self) -> Path:
        text = self.query_one("#out-dir", Input).value
        return flow.resolve_input(text or ".", self.wizard.start_dir)

    def ai_help_dir(self) -> Path | None:
        return self._out_dir()

    def _refresh_target(self) -> Path | None:
        plan = self.wizard.state.plan
        if plan is None:  # leaving: the check was discarded (start over, quit)
            return None
        will = self.query_one("#will-write", Static)
        button = self.query_one("#write", Button)
        try:
            out = flow.planned_output(plan, self._out_dir())
        except TransposeError as e:
            will.update(f"Cannot write: {e}. {flow.writable_hint()}")
            button.disabled = True
            return None
        if flow.same_file(out, plan.source):
            will.update(
                f"Cannot write: {out} is the file you are converting. "
                "Press o to choose another output folder."
            )
            button.disabled = True
            return None
        exists = "  (exists: will ask before replacing)" if out.exists() else ""
        will.update(f"Will write: {out}{exists}")
        button.disabled = bool(self.wizard.working)
        return out

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action in ("write", "folder") and self.wizard.working:
            return None  # shown dimmed while the file is being written
        return super().check_action(action, parameters)

    def hold_controls(self, busy: bool) -> None:
        for widget in self.query("#out-dir, #keep-scripts, #ai-help"):
            widget.disabled = busy
        self.query_one("#write", Button).disabled = busy
        if not busy:
            self._refresh_target()
            button = self.query_one("#write", Button)
            if not button.disabled:
                button.focus()

    @on(Input.Changed, "#out-dir")
    def _out_changed(self, event: Input.Changed) -> None:
        self._refresh_target()

    @on(Input.Submitted, "#out-dir")
    def _out_done(self, event: Input.Submitted) -> None:
        self.query_one("#write", Button).focus()

    @on(Button.Pressed, "#write")
    def _write_pressed(self, event: Button.Pressed) -> None:
        self.action_write()

    def action_write(self) -> None:
        if self.wizard.working:  # a write is already running
            return
        out = self._refresh_target()
        plan = self.wizard.state.plan
        if out is None or plan is None:
            return
        red = plan.report is not None and plan.report.verdict is Verdict.RED

        def after_overwrite(ok: bool | None) -> None:
            if ok:
                self._start_write()

        def after_red(ok: bool | None) -> None:
            if not ok:
                return
            if out.exists():
                self._ask_overwrite(out, after_overwrite)
            else:
                self._start_write()

        if red:
            self.app.push_screen(
                ConfirmModal(
                    "The report is RED",
                    "transpose expects this package NOT to run on "
                    f"{plan.report.target.label if plan.report else 'the target'} as it is. "
                    f"Write {out.name} anyway?",
                    "Write anyway",
                ),
                after_red,
            )
        elif out.exists():
            self._ask_overwrite(out, after_overwrite)
        else:
            self._start_write()

    def _ask_overwrite(self, out: Path, then: Callable[[bool | None], None]) -> None:
        self.app.push_screen(
            ConfirmModal(
                "Replace the existing file?",
                f"{out} already exists. Replacing it cannot be undone.",
                "Replace",
            ),
            then,
        )

    def _start_write(self) -> None:
        keep = True
        boxes = self.query("#keep-scripts")
        if boxes:
            keep = self.query_one("#keep-scripts", Checkbox).value
        out = self._refresh_target()
        plan = self.wizard.state.plan
        if out is None or plan is None:
            return
        if not self.wizard.begin_work(f"Writing {out.name} …"):
            return
        self.query_one("#problem", ProblemBox).show(None)
        self._write(plan, self._out_dir(), keep)

    @work(thread=True, exclusive=True, group="write")
    def _write(self, plan: convert.Plan, out_dir: Path, keep_scripts: bool) -> None:
        # Plan.write builds in a temp folder and renames into place only on
        # success, so a failure here never leaves a half-written package.
        try:
            out = plan.write(out_dir, keep_scripts=keep_scripts)
        except Exception as e:  # shown to the person, never a crash
            self.app.call_from_thread(self._failed, e)
            return
        self.app.call_from_thread(self._written, out)

    def _failed(self, exc: Exception) -> None:
        self.wizard.end_work(failed_write=True)
        problem = flow.explain(exc, "write")
        self.query_one("#problem", ProblemBox).show(
            dataclasses.replace(problem, why=f"{problem.why} No file was written.")
        )

    def _written(self, out: Path) -> None:
        if self.wizard.end_work():  # quitting: the file is complete, nothing else to show
            return
        self.wizard.written(out)


# ── 5 Done ───────────────────────────────────────────────────────────────────


class DoneScreen(WizardScreen):
    STEP = 5
    HELP = """\
Step 5 of 5: the file is written.

transpose never installs anything and never runs package scripts. To
install the file, run the command shown yourself (it needs sudo). Read the
report again first if it was YELLOW or RED.

  c      copy the install command (if the terminal allows)
  n      convert another package
  a      RED only: write a prompt for an AI coding assistant
  esc    back to the report
  q      quit"""

    BINDINGS = [
        Binding("c", "copy", "Copy command"),
        Binding("n", "again", "Convert another"),
        Binding("a", "ai_help", "Get AI help"),
    ]

    def body(self) -> ComposeResult:
        st = self.wizard.state
        assert st.written is not None and st.plan is not None and st.target is not None
        self.command = flow.install_command(st.written, st.plan.target, st.plan.target_format)
        yield Static("Done. The converted package is written.", classes="question")
        yield Static(f"Wrote  {st.written}", id="wrote", markup=False)
        if self.command:
            yield Static(
                f"To install it on {st.target.label}, run:", classes="section", markup=False
            )
            yield Static(self.command, id="command", markup=False)
        else:
            yield Static("No install command is known for this target.", id="command", markup=False)
        if st.plan.write_notes:
            yield Static("Notes from writing it:", classes="section", markup=False)
            with VerticalScroll(id="notes"):
                for note in st.plan.write_notes:
                    yield Static(f"- {note}", classes="note", markup=False)
        yield Static(
            "transpose installed nothing and ran no package scripts.", classes="hint", markup=False
        )
        if flow.needs_ai_help(st.plan):
            yield Static(
                "The report was RED: repackaging alone cannot make it run there. An AI coding"
                " assistant can help with the real fix.",
                classes="hint",
                markup=False,
            )
            with Horizontal(id="actions"):
                yield from self.ai_help_button()

    def ai_help_dir(self) -> Path | None:
        written = self.wizard.state.written
        return written.parent if written else None

    def action_copy(self) -> None:
        if self.command:
            self.app.copy_to_clipboard(self.command)
            self.notify("Install command copied to the clipboard.", timeout=4)

    def action_again(self) -> None:
        self.wizard.start_over()
