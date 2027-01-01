"""The transpose wizard: File → Package → Target → Report → Done.

Keys that work on every step: F1 (or ?) help, esc back, q quit (ctrl+q
while typing in a box), ctrl+t light/dark theme. Quitting asks first only
when a checked conversion has not been written yet.

While a file is being read, checked or written, esc is held back and a quit
waits for that work to finish, so the staging folder is never removed under
a running write and no half-written file is left behind.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from textual.app import App
from textual.binding import Binding
from textual.widgets import Input

from .. import convert, distros
from ..distros import Distro
from ..model import Package
from . import flow
from .screens import DoneScreen, FileScreen, PackageScreen, ReportScreen, WizardScreen
from .theme import DARK, LIGHT
from .widgets import ConfirmModal, HelpModal

__all__ = ["WizardApp", "WizardState", "run"]

GLOBAL_KEYS = """\

Keys on every step
  F1 or ?      this help
  esc          back one step
  tab          next box or list
  q            quit (ctrl+q while typing in a box)
  ctrl+t       light / dark theme

transpose never installs anything and never runs package scripts."""


@dataclass(slots=True)
class WizardState:
    path: Path | None = None
    package: Package | None = None
    target: flow.TargetChoice | None = None
    plan: convert.Plan | None = None
    written: Path | None = None

    def drop_plan(self) -> None:
        if self.plan is not None:
            self.plan.close()
        self.plan = None
        self.target = None
        self.written = None


_DETECT = object()


class WizardApp(App[int]):
    TITLE = "transpose"
    CSS_PATH = "wizard.tcss"
    ENABLE_COMMAND_PALETTE = False
    BINDINGS = [
        Binding("f1", "help", "Help", priority=True),
        Binding("question_mark", "help", "Help", show=False),
        Binding("q", "quit_key", "Quit"),
        Binding("ctrl+q,ctrl+c", "request_quit", "Quit", show=False, priority=True),
        Binding("ctrl+t", "toggle_theme", "Theme", show=False),
    ]

    def __init__(
        self,
        *,
        start_dir: Path | None = None,
        out_dir: Path | None = None,
        host: Distro | None | object = _DETECT,
    ) -> None:
        super().__init__()
        self.start_dir = (start_dir or Path.cwd()).resolve()
        self.out_dir = (out_dir or Path.cwd()).resolve()
        self.host: Distro | None = (
            distros.detect_host() if host is _DETECT else host if isinstance(host, Distro) else None
        )
        self.state = WizardState()
        self.working = ""  # what a worker is doing now ("" when idle)
        self.quit_pending = False

    def on_mount(self) -> None:
        self.register_theme(DARK)
        self.register_theme(LIGHT)
        self.theme = DARK.name
        self.push_screen(FileScreen())

    # ── navigation ───────────────────────────────────────────────────────────

    def opened(self, path: Path, pkg: Package) -> None:
        self.state.path, self.state.package = path, pkg
        self.push_screen(PackageScreen())

    def prepared(self, choice: flow.TargetChoice, plan: convert.Plan) -> None:
        self.state.drop_plan()
        self.state.target, self.state.plan = choice, plan
        self.push_screen(ReportScreen())

    def written(self, out: Path) -> None:
        self.state.written = out
        self.push_screen(DoneScreen())

    # ── background work ──────────────────────────────────────────────────────

    def begin_work(self, what: str) -> bool:
        """Claim the one worker slot; False while other work is still running."""
        if self.working:
            return False
        self.working = what
        self._work_changed()
        return True

    def end_work(self, *, failed_write: bool = False) -> bool:
        """Release the slot. True when a quit was waiting: the caller must stop.

        A write that failed cancels a waiting quit: the person asked to quit
        after the file was saved, and it was not, so the error must be seen.
        """
        self.working = ""
        if self.quit_pending and failed_write:
            self.quit_pending = False
        if self.quit_pending:
            self.finish()
            return True
        if isinstance(self.screen, HelpModal):  # results show on the step, not under help
            self.pop_screen()
        self._work_changed()
        return False

    def _work_changed(self) -> None:
        screen = self.screen
        if isinstance(screen, WizardScreen):
            screen.work_changed()

    # ── navigation (held back while work runs) ───────────────────────────────

    def go_back(self) -> None:
        screen = self.screen
        if isinstance(screen, FileScreen) or not isinstance(screen, WizardScreen):
            return
        if self.working:
            self.bell()
            return
        if isinstance(screen, ReportScreen):
            self.state.drop_plan()
        elif isinstance(screen, PackageScreen):
            self.state.path = self.state.package = None
        self.pop_screen()

    def start_over(self) -> None:
        if self.working:
            self.bell()
            return
        self.state.drop_plan()
        self.state.path = self.state.package = None
        while not isinstance(self.screen, FileScreen):
            self.pop_screen()

    # ── keys on every step ───────────────────────────────────────────────────

    def action_help(self) -> None:
        screen = self.screen
        if isinstance(screen, HelpModal):  # F1 toggles
            screen.dismiss(None)
            return
        if not isinstance(screen, WizardScreen):
            return
        name = flow.STEPS[screen.STEP - 1]
        self.push_screen(HelpModal(f"Help: {name}", screen.HELP + "\n" + GLOBAL_KEYS))

    def would_lose_work(self) -> bool:
        st = self.state
        return st.plan is not None and st.written is None

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        # q types a letter in a text box; the screen shows ctrl+q there instead
        return not (action == "quit_key" and isinstance(self.focused, Input))

    def action_quit_key(self) -> None:
        self.action_request_quit()

    def action_request_quit(self) -> None:
        if isinstance(self.screen, ConfirmModal | HelpModal):
            return
        if self.working:
            # never pull the staging folder out from under a running worker
            self.quit_pending = True
            self._work_changed()
            return
        if not self.would_lose_work():
            self.finish()
            return

        def answered(yes: bool | None) -> None:
            if yes:
                self.finish()

        self.push_screen(
            ConfirmModal(
                "Quit without writing?",
                "The checked conversion has not been written yet. Quitting discards it;"
                " nothing is saved.",
                "Quit",
            ),
            answered,
        )

    def finish(self) -> None:
        self.state.drop_plan()
        self.exit(0)

    def action_toggle_theme(self) -> None:
        self.theme = LIGHT.name if self.theme == DARK.name else DARK.name


def run() -> int:
    app = WizardApp()
    try:
        code = app.run()
    finally:
        app.state.drop_plan()
    return code or 0
