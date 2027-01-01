"""Small building blocks: step bar, path input, package browser, dialogs."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.screen import ModalScreen
from textual.widgets import Button, DirectoryTree, Input, Label, Static

from . import flow


class StepBar(Static):
    """``1 File › 2 Package › [3 Target] › ...   step 3 of 5``."""

    def __init__(self, current: int) -> None:
        super().__init__(id="stepbar")
        self.current = current

    def render(self) -> Content:
        parts: list[Content] = []
        for i, name in enumerate(flow.STEPS, start=1):
            if i == self.current:
                parts.append(Content.from_markup("[bold $primary]\\[$n $name][/]", n=i, name=name))
            elif i < self.current:
                parts.append(Content.from_markup("$n $name", n=i, name=name))
            else:
                parts.append(Content.from_markup("[$secondary]$n $name[/]", n=i, name=name))
        sep = Content.from_markup("[$secondary] › [/]")
        tail = Content.from_markup(
            "[$secondary]   step $n of $total[/]", n=self.current, total=len(flow.STEPS)
        )
        return sep.join(parts) + tail


class ProblemBox(Static):
    """An error in three plain lines: what happened, why, what to try next."""

    def __init__(self, id: str) -> None:  # noqa: A002 - Textual's own name
        super().__init__("", id=id, classes="problem", markup=False)
        self.display = False

    def show(self, problem: flow.Problem | None) -> None:
        if problem is None:
            self.update("")
            self.display = False
            return
        self.update(f"ERROR  {problem.what}\nWhy:   {problem.why}\nNext:  {problem.next}")
        self.display = True


class PathInput(Input):
    """Path entry: Tab completes like a shell; a dropped file's pasted path is cleaned up."""

    BINDINGS = [Binding("tab", "complete", "Complete")]

    def __init__(
        self,
        cwd: Path,
        *,
        value: str | None = None,
        placeholder: str = "",
        id: str | None = None,  # noqa: A002 (Textual's own keyword)
        classes: str | None = None,
    ) -> None:
        super().__init__(value, placeholder, id=id, classes=classes)
        self.cwd = cwd
        self.matches: tuple[str, ...] = ()

    def action_complete(self) -> None:
        done = flow.complete_path(self.value, self.cwd)
        self.matches = done.matches if len(done.matches) > 1 else ()
        if done.text != self.value:
            self.value = done.text
            self.cursor_position = len(self.value)
        elif not self.matches:
            self.screen.focus_next()
        self.post_message(self.Changed(self, self.value))

    def _on_paste(self, event: events.Paste) -> None:
        text = flow.normalize_path_text(event.text)
        if text:
            self.value = text
            self.cursor_position = len(text)
        event.prevent_default()  # do not also run Input's own paste handler
        event.stop()


class PackageTree(DirectoryTree):
    """Folders plus package files; ``a`` shows every file, backspace goes up a folder."""

    BINDINGS = [
        Binding("backspace", "up", "Up a folder"),
        Binding("a", "toggle_all", "All files"),
    ]

    def __init__(
        self,
        path: Path,
        *,
        id: str | None = None,  # noqa: A002 (Textual's own keyword)
        classes: str | None = None,
    ) -> None:
        super().__init__(path, id=id, classes=classes)
        self.show_all = False

    def filter_paths(self, paths: Iterable[Path]) -> Iterable[Path]:
        out = []
        for p in paths:
            if p.name.startswith("."):
                continue
            try:
                is_dir = p.is_dir()
            except OSError:
                continue
            if is_dir or self.show_all or flow.looks_like_package(p):
                out.append(p)
        return out

    def action_up(self) -> None:
        here = Path(self.path).resolve()
        if here.parent != here:
            self.path = here.parent

    def action_toggle_all(self) -> None:
        self.show_all = not self.show_all
        self.reload()


class ConfirmModal(ModalScreen[bool]):
    """Yes or no. Cancel has focus, so a stray Enter changes nothing."""

    BINDINGS = [
        Binding("y", "answer(True)", "Yes", show=False),
        Binding("n,escape", "answer(False)", "No", show=False),
        Binding("left", "app.focus_previous", show=False),
        Binding("right", "app.focus_next", show=False),
    ]

    def __init__(self, title: str, message: str, yes: str) -> None:
        super().__init__()
        self._title, self._message, self._yes = title, message, yes

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box"):
            yield Label(self._title, classes="modal-title")
            yield Static(self._message, classes="modal-body", markup=False)
            with Horizontal(classes="modal-buttons"):
                yield Button(self._yes, id="yes")
                yield Button("Cancel", id="no")
            yield Static(
                f"← → · enter  ·  y {self._yes.lower()}  ·  n / esc cancel",
                classes="modal-hint",
                markup=False,
            )

    def on_mount(self) -> None:
        self.query_one("#no", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "yes")

    def action_answer(self, yes: bool) -> None:
        self.dismiss(yes)


def reflow(text: str) -> str:
    """Join prose lines into paragraphs so they wrap to the dialog's width.

    Indented lines (key tables) keep their own line breaks.
    """
    out: list[str] = []
    for line in text.splitlines():
        prose = bool(line) and not line.startswith(" ")
        if prose and out and out[-1] and not out[-1].startswith(" "):
            out[-1] += " " + line
        else:
            out.append(line)
    return "\n".join(out)


class HelpModal(ModalScreen[None]):
    """Help for the current step and the keys that work everywhere."""

    BINDINGS = [Binding("escape,f1,question_mark,q,enter", "close", "Close", show=False)]

    def __init__(self, title: str, body: str) -> None:
        super().__init__()
        self._title, self._body = title, reflow(body)

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box", id="help-box"):
            yield Label(self._title, classes="modal-title")
            with VerticalScroll(classes="modal-text"):
                yield Static(self._body, classes="modal-body", markup=False)
            yield Static("esc / F1 close  ·  ↑ ↓ scroll", classes="modal-hint", markup=False)

    def action_close(self) -> None:
        self.dismiss(None)
