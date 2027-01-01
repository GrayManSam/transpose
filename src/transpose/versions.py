"""Version suffixes carried by meaning, not by spelling.

A pre-release (``2.10_rc1`` in apk, ``2.10~rc1`` in deb and rpm, ``2.10rc1``
in pacman) must sort before ``2.10`` on the target, and a post-release
(``_p1``, ``+dfsg``, ``^git2023``) after it. Each format spells these
differently; copying the characters makes a release candidate sort after the
release, so an upgrade to the real release looks like a downgrade. The
spellings are data (``data/versions.json``, with sources).
"""

from __future__ import annotations

import dataclasses
import re
from dataclasses import dataclass
from functools import cache

from . import datafile
from .model import Dependency, Format, Package


@dataclass(frozen=True, slots=True)
class _Rules:
    pre_words: tuple[str, ...]
    post_words: tuple[str, ...]
    source_markers: dict[str, dict[str, str]]  # format -> marker char -> "pre" | "post"
    target_markers: dict[str, dict[str, str]]  # format -> "pre" | "post" -> marker
    lead_letters: dict[str, dict[str, str]]  # format -> kind -> letters put before a digit


def _nested(value: object, what: str) -> dict[str, dict[str, str]]:
    return {
        k: datafile.text_map(v, f"versions.json {what}.{k}")
        for k, v in datafile.public(datafile.obj(value, f"versions.json {what}")).items()
    }


@cache
def _rules() -> _Rules:
    raw = datafile.load("transpose", "data/versions.json")
    return _Rules(
        pre_words=tuple(datafile.texts(raw.get("pre_words"), "versions.json pre_words")),
        post_words=tuple(datafile.texts(raw.get("post_words"), "versions.json post_words")),
        source_markers=_nested(raw.get("source_markers"), "source_markers"),
        target_markers=_nested(raw.get("target_markers"), "target_markers"),
        lead_letters=_nested(raw.get("lead_letters"), "lead_letters"),
    )


def _split(version: str, source: Format) -> tuple[str, list[tuple[str, str]]]:
    """``version`` -> (base, [(kind, text), ...]) with kind "pre" or "post"."""
    r = _rules()
    if source is Format.APK:
        words = "|".join(r.pre_words + r.post_words)
        pieces = re.split(rf"_(?=(?:{words})\d*(?:_|$))", version)
        parts = []
        for text in pieces[1:]:
            word = re.match(r"[a-z]*", text)
            kind = "pre" if word and word[0] in r.pre_words else "post"
            parts.append((kind, text))
        return pieces[0], parts
    if source is Format.ARCH:
        m = re.search(rf"(?<=\d)((?:{'|'.join(r.pre_words)})\d*)$", version)
        return (version[: m.start()], [("pre", m[1])]) if m else (version, [])
    markers = r.source_markers.get(source.value, {})
    if not markers:
        return version, []
    pieces = re.split(f"([{re.escape(''.join(markers))}])", version)
    return pieces[0], [(markers[c], t) for c, t in zip(pieces[1::2], pieces[2::2], strict=True)]


def _apk_suffix(kind: str, text: str) -> str:
    """One pre/post part in apk's closed vocabulary: ``_rc1``, ``_git2023``, ``_p0``."""
    r = _rules()
    words = r.pre_words if kind == "pre" else r.post_words
    digits = re.search(r"\d+", text)
    number = digits[0] if digits else ""
    head = re.match(r"[a-z]*", text.lower())
    word = head[0] if head else ""
    rest = text[len(word) :]
    if word in words and (not rest or rest.isdigit()):
        return f"_{word}{rest}"
    found = next((w for w in words if w != "p" and w in text.lower()), None)
    return f"_{found or ('pre' if kind == 'pre' else 'p')}{number}"


def translate(version: str, source: Format | None, target: Format) -> str:
    """``version`` (upstream part only) spelled so it sorts the same way on ``target``."""
    if source is None or source is target or Format.TARBALL in (source, target):
        return version
    version = re.sub(r"^[vV](?=\d)", "", version)
    base, parts = _split(version, source)
    if not parts:
        return version
    if target is Format.APK:
        return base + "".join(_apk_suffix(kind, text) for kind, text in parts)
    marks = _rules().target_markers.get(target.value)
    if marks is None:
        return version
    lead = _rules().lead_letters.get(target.value, {})
    out = base
    for kind, text in parts:
        if kind in lead and not text[:1].isalpha():
            text = lead[kind] + text
        out += marks[kind] + text
    return out


def _translate_full(full: str, source: Format | None, target: Format) -> str:
    """The same for a relation's ``[epoch:]version[-release]``."""
    m = re.match(r"^(\d+:)?(.*?)(-[^-]*)?$", full)
    if m is None:
        return full
    return (m[1] or "") + translate(m[2], source, target) + (m[3] or "")


def _dep(d: Dependency, source: Format | None, target: Format) -> Dependency:
    return dataclasses.replace(
        d,
        version=_translate_full(d.version, source, target) if d.version else "",
        alternatives=tuple(_dep(a, source, target) for a in d.alternatives),
    )


def retarget(pkg: Package, target: Format) -> None:
    """Rewrite the package's version and its relations' versions for ``target``,
    with an informational note when the version changed."""
    source = pkg.source_format
    new = translate(pkg.version, source, target)
    if new != pkg.version:
        pkg.note(
            f"version {pkg.version!r} written as {new!r} so it sorts the same way on "
            f"{target.value} (pre- and post-release markers)",
            info=True,
        )
        pkg.version = new
    pkg.relations = {
        rel: [_dep(d, source, target) for d in deps] for rel, deps in pkg.relations.items()
    }
