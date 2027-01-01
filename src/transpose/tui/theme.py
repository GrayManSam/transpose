"""Themes shared with the First Chair console: near-black stage, brass accent.

Values match First Chair's ``firstchair-dark`` / ``firstchair-light`` so the
family looks the same. Colour is never the only signal: every verdict and step
also carries its word (GREEN, YELLOW, RED; "step 3 of 5").
"""

from __future__ import annotations

from textual.theme import Theme

DARK = Theme(
    name="transpose-dark",
    primary="#f2aa3c",
    secondary="#9a978f",
    accent="#f2aa3c",
    foreground="#f4f1ea",
    background="#16171a",
    surface="#1e1f23",
    panel="#2a2c31",
    success="#9ddbb4",
    warning="#e6c07b",
    error="#ffb4a8",
    dark=True,
    variables={
        "footer-key-foreground": "#f2aa3c",
        "block-cursor-background": "#2a2c31",
        "block-cursor-foreground": "#f4f1ea",
        "block-cursor-text-style": "none",
    },
)

LIGHT = Theme(
    name="transpose-light",
    primary="#7f5014",
    secondary="#4a433a",
    accent="#7f5014",
    foreground="#1c1915",
    background="#fffbf5",
    surface="#f4efe6",
    panel="#e8e0d3",
    success="#1b5e3b",
    warning="#7a5410",
    error="#8e2f24",
    dark=False,
    variables={
        "footer-key-foreground": "#7f5014",
        "block-cursor-background": "#e8e0d3",
        "block-cursor-foreground": "#1c1915",
        "block-cursor-text-style": "none",
    },
)
