"""Enforce the shared theme in the site's stylesheets (unification rule R5).

Every font size a rule declares must be one of the reference theme's --t-* scale steps, and every
colour a rule declares must come through a token (a var(--...) reference), not a raw literal. Token
definitions themselves (the --... custom properties in :root) are where the literal values live, so
they are not checked here; check_contrast.py measures those values instead. The reference build
carries the canonical version of this check and the others copy it; until that build lands its
script in the shared notes, this is the Hub's own implementation of the same rule.

Both hex literals (#rgb..#rrggbbaa) and the functional colour forms (rgb(), rgba(), hsl(), hsla()
and the other CSS colour functions, with any numeric arguments) are caught when they appear in a
rule, not only hex.

Allow-list (rule R1 and R2 keep the allow-list in the check's own file):
  - Sizes: the eight --t-* steps below, a responsive `clamp(var(--t-A), <fluid>, var(--t-B))` whose
    lower and upper bounds are scale steps (a heading stepping down a step on a phone), plus the
    wall-mode root scale `font-size: 125%` on `html[data-wall="1"]`, which raises the root so every
    rem token follows it.
  - Colours: every colour in a rule is a var(--tsw-*) token, so nothing raw is allowed in a rule.
    The tokens that go beyond the reference palette are the data/severity colours (--tsw-red,
    --tsw-red-text, --tsw-green, --tsw-amber-text: exploitation and service-health indicators) and
    --tsw-border-strong (a control border tuned to meet the 3:1 non-text contrast rule that the
    reference --line-2 does not). They are defined in the token block and used only through var(),
    so they are listed here as the documented exceptions, not as raw literals a rule may carry.
  - The vendored platform bar (every rule whose selector names a `.tsw-bar` class) is kept
    byte-for-byte and identical across the four sites, so it is out of this per-site scope and its
    rules are skipped here (its one raw size, 13px, equals --t-13; its colours are --tsw-bar-* tokens).

Usage: python -I tests/check_style_tokens.py   (prints every offending declaration; exit 1 on any)
"""
from pathlib import Path
import re
import sys

SITE = Path(__file__).resolve().parent.parent / "site"

# The reference theme's eight scale steps.
SCALE = {"--t-12", "--t-13", "--t-14", "--t-16", "--t-18", "--t-22", "--t-28", "--t-36"}

# Documented size exceptions, matched on the normalised "prop:value" (whitespace removed, lowercased).
ALLOWED_SIZE_DECLS = {"font-size:125%"}

# Colours beyond the shared reference palette, kept as tokens with their reason (used only via var()).
DATA_COLOUR_TOKENS = {
    "--tsw-red": "severity: exploited and critical indicators",
    "--tsw-red-text": "severity: KEV and known-exploited text",
    "--tsw-green": "severity: resolved and operational",
    "--tsw-amber-text": "severity: reported exploitation and minor service-health",
    "--tsw-border-strong": "control border tuned for WCAG 1.4.11 3:1; the reference --line-2 fails it",
}

RULE = re.compile(r"([^{}]+)\{([^{}]*)\}")
DECLARATION = re.compile(r"([\w-]+)\s*:\s*([^;{}]+)")
# Selectors of the vendored platform bar: kept byte-for-byte across sites, out of this scope.
VENDORED = (".tsw-bar",)
VAR = re.compile(r"var\(\s*(--[\w-]+)")
SIZE_UNIT = re.compile(r"(?<![\w.-])\d*\.?\d+(px|rem|em|%)(?![\w-])")
SIZE_KEYWORDS = {"smaller", "larger", "x-small", "xx-small", "small", "medium", "large", "x-large", "xx-large"}
HEX = re.compile(r"#[0-9a-fA-F]{3,8}(?![\w-])")
COLOUR_FN = re.compile(r"(?<![\w-])(rgb|rgba|hsl|hsla|hwb|lab|lch|oklab|oklch)\(")
NAMED = re.compile(
    r"(?<![\w-])(red|green|blue|black|white|gray|grey|orange|yellow|purple|pink|cyan|magenta|"
    r"silver|gold|navy|teal|lime|maroon|olive|aqua|fuchsia|crimson|coral|salmon|khaki|violet|indigo)"
    r"(?![\w-])",
    re.I,
)
INHERITED = {"inherit", "initial", "unset", "revert", "revert-layer"}


def _split_top(text):
    """Split on commas that are not inside parentheses (clamp()/min()/max() arguments)."""
    parts, depth, start = [], 0, 0
    for i, ch in enumerate(text):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(text[start:i])
            start = i + 1
    parts.append(text[start:])
    return parts


def _size_problem(value):
    """The size half of a font-size or font-shorthand value, before any /line-height."""
    size_part = value.split("/")[0]
    norm = size_part.strip().lower()
    if norm in INHERITED or norm == "":
        return None
    # A responsive clamp is allowed when its lower and upper bounds are --t-* scale steps; the middle
    # (fluid) term is the interpolation, as the reference build steps a title down a step on a phone.
    clamp = re.match(r"clamp\((.*)\)\s*$", size_part.strip(), re.S)
    if clamp:
        args = _split_top(clamp.group(1))
        if len(args) == 3:
            bounds = [re.fullmatch(r"\s*var\(\s*(--t-[\w-]+)\s*\)\s*", args[i]) for i in (0, 2)]
            if all(match and match.group(1) in SCALE for match in bounds):
                return None
        return "clamp bounds must be --t-* scale steps"
    used = VAR.findall(size_part)
    if SIZE_UNIT.search(size_part):
        return "raw size (not a --t-* step)"
    non_scale = [name for name in used if name not in SCALE]
    if non_scale:
        return "size token is not a --t-* step: " + ", ".join(non_scale)
    if not any(name in SCALE for name in used):
        for word in norm.replace(",", " ").split():
            if word in SIZE_KEYWORDS:
                return "size keyword (not a --t-* step)"
        return "size is not a --t-* step"
    return None


def _colour_problem(value):
    if HEX.search(value):
        return "raw colour literal (use a var(--tsw-*) token)"
    if COLOUR_FN.search(value):
        return "raw colour function (use a var(--tsw-*) token)"
    if NAMED.search(value):
        return "named colour (use a var(--tsw-*) token)"
    return None


def problems(site=SITE):
    found = []
    for path in sorted(Path(site).rglob("*.css")):
        css = re.sub(r"/\*.*?\*/", "", path.read_text(encoding="utf-8"), flags=re.S)
        # Walk leaf rules (selector { declarations }); the regex matches brace-free bodies, so a
        # rule nested in an @media block is matched on its own, with its own selector.
        for selector, body in RULE.findall(css):
            if any(mark in selector for mark in VENDORED):
                continue  # The vendored platform bar is kept as-is, out of this scope.
            for prop, raw_value in DECLARATION.findall(body):
                prop = prop.strip()
                if prop.startswith("--"):
                    continue  # A custom-property definition: this is where literal values belong.
                value = raw_value.strip()
                decl = (prop + ":" + re.sub(r"\s+", "", value)).lower()
                if prop in ("font-size", "font") and decl not in ALLOWED_SIZE_DECLS:
                    note = _size_problem(value)
                    if note:
                        found.append(path.name + ": " + prop + ": " + value + "  (" + note + ")")
                note = _colour_problem(value)
                if note:
                    found.append(path.name + ": " + prop + ": " + value + "  (" + note + ")")
    return found


def main():
    found = problems()
    for line in found:
        print("FAIL: " + line)
    if found:
        return 1
    print("OK: every font size is a --t-* step and every colour is a token in site/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
