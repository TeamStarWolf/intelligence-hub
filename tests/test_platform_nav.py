"""The platform menu copy check. Two address rules are exercised directly: the TeamStarWolf https
rule (every address that is not an external Bookmarks leaf: https, a TeamStarWolf host, github.com
only under /TeamStarWolf, no port, userinfo, backslash or dot segment) and the stricter external-leaf
rule (inside Bookmarks, on a leaf flagged external: a real DNS host off the four hosts, no port,
userinfo, IP literal, punycode, dot segment or encoded slash, at most 512 characters, and never an
address the TeamStarWolf rule would accept). Also the Bookmarks nesting and the entry caps.
check_platform_nav.py runs as a script in the pull-request check; these exercise its validation."""
import io
import json
import sys
import unittest

import check_platform_nav as check


def base():
    """A minimal valid menu of plain (one-level) items to mutate in each case."""
    return {
        "version": 6,
        "home": {"label": "TeamStarWolf", "href": "https://teamstarwolf.com/"},
        "items": [
            {"id": "home", "label": "Home", "href": "https://teamstarwolf.com/",
             "menu": [{"label": "Front page", "href": "https://teamstarwolf.com/"}]},
            {"id": "github", "label": "GitHub", "href": "https://github.com/TeamStarWolf",
             "menu": [{"label": "Repo", "href": "https://github.com/TeamStarWolf/intelligence-hub"}]},
        ],
    }


def leaf(href, **extra):
    entry = {"label": "A link", "href": href, "external": True}
    entry.update(extra)
    return entry


def bookmarks(entries, source=None):
    """A menu whose Bookmarks item carries the given category list."""
    return {
        "version": 6,
        "home": {"label": "TeamStarWolf", "href": "https://teamstarwolf.com/"},
        "items": [
            {"id": "home", "label": "Home", "href": "https://teamstarwolf.com/"},
            {"id": "bookmarks", "label": "Bookmarks",
             "href": "https://github.com/TeamStarWolf/cybersecurity-resources/blob/main/LINKS.md",
             "source": source or {"repo": "TeamStarWolf/cybersecurity-resources", "path": "LINKS.md", "commit": "abc123"},
             "menu": entries},
        ],
    }


def category(label, children):
    return {"label": label, "href": "https://github.com/TeamStarWolf/cybersecurity-resources/blob/main/LINKS.md#" + label.lower(), "menu": children}


def run(menu):
    return check.problems(json.dumps(menu).encode("ascii"))


class PlatformNavTest(unittest.TestCase):
    def test_the_vendored_copy_is_valid(self):
        self.assertEqual(check.problems(check.COPY.read_bytes()), [])

    def test_a_minimal_menu_is_valid(self):
        self.assertEqual(run(base()), [])

    def test_a_valid_bookmarks_tree_passes(self):
        menu = bookmarks([
            category("Daily", [leaf("https://nvd.nist.gov/")]),
            category("Cloud", [{"label": "Subsection", "href": "https://github.com/TeamStarWolf/cybersecurity-resources/blob/main/LINKS.md#sub",
                                "menu": [leaf("https://attack.mitre.org/")]}]),
        ])
        self.assertEqual(run(menu), [])

    # --- a top-level item may be a plain link, with no menu (version 7: Home) ---
    def test_a_top_level_item_with_no_menu_key_is_valid(self):
        menu = base()
        del menu["items"][0]["menu"]
        self.assertEqual(run(menu), [])

    def test_a_top_level_item_with_an_empty_menu_is_valid(self):
        menu = base()
        menu["items"][0]["menu"] = []
        self.assertEqual(run(menu), [])

    def test_a_plain_link_item_still_has_its_address_checked(self):
        menu = base()
        del menu["items"][0]["menu"]
        menu["items"][0]["href"] = "https://evil.example.com/"
        self.assertTrue(any("not a TeamStarWolf property" in line for line in run(menu)), run(menu))

    # --- the TeamStarWolf https rule (unchanged from every version) ---
    def test_a_host_outside_the_allow_list_fails(self):
        menu = base()
        menu["items"][0]["menu"][0]["href"] = "https://evil.example.com/phish"
        self.assertTrue(any("not a TeamStarWolf property" in line for line in run(menu)), run(menu))

    def test_a_non_https_address_fails(self):
        menu = base()
        menu["items"][0]["menu"][0]["href"] = "http://teamstarwolf.com/insecure"
        self.assertTrue(any("not an https address" in line for line in run(menu)), run(menu))

    def test_a_github_address_outside_teamstarwolf_fails(self):
        menu = base()
        menu["items"][1]["href"] = "https://github.com/SomeoneElse/repo"
        self.assertTrue(any("outside /TeamStarWolf" in line for line in run(menu)), run(menu))

    def test_a_dot_dot_path_segment_fails(self):
        menu = base()
        menu["items"][1]["href"] = "https://github.com/TeamStarWolf/../someone/repo"
        self.assertTrue(any("dot path segment" in line for line in run(menu)), run(menu))

    def test_a_percent_encoded_dot_dot_segment_fails(self):
        menu = base()
        menu["items"][1]["href"] = "https://github.com/TeamStarWolf/%2e%2e/someone/repo"
        self.assertTrue(any("dot path segment" in line for line in run(menu)), run(menu))

    def test_a_single_dot_segment_fails(self):
        menu = base()
        menu["items"][1]["href"] = "https://github.com/TeamStarWolf/./repo"
        self.assertTrue(any("dot path segment" in line for line in run(menu)), run(menu))

    def test_a_backslash_address_fails(self):
        menu = base()
        menu["items"][1]["href"] = "https://github.com/TeamStarWolf\\..\\someone/repo"
        self.assertTrue(any("backslash" in line for line in run(menu)), run(menu))

    def test_an_explicit_port_fails(self):
        menu = base()
        menu["items"][0]["href"] = "https://teamstarwolf.com:8443/"
        self.assertTrue(any("explicit port" in line for line in run(menu)), run(menu))

    def test_userinfo_before_an_allowed_host_fails(self):
        menu = base()
        menu["items"][0]["href"] = "https://user:pw@teamstarwolf.com/"
        self.assertTrue(any("userinfo" in line for line in run(menu)), run(menu))

    def test_the_home_brand_target_is_checked(self):
        menu = base()
        menu["home"]["href"] = "https://example.org/"
        self.assertTrue(any(line.startswith("home ") for line in run(menu)), run(menu))

    def test_a_pending_entry_address_is_still_checked(self):
        menu = base()
        menu["items"][0]["menu"].append({"label": "Later", "href": "https://elsewhere.net/x", "pending": "not live"})
        self.assertTrue(any("not a TeamStarWolf property" in line for line in run(menu)), run(menu))

    def test_a_plain_menu_over_sixteen_entries_fails(self):
        menu = base()
        menu["items"][0]["menu"] = [{"label": "E" + str(i), "href": "https://teamstarwolf.com/" + str(i)} for i in range(17)]
        self.assertTrue(any("cap" in line for line in run(menu)), run(menu))

    def test_an_external_flag_outside_bookmarks_fails(self):
        menu = base()
        menu["items"][0]["menu"][0]["external"] = True
        self.assertTrue(any("external flag outside the Bookmarks item" in line for line in run(menu)), run(menu))

    def test_an_outside_address_outside_bookmarks_fails(self):
        menu = base()
        menu["items"][0]["menu"][0]["href"] = "https://nvd.nist.gov/"
        self.assertTrue(any("not a TeamStarWolf property" in line for line in run(menu)), run(menu))

    def test_a_source_field_is_accepted_anywhere_and_a_malformed_one_fails(self):
        # Version 9 adds a source field to the Library and Intelligence Hub items, so a well-formed
        # source outside Bookmarks is accepted; a malformed one is reported wherever it sits.
        good = base()
        good["items"][0]["source"] = {"repo": "x", "path": "y", "commit": "z"}
        self.assertFalse(any("source" in line for line in run(good)), run(good))
        bad = base()
        bad["items"][0]["source"] = {"repo": "x", "path": "y"}
        self.assertTrue(any("source has no commit" in line for line in run(bad)), run(bad))

    # --- the external-leaf rule (Bookmarks only) ---
    def test_an_outside_leaf_without_the_flag_fails(self):
        menu = bookmarks([category("Daily", [{"label": "No flag", "href": "https://nvd.nist.gov/"}])])
        self.assertTrue(any("not a TeamStarWolf property" in line for line in run(menu)), run(menu))

    def test_a_flagged_leaf_on_our_own_host_fails(self):
        menu = bookmarks([category("Daily", [leaf("https://teamstarwolf.com/x")])])
        self.assertTrue(any("internal TeamStarWolf address wearing the external flag" in line for line in run(menu)), run(menu))

    def test_a_flagged_entry_with_children_fails(self):
        menu = bookmarks([category("Daily", [{"label": "Bad", "href": "https://nvd.nist.gov/", "external": True,
                                               "menu": [leaf("https://attack.mitre.org/")]}])])
        self.assertTrue(any("flagged external but has a menu" in line for line in run(menu)), run(menu))

    def test_an_external_dot_dot_path_segment_fails(self):
        menu = bookmarks([category("Daily", [leaf("https://nvd.nist.gov/a/..?x=1")])])
        self.assertTrue(any("dot path segment" in line for line in run(menu)), run(menu))

    def test_an_external_explicit_port_fails(self):
        menu = bookmarks([category("Daily", [leaf("https://nvd.nist.gov:8443/")])])
        self.assertTrue(any("explicit port" in line for line in run(menu)), run(menu))

    def test_external_userinfo_fails(self):
        menu = bookmarks([category("Daily", [leaf("https://user@nvd.nist.gov/")])])
        self.assertTrue(any("userinfo" in line for line in run(menu)), run(menu))

    def test_an_external_ip_literal_fails(self):
        menu = bookmarks([category("Daily", [leaf("https://93.184.216.34/")])])
        self.assertTrue(any("IP literal" in line for line in run(menu)), run(menu))

    def test_an_external_punycode_host_fails(self):
        menu = bookmarks([category("Daily", [leaf("https://xn--80ak6aa92e.com/")])])
        self.assertTrue(any("punycode" in line for line in run(menu)), run(menu))

    def test_an_external_shorthand_ip_host_fails(self):
        menu = bookmarks([category("Daily", [leaf("https://127.1/")])])
        self.assertTrue(any("looks like an IP address" in line for line in run(menu)), run(menu))

    def test_an_external_hex_ip_host_fails(self):
        menu = bookmarks([category("Daily", [leaf("https://0x7f.0.0.1/")])])
        self.assertTrue(any("looks like an IP address" in line for line in run(menu)), run(menu))

    def test_an_external_three_part_numeric_host_fails(self):
        menu = bookmarks([category("Daily", [leaf("https://1.2.3/")])])
        self.assertTrue(any("looks like an IP address" in line for line in run(menu)), run(menu))

    def test_an_external_hex_final_part_host_fails(self):
        menu = bookmarks([category("Daily", [leaf("https://1.2.3.0x7f/")])])
        self.assertTrue(any("looks like an IP address" in line for line in run(menu)), run(menu))

    def test_an_external_non_ascii_character_fails(self):
        # The file carries the non-ASCII character as a \uXXXX escape, so the raw-byte ASCII test
        # passes and only the parsed address is non-ASCII.
        menu = bookmarks([category("Daily", [leaf("https://nvd.nist.gov/café")])])
        self.assertTrue(any("non-printable or non-ASCII" in line for line in run(menu)), run(menu))

    def test_an_external_encoded_slash_fails(self):
        menu = bookmarks([category("Daily", [leaf("https://nvd.nist.gov/a%2fb")])])
        self.assertTrue(any("encoded slash or backslash" in line for line in run(menu)), run(menu))

    def test_an_external_backslash_fails(self):
        menu = bookmarks([category("Daily", [leaf("https://nvd.nist.gov/a\\b")])])
        self.assertTrue(any("backslash" in line for line in run(menu)), run(menu))

    def test_an_external_single_label_host_fails(self):
        menu = bookmarks([category("Daily", [leaf("https://localhost/x")])])
        self.assertTrue(any("single label" in line for line in run(menu)), run(menu))

    def test_an_external_over_512_characters_fails(self):
        menu = bookmarks([category("Daily", [leaf("https://nvd.nist.gov/" + "a" * 520)])])
        self.assertTrue(any("longer than 512" in line for line in run(menu)), run(menu))

    def test_an_external_flag_that_is_not_true_fails(self):
        menu = bookmarks([category("Daily", [{"label": "Odd", "href": "https://nvd.nist.gov/", "external": "yes"}])])
        self.assertTrue(any("external flag that is not true" in line for line in run(menu)), run(menu))

    # --- Bookmarks nesting and caps ---
    def test_a_bookmarks_list_over_sixteen_entries_fails(self):
        menu = bookmarks([category("Daily", [leaf("https://nvd.nist.gov/" + str(i)) for i in range(17)])])
        self.assertTrue(any("16 cap" in line or "than the 16 cap" in line for line in run(menu)), run(menu))

    def test_sixteen_bookmarks_entries_are_allowed(self):
        menu = bookmarks([category("Daily", [leaf("https://nvd.nist.gov/" + str(i)) for i in range(16)])])
        self.assertEqual(run(menu), [])

    def test_bookmarks_nesting_past_the_third_level_fails(self):
        deep = {"label": "Sub", "href": "https://github.com/TeamStarWolf/cybersecurity-resources/blob/main/LINKS.md#s",
                "menu": [{"label": "Deeper", "href": "https://github.com/TeamStarWolf/cybersecurity-resources/blob/main/LINKS.md#d",
                          "menu": [leaf("https://nvd.nist.gov/")]}]}
        menu = bookmarks([category("Daily", [deep])])
        self.assertTrue(any("nests deeper than the Bookmarks item allows" in line for line in run(menu)), run(menu))


class RenderBarTest(unittest.TestCase):
    """render_bar generates the static bar. A top-level item with no menu (or nothing shippable) is a
    plain link with no panel; a menu-bearing item keeps its panel; pending entries are dropped at
    every level. These exercise the generator against fixtures, so they do not depend on the shape of
    the vendored file (which, from version 7, carries no pending entry and a plain Home)."""

    def test_a_menu_less_top_item_renders_as_a_plain_link_with_no_panel(self):
        menu = base()
        del menu["items"][0]["menu"]
        out = check.render_bar(menu)
        self.assertIn('data-tsw-item="home"', out)
        self.assertIn('<a class="tsw-bar__link" href="https://teamstarwolf.com/"', out)
        self.assertNotIn("tsw-bar-panel-home", out)

    def test_an_empty_menu_top_item_renders_as_a_plain_link_with_no_panel(self):
        menu = base()
        menu["items"][0]["menu"] = []
        out = check.render_bar(menu)
        self.assertIn('data-tsw-item="home"', out)
        self.assertNotIn("tsw-bar-panel-home", out)

    def test_a_menu_bearing_item_still_renders_its_panel(self):
        out = check.render_bar(base())
        self.assertIn('id="tsw-bar-panel-home"', out)
        self.assertIn('id="tsw-bar-panel-github"', out)

    def test_the_home_item_renders_the_wolf_insignia_not_a_text_label(self):
        out = check.render_bar(base())
        self.assertIn('aria-label="TeamStarWolf home"', out)
        self.assertIn('class="tsw-bar__mark"', out)
        self.assertIn('role="img" aria-label="TeamStarWolf wolf insignia"', out)
        self.assertIn('<title>TeamStarWolf wolf insignia</title>', out)
        self.assertIn('<use href="#wolf"/>', out)
        self.assertNotIn('>Home</a>', out, "Home never falls back to a text label")

    def test_render_drops_a_pending_top_entry_but_keeps_its_live_sibling(self):
        menu = base()
        menu["items"][0]["menu"] = [
            {"label": "Live page", "href": "https://teamstarwolf.com/live"},
            {"label": "Later page", "href": "https://teamstarwolf.com/later", "pending": "not live yet"},
        ]
        out = check.render_bar(menu)
        self.assertIn("Live page", out)
        self.assertIn("https://teamstarwolf.com/live", out)
        self.assertNotIn("Later page", out)
        self.assertNotIn("https://teamstarwolf.com/later", out)

    def test_render_drops_a_pending_bookmarks_leaf(self):
        menu = bookmarks([category("Daily", [
            {"label": "Live leaf", "href": "https://nvd.nist.gov/live", "external": True},
            {"label": "Hidden leaf", "href": "https://nvd.nist.gov/hidden", "external": True, "pending": "later"},
        ])])
        out = check.render_bar(menu)
        self.assertIn("Live leaf", out)
        self.assertNotIn("Hidden leaf", out)

    def test_an_item_whose_menu_is_all_pending_renders_no_panel(self):
        menu = base()
        menu["items"][0]["menu"] = [{"label": "Later page", "href": "https://teamstarwolf.com/later", "pending": "not live yet"}]
        out = check.render_bar(menu)
        self.assertNotIn("tsw-bar-panel-home", out)
        self.assertNotIn("Later page", out)


class Cp1252Stdout:
    """A redirected Windows console stand-in: text writes go through cp1252 and raise on a character
    it cannot encode (as a plain print would), while .buffer takes raw bytes. --emit must reach the
    bytes, not the text write, so a non-ASCII label (an arrow) does not crash it."""
    encoding = "cp1252"

    def __init__(self):
        self.buffer = io.BytesIO()

    def write(self, text):
        self.buffer.write(text.encode("cp1252"))  # raises UnicodeEncodeError on, for example, U+2192

    def flush(self):
        pass


class EmitTest(unittest.TestCase):
    def _capture_emit(self, markup):
        out = Cp1252Stdout()
        saved = sys.stdout
        sys.stdout = out
        try:
            check.emit(markup)
        finally:
            sys.stdout = saved
        return out.buffer.getvalue()

    def test_emit_writes_utf8_for_a_label_the_console_cannot_encode(self):
        # The file carries a non-ASCII label character as a \uXXXX escape; emit must not route it
        # through a cp1252 console, where it would raise UnicodeEncodeError.
        markup = '<a class="tsw-bar__mlink" href="https://teamstarwolf.com/x">Gov → Alerts</a>'
        self.assertEqual(self._capture_emit(markup).decode("utf-8"), markup + "\n")

    def test_emit_via_main_does_not_crash_on_a_cp1252_console(self):
        out = Cp1252Stdout()
        saved = sys.stdout
        sys.stdout = out
        try:
            rc = check.main(["--emit"])
        finally:
            sys.stdout = saved
        self.assertEqual(rc, 0)
        menu = json.loads(check.COPY.read_bytes().decode("ascii"))
        self.assertEqual(out.buffer.getvalue().decode("utf-8").rstrip("\n"), check.render_bar(menu))


if __name__ == "__main__":
    unittest.main()
