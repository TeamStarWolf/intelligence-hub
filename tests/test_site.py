"""The page files: site/files.json, the layout revision, publish-time stamping, the generated
labels module, script syntax, the contrast check and the 12 px type floor."""
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import support
from intelligence_hub import site

sys.path.insert(0, str(support.ROOT / "tests"))
import check_contrast  # noqa: E402
import check_font_size  # noqa: E402
import check_style_tokens  # noqa: E402

SITE = support.ROOT / "site"
NODE = shutil.which("node")


def copy_site(directory):
    target = Path(directory) / "site"
    for name in support.site_files():
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(SITE / name, target / name)
    return target


class FilesListTest(unittest.TestCase):
    def test_every_page_file_is_listed_and_every_listed_file_exists(self):
        listed = set(site.site_files(SITE))
        on_disk = {path.relative_to(SITE).as_posix() for path in SITE.rglob("*") if path.is_file() and
                   not path.relative_to(SITE).as_posix().startswith("data/") and path.name != "files.json"}
        self.assertEqual(on_disk, listed)

    def test_bad_lists_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            target = copy_site(directory)
            good = json.loads((target / "files.json").read_text(encoding="utf-8"))
            for bad in ("../secret.js", "data/feed.json", "js/Main.js", "notes.txt", "files.json"):
                value = {**good, "files": good["files"] + [bad]}
                (target / "files.json").write_text(json.dumps(value), encoding="utf-8")
                with self.assertRaises(site.SiteError, msg=bad):
                    site.site_files(target)
            value = {**good, "files": [name for name in good["files"] if name != "js/main.js"]}
            (target / "files.json").write_text(json.dumps(value), encoding="utf-8")
            with self.assertRaisesRegex(site.SiteError, "js/main.js"):
                site.site_files(target)

    def test_platform_nav_json_is_allowed_but_other_json_is_not(self):
        # platform-nav.json is the one data asset the Pages artifact carries beside the page files;
        # any other .json name stays outside the page-file pattern.
        self.assertIn("platform-nav.json", site.site_files(SITE))
        with tempfile.TemporaryDirectory() as directory:
            target = copy_site(directory)
            good = json.loads((target / "files.json").read_text(encoding="utf-8"))
            value = {**good, "files": good["files"] + ["menu.json"]}
            (target / "files.json").write_text(json.dumps(value), encoding="utf-8")
            with self.assertRaises(site.SiteError):
                site.site_files(target)


class StampTest(unittest.TestCase):
    def test_check_stamps_a_copy_and_leaves_the_repository_unchanged(self):
        before = {name: (SITE / name).read_bytes() for name in support.site_files()}
        revision = site.check(SITE, out=io.StringIO())
        self.assertEqual(revision, site.layout_revision(SITE)[:16])
        self.assertEqual(before, {name: (SITE / name).read_bytes() for name in support.site_files()})

    def test_every_module_url_carries_the_revision_after_stamping(self):
        with tempfile.TemporaryDirectory() as directory:
            target = copy_site(directory)
            expected = site.layout_revision(target)[:16]
            revision = site.stamp(target, out=io.StringIO())
            self.assertEqual(revision, expected)
            page = (target / "index.html").read_text(encoding="utf-8")
            self.assertIn('href="./styles.css?v=' + revision + '"', page)
            self.assertIn('src="./js/main.js?v=' + revision + '"', page)
            main = (target / "js" / "main.js").read_text(encoding="utf-8")
            self.assertIn('from "./router.js?v=' + revision + '"', main)
            self.assertIn('import("./labels.js?v=' + revision + '")', main)
            for name in support.site_files():
                if name.endswith(".js"):
                    text = (target / name).read_text(encoding="utf-8")
                    self.assertIsNone(re.search(r"""(?:from|import)\s*\(?\s*["']\.{1,2}/[^"'?]+\.js["']""", text), name)
            site.verify_stamped(target, revision)

    def test_an_import_of_an_unlisted_module_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            target = copy_site(directory)
            path = target / "js" / "util.js"
            path.write_text('import { x } from "./extra.js";\n' + path.read_text(encoding="utf-8"), encoding="utf-8")
            with self.assertRaisesRegex(site.SiteError, "extra.js"):
                site.stamp(target, out=io.StringIO())

    def test_the_layout_revision_follows_every_listed_file(self):
        with tempfile.TemporaryDirectory() as directory:
            target = copy_site(directory)
            first = site.layout_revision(target)
            path = target / "js" / "views" / "today.js"
            path.write_bytes(path.read_bytes() + b"\n")
            self.assertNotEqual(site.layout_revision(target), first)

    def test_the_collector_records_the_same_layout_revision(self):
        from test_publication import Workspace
        workspace = Workspace()
        try:
            workspace.build()
            index = json.loads((workspace.root / "site" / "data" / "v7" / "index.json").read_text(encoding="utf-8"))
            self.assertEqual(index["layout_revision"], site.layout_revision(workspace.root / "site"))
            self.assertEqual(workspace.json("feed.json")["layout_revision"], index["layout_revision"])
        finally:
            workspace.close()

    def test_publish_stamps_before_packaging(self):
        workflow = (support.ROOT / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
        stamp, package = workflow.index("python3 -m intelligence_hub.site stamp site"), workflow.index("python3 -m intelligence_hub.shards package site")
        upload = workflow.index("actions/upload-pages-artifact")
        self.assertLess(stamp, package)
        self.assertLess(package, upload)


class PageTest(unittest.TestCase):
    def test_the_content_security_policy_is_the_one_pull_request_6_set(self):
        # Pull request 6 set the policy; the Service health live board adds exactly the
        # CORS-open Statuspage hosts of config/status.json to connect-src, and nothing else.
        from intelligence_hub import status
        hosts = " ".join("https://" + host for host in status.live_hosts(status.load_registry(support.ROOT)))
        page = (SITE / "index.html").read_text(encoding="utf-8")
        policy = re.search(r'Content-Security-Policy" content="([^"]+)"', page)[1]
        self.assertEqual(policy, "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self' " + hosts + "; "
                                 "font-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'")

    def test_no_inline_script_or_style_and_no_markup_sinks(self):
        page = (SITE / "index.html").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"<script(?![^>]*\bsrc=)", page))
        self.assertNotIn(" style=", page)
        self.assertIsNone(re.search(r"<[^>]*\son[a-z]+=", page), "no inline event handler attribute")
        for name in support.site_files():
            if name.endswith(".js"):
                text = (SITE / name).read_text(encoding="utf-8")
                for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
                    self.assertNotIn(sink, text, name)

    def test_the_brand_is_one_word(self):
        for name in support.site_files():
            if name.endswith((".html", ".js")) and name != "js/labels.js":
                self.assertIsNone(re.search(r"Team Star Wolf|TEAM STAR WOLF", (SITE / name).read_text(encoding="utf-8")), name)

    def test_theme_color_metas_match_the_bg_token(self):
        # The browser-chrome colour must equal the page background. body { background: var(--tsw-bg) },
        # so each theme-color meta carries the --tsw-bg literal of its scheme: dark from the default
        # :root block, light from :root[data-theme="light"]. Nothing else may set it, and a drift here
        # is invisible on the page (it only tints the browser UI), so this guards it.
        page = (SITE / "index.html").read_text(encoding="utf-8")
        metas = dict((scheme, content.lower()) for content, scheme in
                     re.findall(r'<meta name="theme-color" content="(#[0-9a-fA-F]{3,8})" media="\(prefers-color-scheme: (dark|light)\)">', page))
        self.assertEqual(set(metas), {"dark", "light"}, "exactly one theme-color meta per scheme")

        css = re.sub(r"/\*.*?\*/", "", (SITE / "styles.css").read_text(encoding="utf-8"), flags=re.S)
        def bg_for(selector):
            for sel, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
                if selector in sel:
                    hit = re.search(r"--tsw-bg:\s*(#[0-9a-fA-F]{3,8})", body)
                    if hit:
                        return hit.group(1).lower()
            return None
        self.assertEqual(metas["dark"], bg_for(':root[data-theme="dark"]'), "dark theme-color must equal the dark --tsw-bg token")
        self.assertEqual(metas["light"], bg_for(':root[data-theme="light"]'), "light theme-color must equal the light --tsw-bg token")


class LabelsTest(unittest.TestCase):
    def test_labels_module_is_current(self):
        self.assertEqual((SITE / "js" / "labels.js").read_text(encoding="utf-8").replace("\r\n", "\n"), site.build_labels())

    def test_labels_cover_the_vocabularies(self):
        text = site.build_labels()
        for key in ('"vendor:fortinet"', '"actor:G0016"', '"class:vendor-primary"', '"event:exploitation"', '"region:US"', '"kind:kev"'):
            self.assertIn(key, text)


class LibraryLinksTest(unittest.TestCase):
    """site/js/library.js: every library link the page renders, generated from the vocabulary."""

    @staticmethod
    def parse(text):
        blocks = {}
        for name in ("LINKS", "PINNED", "KEV", "PRODUCTS"):
            match = re.search(r"export const " + name + r" = (\{.*?\n\});", text, re.S)
            blocks[name] = json.loads(match[1])
        return blocks

    def test_library_module_is_current(self):
        self.assertEqual((SITE / "js" / "library.js").read_text(encoding="utf-8").replace("\r\n", "\n"), site.build_library())

    def test_every_link_is_the_vocabulary_link_on_the_library_site(self):
        blocks = self.parse(site.build_library())
        vocabulary = json.loads((support.ROOT / "config" / "vocabulary.json").read_text(encoding="utf-8"))
        expected = {entity["id"]: entity["library_url"] for entity in vocabulary["entities"] if entity["library_path"]}
        self.assertEqual(blocks["LINKS"], expected)
        self.assertGreater(len(expected), 1000)
        for url in list(blocks["LINKS"].values()) + list(blocks["PINNED"].values()):
            self.assertTrue(url.startswith("https://library.teamstarwolf.com/#/"), url)
            self.assertNotIn(".md", url)
        self.assertEqual(blocks["LINKS"]["vendor:fortinet"], "https://library.teamstarwolf.com/#/platforms/fortinet")
        self.assertEqual(blocks["LINKS"]["actor:G0016"], "https://library.teamstarwolf.com/#/mitre/groups/G0016")
        self.assertIn("product:microsoft-entra-id", blocks["PRODUCTS"]["vendor:microsoft"])
        self.assertEqual(blocks["KEV"]["vendor:fortinet"], ["Fortinet"])

    def test_pinned_library_evidence_maps_to_its_site_page(self):
        pinned = self.parse(site.build_library())["PINNED"]
        self.assertTrue(pinned)
        for evidence, url in pinned.items():
            self.assertRegex(evidence, r"^https://github\.com/TeamStarWolf/TeamStarWolf/blob/[a-f0-9]{40}/")
            page = evidence.split("/blob/", 1)[1].split("/", 1)[1][:-3]
            self.assertEqual(url, "https://library.teamstarwolf.com/#/" + page)

    def test_a_library_url_that_disagrees_with_its_path_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            shutil.copytree(support.ROOT / "config", target / "config")
            path = target / "config" / "vocabulary.json"
            vocabulary = json.loads(path.read_text(encoding="utf-8"))
            entity = next(item for item in vocabulary["entities"] if item["id"] == "vendor:fortinet")
            entity["library_url"] = "https://library.teamstarwolf.com/#/platforms/elsewhere"
            path.write_text(json.dumps(vocabulary), encoding="utf-8")
            with self.assertRaisesRegex(site.SiteError, "vendor:fortinet"):
                site.build_library(target)
            entity["library_url"] = "https://library.teamstarwolf.com/#/platforms/fortinet"
            entity["library_path"] = "https://evil.example/platforms/fortinet.md"
            path.write_text(json.dumps(vocabulary), encoding="utf-8")
            with self.assertRaisesRegex(site.SiteError, "library_path"):
                site.build_library(target)
            vocabulary["site"] = "https://elsewhere.example/"
            path.write_text(json.dumps(vocabulary), encoding="utf-8")
            with self.assertRaisesRegex(site.SiteError, "different library site"):
                site.build_library(target)

    def test_the_library_url_rule(self):
        self.assertEqual(site.library_url("/platforms/fortinet.md"), "https://library.teamstarwolf.com/#/platforms/fortinet")
        self.assertEqual(site.library_url("/HEALTHCARE_SECURITY_REFERENCE.md", "sector-threat-profile"),
                         "https://library.teamstarwolf.com/#/HEALTHCARE_SECURITY_REFERENCE?id=sector-threat-profile")
        for bad in (("platforms/fortinet.md", None), ("/platforms/../x.md", None), ("/platforms/fortinet", None), ("/a.md", "Bad Anchor"), ("/a.md", "x&y")):
            with self.assertRaises(site.SiteError, msg=repr(bad)):
                site.library_url(*bad)


@unittest.skipIf(NODE is None, "Node is not installed; the pull-request check runs node --check itself")
class ScriptSyntaxTest(unittest.TestCase):
    def test_every_listed_script_parses(self):
        for name in support.site_files():
            if name.endswith(".js"):
                completed = subprocess.run([NODE, "--check", str(SITE / name)], capture_output=True, text=True, timeout=60)
                self.assertEqual(completed.returncode, 0, name + ": " + completed.stderr)


class ThemeTest(unittest.TestCase):
    def test_every_text_pair_meets_aa_in_both_themes(self):
        self.assertEqual(check_contrast.failures(), [])

    def test_a_low_contrast_token_is_caught(self):
        css = (SITE / "styles.css").read_text(encoding="utf-8")
        light = re.search(r'^:root\[data-theme="light"\]\s*\{(.*?)\n\}', css, re.S | re.M).group(1)
        muted = re.search(r"--tsw-text-muted:\s*#[0-9a-fA-F]{6};", light).group(0)
        planted = css.replace(muted, "--tsw-text-muted:    #b0b8c8;")
        self.assertNotEqual(planted, css)
        self.assertTrue(any("--tsw-text-muted" in line for line in check_contrast.failures(planted)))

    def test_the_system_light_block_matches_the_light_theme(self):
        css = (SITE / "styles.css").read_text(encoding="utf-8")
        system = re.search(r'@media \(prefers-color-scheme: light\)\s*\{\s*:root:not\(\[data-theme="dark"\]\)\s*\{(.*?)\n\s*\}', css, re.S)
        link = re.search(r"--tsw-link:\s*#([0-9a-fA-F]{6});", system.group(1))
        value = link.group(1)
        nudged = value[:-1] + ("8" if value[-1].lower() != "8" else "9")
        block = system.group(1)
        start = css.index(block)
        planted = css[:start] + block.replace(link.group(0), link.group(0).replace(value, nudged), 1) + css[start + len(block):]
        self.assertNotEqual(planted, css)
        self.assertIn("differs", " ".join(check_contrast.failures(planted)))


class FontFloorTest(unittest.TestCase):
    def test_no_font_size_under_12_px(self):
        self.assertEqual(check_font_size.problems(), [])

    def test_a_small_size_is_caught(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            for value in ("font-size: 11px", "font-size: .7rem", "font: 600 0.6875rem/1 x", "font-size: x-small", "--t-tiny: 10px"):
                (target / "styles.css").write_text(".a { " + value + "; }\n", encoding="utf-8")
                self.assertTrue(check_font_size.problems(target), value)
            (target / "styles.css").write_text(".a { font-size: 12px; } .b { font-size: .75rem; }\n", encoding="utf-8")
            self.assertEqual(check_font_size.problems(target), [])


class StyleTokenTest(unittest.TestCase):
    def test_every_size_is_a_scale_step_and_every_colour_is_a_token(self):
        self.assertEqual(check_style_tokens.problems(), [])

    def test_a_drift_is_caught(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            for value in ("font-size: 15px", "font-size: var(--text-sm)", "font-size: large",
                          "color: #ff0000", "border-color: red", "background: rgb(1, 2, 3)",
                          "background: rgba(1, 2, 3, 0.5)", "color: hsl(120, 50%, 50%)",
                          "outline-color: hsla(0, 0%, 0%, 1)",
                          "font-size: clamp(28px, 1.2rem + 2.2vw, var(--t-36))"):
                (target / "styles.css").write_text(".a { " + value + "; }\n", encoding="utf-8")
                self.assertTrue(check_style_tokens.problems(target), value)
            # A scale token, a responsive clamp between two scale steps, a colour token, a composed
            # token and the wall-mode root scale all pass, and the vendored platform bar (a .tsw-bar
            # rule) is out of scope even with a raw size.
            clean = (".a { font-size: var(--t-16); color: var(--tsw-link);"
                     " border-color: color-mix(in srgb, currentColor 30%, transparent); }\n"
                     ".b { font-size: clamp(var(--t-28), 1.2rem + 2.2vw, var(--t-36)); }\n"
                     'html[data-wall="1"] { font-size: 125%; }\n'
                     ".tsw-bar__link { font-size: 13px; color: var(--tsw-bar-fg); }\n")
            (target / "styles.css").write_text(clean, encoding="utf-8")
            self.assertEqual(check_style_tokens.problems(target), [])


class WallModeTest(unittest.TestCase):
    def test_wall_mode_scales_the_root_so_the_rem_tokens_follow(self):
        """Every type token is rem (root-relative), so wall mode must raise the root font size, not body's."""
        css = (support.ROOT / "site" / "styles.css").read_text(encoding="utf-8")
        self.assertIn('html[data-wall="1"] { font-size: 125%; }', css)
        self.assertNotRegex(css, r'html\[data-wall="1"\] body \{[^}]*font-size')
        for token in ("--t-12", "--t-13", "--t-14", "--t-16", "--t-18", "--t-22", "--t-28", "--t-36"):
            self.assertRegex(css, token + r": [0-9.]+rem;", token + " is a rem token")


if __name__ == "__main__":
    unittest.main()
