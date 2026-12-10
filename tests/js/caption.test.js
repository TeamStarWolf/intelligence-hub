// The phone-width caption fix (styles.css) depends on every data-table caption holding its
// text in an inner .cap-text block rather than as a bare text node on the <caption>. Reverting
// the tableCaption helper, or a view back to node("caption", "", text), would silently defeat
// the fix while leaving text-content assertions passing. These tests fail without that structure.
import { test } from "node:test";
import assert from "node:assert/strict";
import { page } from "./fixtures.js";
import { tableCaption } from "../../site/js/util.js";
import { kevTable } from "../../site/js/views/kev.js";
import { registerTable } from "../../site/js/views/cves.js";

test("tableCaption holds its text in an inner .cap-text block, not a bare text node", () => {
  page();
  const caption = tableCaption("Due is CISA's text, not your deadline.");
  assert.equal(caption.tagName, "CAPTION");
  // Exactly one child, and it is the span that carries the sticky, wrap-to-width layout.
  assert.equal(caption.childNodes.length, 1);
  const inner = caption.querySelector(".cap-text");
  assert.ok(inner, "the caption has a .cap-text inner block");
  assert.equal(inner.tagName, "SPAN");
  assert.ok(inner.classList.contains("cap-text"));
  assert.equal(inner.textContent, "Due is CISA's text, not your deadline.");
  // The caption itself carries no direct text node (which is what table-caption would stretch).
  assert.equal(caption.textContent, "Due is CISA's text, not your deadline.");
});

test("data-table builders route their caption text through a .cap-text block", () => {
  page();
  for (const [name, table] of [["kevTable", kevTable([])], ["registerTable", registerTable([])]]) {
    assert.equal(table.tagName, "TABLE", name + " builds a table");
    const caption = table.querySelector("caption");
    assert.ok(caption, name + " builds a caption");
    const inner = caption.querySelector(".cap-text");
    assert.ok(inner && inner.classList.contains("cap-text"), name + " caption text is in a .cap-text block");
    assert.ok(inner.textContent.length > 0, name + " caption has text");
    assert.equal(caption.childNodes.length, 1, name + " caption has no bare text node beside the block");
  }
});
