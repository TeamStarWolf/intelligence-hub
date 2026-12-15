# Method: evidence rules, confidence and coverage

The Hub is for people who need to decide what to read and act on first. This page says how every
tag, date and coverage statement on the site is decided, so a reader can judge how far to trust a
row. The same rules appear on the site's **Method** tab (`#/method`). The rules are deterministic:
the same inputs give the same tags, with no model, no network call and no randomness.
[TAGGING.md](TAGGING.md) documents the vocabularies, methods and tests behind them.

## Exploitation

Every row has one exploitation value, the method that set it and a confidence.

| Value | Evidence it needs |
| --- | --- |
| known | A CVE on the row is in the CISA KEV catalog loaded in that run (method `kev`, high); or a vendor-primary structured field marks the flaw exploited (`vendor-structured`, high; used by the history adapters); or a curated row's cited primary source confirms malicious activity, as [SOURCES.md](SOURCES.md) defines (`curated-primary`, medium). |
| reported | A curated row's source reports exploitation (`curated-primary`, medium), or a headline states exploitation in plain terms such as "exploited", "in the wild" or "under active attack", or names a zero-day with an attack verb (`title-term`: medium for government, CERT, vendor and researcher sources, low for press). Negations such as "no evidence of exploitation" and proof-of-concept wording never count. |
| unknown | Everything else (`none`). There is no "not exploited" value. Unknown never means safe, patched or unaffected. |

The term lists are in `config/vocab/exploitation.json`.

## Desk

Every row sits on one desk, taken from its source's registry entry (method `source-registry`, high): `security` for the publisher feeds, KEV, curated and history sources, `podcasts` for the Podcasts desk's show feeds, `infrastructure` for the vendor status pages and cloud health feeds, and `it` for the lifecycle, standards and IT press sources the revision plan adds. The desk is never read from a headline. The page groups its tabs by desk and the Explorer's Desk filter (`desk=` in the address) selects one. The values are in `config/vocab/desk.json`.

## Confidence

| Level | Meaning | Examples |
| --- | --- | --- |
| high | Read from a structured field of a primary source, or from the source's own identity. | KEV catalog entries; a CVE record's CNA `problemTypes` and `affected` fields; `source_class` and `publisher_vendor` in `config/sources.json`. |
| medium | An exact, case-sensitive name or a headline term, with no conflicting signal. | A threat group's name or a product name in a headline; "hospital" for the healthcare sector. |
| low | Derived through a taxonomy chain, a weak name confirmed by a context word, or exploitation wording in a press headline. | ATT&CK techniques reached from CWE through CAPEC. |

The Explorer shows rows at every confidence level, and each tag in an entry's detail dialog names
its method and confidence. The exports carry the same fields.

## What the tags do not say

- A vendor, product, actor or malware name in a headline is a mention, not attribution.
- A product tag with method `cna-affected` or `kev-product` is read from a CVE record's vendor
  and product text together, not from the headline, so the tag means that combined text names
  the product. A record filed as vendor `Apple`, product `iOS` tags the iOS product.
- That combined text can name the platform an affected package runs on, not only the affected
  product, when the record names that platform in its product text. A CNA entry for "SiteGuard
  Server Edition for Apache httpd on FreeBSD" tags FreeBSD, and "Red Hat JBoss Enterprise
  Application Platform 8.1 for RHEL 8" tags Red Hat Enterprise Linux, because the product text
  names that platform. The tag records what the record lists as affected; it does not rank the
  platform against the application.
- A short portable-vendor list in `config/vocab/matching.json` names products that are also a
  CVE-record vendor of software that runs on other systems (OpenBSD today, the record vendor of
  OpenSSH and OpenSMTPD). For a listed name, a match that lies wholly in the vendor field does
  not tag the product, and a headline match is dropped when a CVE record on the row names the
  product as the vendor of something the record does not call by that name. So a record filed as
  vendor `OpenBSD`, product `OpenSSH`, and a headline "OpenBSD OpenSSH ..." for that record, do
  not tag the OpenBSD operating system, while an advisory about OpenBSD itself still does. Every
  other product, Ubuntu and Debian included, keeps the behaviour above.
- An ATT&CK technique on a row comes only from the row's CWEs through CAPEC. Many common CWEs
  reach no technique, and a technique reached this way is taxonomy, not observed behaviour.
- A region tag carries a role: `publisher` (the source's country) or `mentioned` (a country named
  in the headline). A mention does not say whether a place is a target, an origin or neither.
- `analysis` and `unclassified` event types exist so that no row is forced into a label. `maintenance` and `end-of-support`, and the kinds `change` and `lifecycle`, are reserved for sources the revision plan adds; they carry no headline terms, so no row carries them today.
- A service-health incident row carries the `outage` event type by method `status-incident`
  (high), because the vendor filed it as an incident on its own status page, and its vendor by
  `source-identity`. Its impact is the vendor's level; [SOURCES.md](SOURCES.md#service-health-sources)
  says how each source's level is read.

## Dates and scores

- Published and updated dates are the publisher's own; event dates are kept separately. Unknown
  dates stay unknown and are never replaced by the retrieval time.
- A KEV date is the day CISA added the entry to its catalog, not disclosure or first exploitation.
  CISA's federal due dates apply to US federal civilian agencies; they are not a reader's deadline.
- CVSS versions stay labelled, with the scorer named. Scores across versions are never merged.
- Affected version ranges are what the CNA published, not a list of fixed releases. No row proves
  that a device is exposed.

## History coverage

Every history source has one coverage statement per year from 1998, in
`history/coverage.json` (published as `data/v7/coverage.json`). The History tab shows each year's
statements above its rows, and the Sources tab shows the whole source-by-year matrix.

| Status | Meaning |
| --- | --- |
| complete | Every item the source lists for that year is a row. |
| filtered | The adapter's stated filter, or the 1,500-row yearly cap, chose the rows. The statement names the filter. |
| partial | Some listed items could not be read, link to pages that no longer resolve, or carry only a later posting date. The statement says how many of each. |
| sample | A fixed sample by design. |
| gap | No rows that year: the source had not started, the series had ended, or the adapter is not built yet. The statement says which. |
| unreachable | The source refused automated reads, is JavaScript-only or needs a login. |

`python -E -s -m intelligence_hub.history check` holds the statements to the committed rows: a
complete year keeps every listed item, and a gap or unreachable year keeps none. Curated rows and
the live RSS and Atom feeds are outside these statements. A quiet year in History is a coverage
fact, never a claim that nothing happened.

A statement's row count is what the source's adapter admitted. When one of those rows links to a
page that a feed, KEV or curated row already holds, the page keeps that other row. If the other
row belongs to another source, the statement says so: "Microsoft Security Bulletins: complete,
20 rows, 1 shown under another source." If it is the same source's own feed or KEV row, the page
is still listed under that source, in the live months, and the statement says "K shown as this
source's feed rows" instead. The published file records this per source and year as `given_up`
(rows another source's row holds by link), `in_feed` (rows the source's own feed or KEV row
holds) and `shown` (rows listed under the source in that year's history file), and `shown`
equals the admitted count minus `given_up` minus `in_feed` minus any rows held back to keep the
year's file inside its size bound. The year index and the coverage matrix count the rows shown.
Two history sources that share one link both keep their rows.

## Links to the TeamStarWolf library

The vendor, actor and malware pages and indexes, and the tag list in a row's detail dialog
(vendors, products, actors, malware and sectors), link to the matching page on the [TeamStarWolf library site](https://library.teamstarwolf.com/).
Every such link comes from `site/js/library.js`, which
`python -E -s -m intelligence_hub.site labels` generates from the `library_path` and
`library_anchor` of each entity in the vendored vocabulary (`config/vocabulary.json`). The
generator refuses an entity whose recorded `library_url` does not match its path and anchor, and
the site renders a library link only when it starts with
`https://library.teamstarwolf.com/#/` and passes the page's `safeUrl` check. The Hub
never computes a heading slug of its own.

A curated history row that cites a commit-pinned library page keeps that pinned link as its
evidence and shows the same page on the library site beside it. A CVE links to its CVE.org record;
it links to library notes only when the shared vocabulary carries an entry for that CVE, and the
vocabulary has no CVE, CAPEC or CWE entries yet, so those library links are not shown.

## Licences and notices

| Material | From | Terms |
| --- | --- | --- |
| Publisher headlines and links | The publishers of the configured RSS and Atom feeds | The articles belong to their publishers. The Hub keeps the headline, the date and the link, never the article body. |
| KEV catalog entries | CISA, Known Exploited Vulnerabilities catalog | CISA distributes the KEV data under Creative Commons Zero 1.0 ([kev-data](https://github.com/cisagov/kev-data)). The Hub keeps CISA's text as published and attributes it to CISA. |
| CVE record fields | The CVE Program, through the cvelistV5 repository | Used under the [CVE Program Terms of Use](https://www.cve.org/Legal/TermsOfUse). |
| History rows | The sources each year's coverage statement names | Ids, titles, dates, CVE ids and links only; each adapter's licence note is in `history/coverage.json` and on the Sources tab. |
| ATT&CK groups, software, techniques and tactics | MITRE ATT&CK, through the library's pinned files | The ATT&CK notice below. |
| CWE weaknesses | MITRE CWE, through the library's pinned CWE list | The CWE notice below. |
| CAPEC attack patterns | MITRE CAPEC, through the library's pinned CAPEC list | The CAPEC notice below. |
| EPSS scores | The Exploit Prediction Scoring System (EPSS), read from api.first.org. FIRST's FAQ records that EPSS has its Special Interest Group at FIRST and that its scores "are generated by Empirical Security" | Free. FIRST asks for attribution when EPSS data is used in publications or products ([FAQ](https://www.first.org/epss/faq), opened 9 December 2026); every value the Hub shows names FIRST, the model version and the score date. |
| Curated summaries | Written for the Hub | Original paraphrases, each backed by a dated primary source that the row links. |
| Service-health entries | The vendors' official status pages and feeds, IODA from Georgia Tech, and Cloudflare Radar once it is configured | Incident names, states, impact levels, affected components, times, a short excerpt of the vendor's latest update and the link. The status pages belong to their vendors, and IODA rows repeat IODA's own copyright line. |
| The Hub's code | This repository | [MIT License](../LICENSE). |

The MITRE designations, as the TeamStarWolf library records them in its
[THIRD_PARTY_NOTICES.md](https://github.com/TeamStarWolf/TeamStarWolf/blob/main/THIRD_PARTY_NOTICES.md):

> © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. License: [ATT&CK Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/). ATT&CK® and MITRE ATT&CK® are registered trademarks of The MITRE Corporation. This project is not affiliated with or endorsed by MITRE.

> © The MITRE Corporation. Includes material from the Common Weakness Enumeration (CWE™), used under the CWE Terms of Use. https://cwe.mitre.org/

> © The MITRE Corporation. Includes material from the Common Attack Pattern Enumeration and Classification (CAPEC™), used under the CAPEC Terms of Use. https://capec.mitre.org/

## Service health and your browser

The Service health view's live board makes requests from your browser to the listed vendor status hosts when the view opens and every five minutes while it stays open and the tab is visible. Pause live updates stops them, and so does leaving the view.

Each live read asks for one small `status.json`, without cookies or credentials and with no
referrer, and only the hosts the snapshot lists can be read: the page's content security policy
names the same hosts. Every other view reads this site only.
