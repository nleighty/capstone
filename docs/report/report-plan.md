# Final report plan (due 2026-12-16)

Planning notes for the written capstone report. Same setup as `docs/presentation/deck-plan.md`:
the student leads and decides, Claude drafts and checks. Numbers come only from
`docs/evaluation-plan.md` (Results) and the committed metrics, never from memory or the slides.

## Decisions (2026-12-14)

- **Template:** Nic's 2022 REU final-report template (ASME-conference style). The original stays
  where it is. The working copy is `Capstone_FinalReport_DRAFT_vN.docx` in Nic's OneDrive capstone
  folder, next to the deck, outside the repo. The final version gets copied into `docs/report/`.
  What it looks like:
  - Two-column body. The title block, author/advisor block and full-width figures span both columns.
  - Times New Roman body text, Arial bold all-caps numbered headings (`1. ABSTRACT`, `2. INTRODUCTION`,
    ...), numbered subsections (`5.1`).
  - 0.5 in side margins, Letter paper, a header with a logo and contact line, page number in the
    footer.
- **Changes from the template:**
  - Body text goes from 10 pt to **12 pt**.
  - Branded for UWW: logo and header text, Wayne State / NSF details removed.
  - The template's numbered `[1]` citations become **APA 7** author–date citations, with an
    unnumbered, alphabetized reference list using hanging indents.
- **Length:** at least 10 pages, at 12 pt.
- **Layout:** keep the **two columns**. Wide tables, figures and code examples span both columns.
- **Section 4:** "Relation to Sustainable Manufacturing" becomes **Threat Model and Scope**.
- **Header/title block:** UWW logo plus "University of Wisconsin–Whitewater | Department of Computer
  Science | Capstone Project, Fall 2026". Large title line: "Fall 2026 Capstone Project". Author
  block: Nic Leighty, with advisor Dr. Jiazhen Zhou.
- **Pace:** Claude writes the full v1 in one pass on 2026-12-14, then Nic edits by hand.
- **Workflow:** same as the deck. Claude builds v1 by editing the template copy's XML, so its styles,
  header and section layout carry over. Each version is checked by rendering it through real Word
  to a PDF. After that Nic edits by hand. Claude edits the .docx again only when asked, with Word
  closed, and keeps a backup of the previous version.
- **Voice:** third person throughout, no "I" (Nic's instruction, 2026-12-14); this applies to the report.
- **Presentation feedback to include:** LLM-output validation on both sides (see
  `docs/meeting-notes.md`, 2026-12-09). It goes in Discussion/Limitations and Future Work.
- **AI use:** no restriction has been disclosed. Follow the UWW Libraries guidance
  (https://libguides.uww.edu/AI/acknowledge-ai and /AI/cite): write an acknowledgment statement in
  the README's format, updated to cover drafting the report, and put it in the ACKNOWLEDGEMENT
  section. Cite Claude and Llama 3 in APA as tools where the methods use them. Nic edits heavily,
  as with the deck.

## Outline

_Being fitted to the template's sections: Abstract, Introduction, Literature Review, Threat Model and Scope, Methodology, Results and Discussion, Conclusions, Acknowledgement, References._

| # | Section | Sources |
|---|---|---|
| — | Abstract | `docs/abstract/Abstract_20261203.docx` (already updated to final results) |
| 1 | Introduction: problem, GenAI payload polymorphism, objectives | proposal, deck slides 2–3 |
| 2 | Background / related work: WAFs + OWASP CRS, LLM-generated payloads, MCP, LLM agents for defense | proposal references (APA) |
| 3 | System design: architecture, one defense cycle, MCP tools, guardrails (code-bound rule_id, reserved ID range, `nginx -t`, `verify_rule`), adaptive attacker | `CLAUDE.md`, sprint summaries, `docs/post-review-fixes.md`, `SECURITY.md` |
| 4 | Evaluation method: metrics (MTTM, α, RGI redefinition, RFPR), arms A/B/C, trial counts, statistics (Mann–Whitney + Holm) | `docs/evaluation-plan.md` |
| 5 | Results: bypass curves, significance table, MTTM/RGI, false positives | `docs/evaluation-plan.md` Results, `attacker-pipeline/metrics/comparison.json` |
| 6 | Discussion and limitations: α instability, RGI redefinition, Holm chosen post hoc, scope, output validation (faculty question), changes from the proposal | deck slide 14 + backups, meeting notes |
| 7 | Future work | deck slide 15, `*/docs/future-improvements.md` |
| 8 | Conclusion | |
| — | References (APA) | |
| — | (No appendix in v1: the full Holm table and an example AI rule are in the body) | |

## Status

- 2026-12-14: plan created. Then **DRAFT_v1 built** and placed in the OneDrive capstone folder, with a
  Word-rendered PDF next to it. It is 12 pages: about 11 pages of body, then references. It has
  4 figures and 4 tables, and Table 3 is the full Holm table. Built by `build/build_report.py` from
  `build/report_content.py`, with figures from `build/make_figures.py`. Now with Nic for hand edits.
  From this point the generator is frozen.
- 2026-12-14 (later): the generated draft went through three internal builds (third person, grant
  acknowledgement, funder named). Nic then deleted the intermediate files and renamed the last one
  `Capstone_FinalReport_DRAFT_v1.docx`, since those edits don't count as a version change. Nic
  then made a copy of v1 to hand-edit (alone or with Claude in Word). That working copy
  becomes v2 only if it changes enough to warrant it. The generator in `build/` is frozen. It
  reproduces the pre-hand-edit v1, and its text includes the third-person wording, the grant
  acknowledgement and the funder (UW–Whitewater School of Graduate Studies).
- **To check before submitting:**
  - ~~The literature references were written from memory. Verify each one.~~ **Done 2026-12-14.**
    Every reference was checked against its publisher's record, every DOI against Crossref, and
    every URL was opened. Changes made in the working copy:
    - Deng: added pp. 847–864 and its USENIX URL.
    - Halfond: removed the unverified "IEEE." publisher.
    - Holm (1979): no DOI added, because none is registered.
    - Greshake: Crossref lists Greshake first, which matches the reference.
    - Anthropic: Claude Code is now 2026a and Claude Opus 5 is 2026b, because APA assigns the letters
      by title. The Opus URL is now https://www.anthropic.com/claude/opus, since anthropic.com/claude
      redirects to a general product page.
    - The OWASP CRS citation now comes before ModSecurity, and Meta (2024) was added to the AI
      acknowledgement.
    - The Claude Code, Juice Shop and Top 10 URLs now point to where their old links redirect. The
      Top 10 link goes to the 2021 edition page, because the root page now shows the 2025 edition.
  - Add any wording the School of Graduate Studies requires for grant acknowledgements.
- **Revision pass, 2026-12-14 (applied to the working copy):**
  - Advisor references removed from the body. The conclusions no longer quote the advisor's framing,
    and the acknowledgement keeps the thanks but drops "the suggestions that shaped…".
  - The four metric definitions are now Word equations styled like the proposal's (Cambria Math,
    upright word subscripts, stacked fractions), each followed by a "where…" paragraph. RFPR now states
    that a trial's value is its worst pass, which matches `harness/metrics.py` (peak regressive rate).
  - Added from deck v6:
    - Arm B vs C commentary on MTTM and RGI. Arm C had 36 rule-writing passes in 10 trials and arm B
      had 36 in 15; RGI was lower in arm C, as expected, but not significantly.
    - The step order is set by the prompt, and a failed rule isn't rolled back. The leaked-prose rule
      stayed live: 4/5 replays blocked, 0/12 benign blocked.
    - CRS alone blocked none of the benign set, which is half look-alikes, so it is a stress test.
    - "such as parameterized queries".
    - Arm A's wave 5 was 18–22% in all five trials (checked against waves.csv).
  - Conclusions gained a "More broadly…" paragraph after the adaptive-attacker one. It ties the
    results back to the premise set up in the intro and literature review: AI makes attacks cheaper and
    faster, so defenses need automation of their own, and that automation has to be verified.
  - AI acknowledgement: Nic rewrote it in the passive voice ("Claude Code … was used to …") and dropped
    the "funds not yet received" clause from the grant sentence. The "revised manually without AI"
    clause was corrected to "revised by hand and with the help of Claude Code", because Claude Code
    made the revisions above. Claude in Word was opened once for a formatting question but made no
    edits, so it is not acknowledged; add it only if it is used to change the report.
  - Future work consolidated into Section 6.8, "Limitations and opportunities for future work" (Nic's
    heading). Each limitation now carries its opportunity, and three items were added: false positives
    the loop can't see, prompt injection through the logs (untested; contained by the tool boundary,
    code-bound IDs and the deny-only rule template, but a failing rule isn't rolled back), and toward
    production. The Conclusions' directions paragraph became a short pointer to 6.8 plus the closing
    "adds a layer to secure application code" line. "Out of scope" now points prompt injection to 6.8,
    and the roadmap paragraph matches. Nic's two Word comments (roadmap accuracy; out-of-scope items
    covered in future work) were left in place.
- **Final sanity check (2026-12-14), before renaming and converting to PDF.**
  - Every number in the text and Tables 2–3 was checked against `comparison.json`, with Holm
    recomputed, and citations were matched against references both ways. The cross-references and
    the repo link were checked, and the report was rendered through Word: 13 pages, with no
    comments or tracked changes left.
  - One error was found: Table 2, arm C, α wave 1 → 5 has an SD of 0.17496, which rounds to
    ± 0.17, not 0.18. Corrected in `docs/evaluation-plan.md` (Results table) and in the v1
    generator's `build/report_content.py`; the README, decks and abstract never had it. The
    report's Table 2 has been corrected too.
  - Three sentences were reworded: the 5.1 lab-only password-logging sentence, the 5.7 "recomputed
    from raw files" parenthetical, and the Conclusions false-positives sentence ("a few look-alike
    benign requests were blocked").

