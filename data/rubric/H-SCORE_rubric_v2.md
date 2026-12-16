# H-SCORE v2.0 (final) — Prioritization rubric for hardware and firmware vulnerabilities

Version 2.0, frozen 2026-11-10. Evidence snapshot date: 2026-11-10 (ES and MS reflect the sources
as read on or before this date; re-score both if the rubric is applied later). This is a
standalone, self-contained rubric. It supersedes v1 (rater guide v0.4), which the earlier human and
LLM rating round used. H-SCORE is a hardware-focused prioritization index used alongside CVSS; it has no
impact dimension. Changes from v1:
- Score: equal dimension weights.
- PAD: a clarified Extended/Invasive boundary (soldering to pads or a header is Extended); a shallowest-path rule for CVEs with more than one
  attack path; a `depth-unknown` tag for rows where no source describes the physical action.
- ES: the NVD "Exploit" tag is a pointer only and never sets a level; every reference is
  classified by its content (released tool, numbered procedure, demonstration on the named
  product, reproducer, descriptive analysis, vendor statement, unreadable). CISA SSVC
  "Exploitation" and third-party E: values are pointers too. Weaponized requires a
  reusable means of reproduction — a released artifact/tool OR an
  explicit numbered reproduction procedure for a logical/procedural physical attack (NOT the NVD
  "Exploit" tag; side-channel/fault-injection attacks stay Demonstrated without a released tool).
  Demonstrated requires CVE-specific evidence; a CAPEC likelihood is recorded as context only and
  no longer sets the level. Vendor E:A counts as Active only when attacks are reported; vendor
  E:F / E:H and E:A without reported attacks are Weaponized, flagged when unverifiable. A dead
  reference no longer supports a level (link rot).
- AS: one fallback when spread cannot be established (score what the CVE names, tag `as-unknown`);
  Isolated counts models, not firmware versions; boot code is classified by where it lives (built
  into the chip vs shipped in flash).
- HL: decided by mechanism only (where the defect originates), never by fix availability;
  immutability is recorded separately and feeds MS. A rule for code-signing / secure-boot /
  verified-install failures (score the layer whose code runs the check). A root of trust absent
  from the silicon is Hardware; one present but not enabled is Firmware. Debug interfaces are
  classified by what gates access (ungated silicon path: Hardware; firmware/configuration gate:
  Firmware).
- MS: four levels named for what deployed devices have — Fixed, Partly fixed, Mitigated,
  Unremediated — each with a scenario tag (v1's Partial, which meant "fix status unclear", is
  replaced by the `unknown` tag). Only technical controls count as mitigations. Unremediated means
  confirmed; `unknown` marks rows where remediation status cannot be established. An unpatchable
  root caps MS (no Fixed via a field update) but does not set it to Unremediated. Partial product
  coverage is Partly fixed, not Fixed. A fix that exists only in new devices never counts. A
  researcher's statement establishes Unremediated only when it documents a disclosure attempt.
  The CVSS Remediation Level is a pointer read with the advisory, never a rule that sets the level.
- Evaluation: every scored cell has a label status (verified / unconfirmed / computed-default);
  only verified cells count as ground truth. ES Demonstrated now needs a reported result or a
  reproducer, and the vendor's own CVSS E: value is the single accepted vendor assertion (see
  "Vendor assertions"). AS Architectural must name its evidence (`catalog part`, `multi-maker
  list` or `second maker named`).
- Calibration examples: every CVE the rubric names as an example belongs to the tuning set (21 of
  the 106 reference CVEs, column "Set" in the workbook). The other 85 are the evaluation set and are
  never named here, so the pipeline cannot copy their answers. PAD now requires a source that places
  a named interface inside the enclosure (rule 4); otherwise the row is `depth-unknown`.

## The one principle that resolves most disputes

The five dimensions answer five questions. Keep them separate.

| Dim | Question | Not this |
|---|---|---|
| PAD | How physically deep must the attacker go? | Not cost, skill, time or equipment (that is CVSS AC) |
| ES | How strong is the evidence that it is exploitable? | A lookup, not a guess; and the NVD "Exploit" tag alone is not enough |
| HL | What layer is the weakness's root cause in? | Not what the patch touches |
| AS | How broadly is the vulnerable design shared? | Not whether each device must be attacked separately (that is PAD) |
| MS | Does a fix exist, and does it reach the root on deployed devices? | Not where the flaw lives (that is HL) |

"Specialized equipment" is CVSS attack complexity, not PAD depth. A chip being physically
involved in the attack is PAD, not HL. A patch existing is MS, not HL.

Note on independence: HL, AS and MS are conceptually distinct but empirically correlated
through a shared silicon-vs-software judgment. They are complementary, not orthogonal; report
the inter-dimension correlation when presenting the aggregate.

## The score

H-SCORE = 10 x (0.20 PAD + 0.20 ES + 0.20 HL + 0.20 AS + 0.20 MS) = 2 x (PAD + ES + HL + AS + MS)

Weights are equal (0.20 each) by design, to avoid hand-tuning; accompany the score with a
weight-sensitivity analysis. ES and MS also refresh as evidence changes, so pin a snapshot date.

| Dim | Levels: code letter (value) |
|---|---|
| PAD | Transient T (1.0), Extended E (0.6), Invasive/Specialized S (0.2) |
| ES | Theoretical T (0.2), Demonstrated D (0.4), Weaponized W (0.7), Active A (1.0) |
| HL | Volatile V (0.2), Firmware F (0.6), Hardware H (1.0) |
| AS | Isolated I (0.3), Product P (0.6), Architectural A (0.9), Contagious C (1.0) |
| MS | Fixed F (0.1), Partly fixed P (0.4), Mitigated M (0.7), Unremediated U (1.0) |

---

## 1. Physical Access Depth (PAD)

How physically deep into the device the attacker must get. Only depth counts, not time,
equipment cost, sophistication or skill. CVSS AV:P says physical access is needed; PAD says
how much.

| Level | The attacker must... |
|---|---|
| Transient | Reach it without opening the device: external port, exposed connector, card slot, wireless or NFC proximity, or passive emanation measured from outside. Also the level when a route needing no physical access exists, and the computed level when the description says only "physical access" with no detail (tag `depth-unknown`). |
| Extended | Open OR destroy the enclosure (or partially disassemble) to reach an internal connector, header or chip. This includes placing an EM, power or glitch probe against a packaged chip, attaching to an internal header, soldering wires onto test pads or a header, and in-circuit access to a chip (e.g., a clip onto an SPI flash). Destroying a plastic casing to reach the board is still Extended. |
| Invasive / Specialized | Breach the chip package, the die, or the board: decapsulate a chip, desolder/remove/replace a chip, or modify the board (cut traces, remove or add components). Reprogramming a flash chip with a universal programmer is Invasive only if the chip is removed/desoldered; in-circuit clip access is Extended. |

Score it:

0. Choose the path first. Score the SHALLOWEST attack path the sources describe, and state in the
   reason which path was scored. A route that needs no physical access at all (for example an
   authenticated local or remote administrator) is the shallowest possible, so it scores Transient.
   Privilege, skill and equipment do not enter PAD; they are CVSS's concern. If sources disagree on
   the attack vector (e.g. NVD says Physical, the vendor says Local), note the disagreement.
1. CVSS Attack Vector is Network, Adjacent or Local, or the CVE also has a route that needs no
   physical access: Transient.
2. Attack Vector is Physical: read what the attacker physically does.
   - External port/connector, card slot, wireless, or passive emanation from outside: Transient.
   - Opens or destroys the enclosure to reach an internal header or chip, or to place/clip a
     probe or programmer on a packaged chip: Extended.
   - Decapsulates, desolders, removes/replaces a chip, or modifies the board: Invasive.
3. The description says only "physical access" (or "invasive", "sophisticated") with no concrete
   physical action, and no source names the interface or action: tag `depth-unknown`, computed as
   Transient, Low confidence. Do not infer depth from the CVE being about a chip or a flash memory,
   from a severe impact, from CVSS AC/PR/UI, or from the word "invasive".
4. Naming an interface or component is not a location. "UART", "JTAG", "debug interface", "SPI
   flash" or "a PCIe device" can be reached on the board or through an exposed port. Score Extended
   only when a source places it inside the enclosure (on the PCB or mainboard, on pads or a header,
   or the case is opened); Transient when a source says it is exposed or designed for external
   use; otherwise tag `depth-unknown`. An active action against the chip itself (a glitch on its
   supply, an EM probe on its package) is scored by that action: it needs the chip reached, so it is
   Extended.

`depth-unknown` (annotation — NOT a scored level). The access depth cannot be established from any
source. The row is computed as Transient (1.0), which is the highest PAD value, so an absence of
information would otherwise silently earn the maximum. Tag these rows so the analysis can report
them separately and run a with/without check. A row is NOT `depth-unknown` when a source names the
interface (a designed console, a USB flashing mode, removable media) or when a route needing no
physical access exists; those are Transient on evidence.

Key distinctions:
- Passive vs active. Measuring EM/power emanation from outside is Transient. Opening or
  destroying the case to glitch/probe a chip is Extended. Decapsulating or desoldering is Invasive.
- Equipment never raises PAD. A $30k probe and a jumper wire that reach the same point have the
  same depth.
- A vendor's word "invasive" is not the Invasive level. Score the physical actions described.
- Enclosure destruction (hot-air gun, scalpel) to expose a package-intact chip is Extended, not
  Invasive; Invasive requires breaching the package/die/board.
- A designed interface (serial, AT, HCI, SDP, recovery) is Transient; a UART/JTAG header that a
  source places on the board is Extended; a UART/JTAG named with no location is `depth-unknown`
  (rule 4).
- Soldering is a connection, not a modification. Soldering wires onto test pads or a header to
  reach an interface is Extended (TOZED UART, CVE-2025-15083). Invasive needs the board or a
  component changed: cutting traces, removing, adding or replacing a component, desoldering a chip.

Calibration:
- Transient: crafted smart card in a reader; malicious USB/FireWire device; a designed serial
  download mode on the boot ROM (NXP i.MX SDP, CVE-2022-45163); a cache side channel from a
  co-resident VM; power/EM emanation measured on an external cable.
- Extended: open the case and EM-probe the secure element (EUCLEAK, CVE-2024-45678); a glitch on
  the chip's supply (ESP32, CVE-2019-17391; STM32F1, CVE-2020-13466); a debug port
  the source places on the PCB (Mercedes HERMES, CVE-2019-19560); in-circuit SPI flash access.
- Invasive: desolder/remove a flash chip to a universal programmer; decapsulate a die; remove a
  flash chip for extraction (Cisco IP phones, CVE-2022-20660); open the chip package to reach the
  bonding wires (GD32F130, CVE-2020-13468).
- `depth-unknown` (computed Transient, Low confidence): "via physical access" / "invasive" with no
  action described; a UART interface named with no location (Beetel 777VR1, CVE-2026-1410 and
  CVE-2026-1411); a flash memory named with no statement of how it is reached.
- Shallowest path: a CVE exploitable by an authenticated administrator OR by an unauthenticated
  physical attacker -> Transient on the administrator route.

---

## 2. Evidence Strength (ES) — STRICT

How strong the independent, verifiable evidence is that the vulnerability can be exploited.
Check every source and take the highest level any supports. This is a lookup, not a guess.

| Level | Meaning |
|---|---|
| Theoretical | Analysis only; no demonstration specific to this CVE. A CAPEC likelihood for the weakness class does not raise the level (it is recorded as context only). |
| Demonstrated | CVE-specific evidence: a source reports the RESULT of carrying out the attack on the named product, or a reproducer/crash input for this bug exists, or the product's own vendor sets CVSS E:P. A description of how the attack would work, with no reported result, is Theoretical. |
| Weaponized | Public materials let a third party reproduce this CVE's attack without re-deriving it: released exploit code/tool, or a published step-by-step reproduction procedure for the exact product. |
| Active | Confirmed real-world exploitation. |

Sources, by the level they support:

- Active
  1. Listed in CISA KEV.
  2. Vendor CVSS v4.0 E:A (Attacked), ONLY when the vendor advisory or another source for this
     CVE reports attacks (attempted or successful). E:A on its own is not enough: the v4.0
     definition is also met when "solutions to simplify attempts to exploit" exist, which is
     tooling, not exploitation. In that case apply source 4b.
- Weaponized (STRICT — requires a reusable means of reproduction)
  3a. A runnable exploit artifact for this exact CVE ID: an Exploit-DB entry, a Metasploit or
      Nuclei module, a verified executable PoC repository, or a released tool / kit / hardware
      design that performs the attack.
  3b. A published step-by-step reproduction procedure for the exact product: explicit, ordered,
      device-specific steps (concrete actions/inputs) that reproduce a LOGICAL or PROCEDURAL
      physical attack. This does NOT apply to side-channel or fault-injection attacks, whose
      reproduction needs instance-specific measurement/calibration the reader must re-derive —
      those stay at most Demonstrated unless a runnable tool (3a) is released.
  4a. Vendor CVSS v3.x E:F (Functional): the vendor states functional exploit code is available.
  4b. Vendor CVSS v4.0 E:A with no reported attacks: the vendor states exploit tooling is
      available. Weaponized, not Active.
  4c. Vendor CVSS v3.x E:H (High): Weaponized. E:H can be assigned when "no exploit is required
      (manual trigger) and details are widely available", so it does not guarantee a runnable
      artifact.
  Vendor-asserted flag (annotation — same 0.7 value): when the level rests on 4a, 4b or 4c and no
  artifact (3a) or procedure (3b) can be located, tag the row "W-vendor-asserted" so it is
  separable in the sensitivity analysis.
  The following never reach Weaponized on their own: a GitHub repo that only mentions the CVE;
  research papers, advisories or write-ups with no released artifact and no explicit ordered
  reproduction steps; mailing-list / Full-Disclosure posts; fuzzer reproducers; and scanners or
  testing tools. Whether they reach Demonstrated depends on their CONTENT (see "Classifying a
  reference" below), never on how NVD tagged them.
- Demonstrated
  5. Vendor CVSS E:P (Proof of Concept), v3.x or v4.0.
  6a. A published demonstration of the attack against the product named in this CVE (paper, talk,
      video, advisory or write-up that states the attack was carried out). Apply the research
      clause below.
  6b. A reproducer for this bug: a syzkaller "syz repro" / "C reproducer" link, an OSS-Fuzz
      testcase, a unit test that triggers it, or a crash input attached to the bug report. A crash
      REPORT with no reproducer is not evidence (the reporter saying "I don't have a reproducer"
      settles it: Theoretical).
- Theoretical
  7. None of the above. No CVE-specific evidence of exploitation or demonstration was found,
     whatever the CWE.

CAPEC context (annotation — NOT a scored source). CAPEC's "Likelihood of Attack" describes an attack
pattern for a weakness class; it does not document a demonstration of a specific CVE, so it cannot
establish Demonstrated. Record it on the row as context (e.g., "CAPEC: High", using the roll-up
below) so the class-level prior stays visible and the sensitivity analysis can recompute the ranking
with CAPEC High/Medium treated as Demonstrated.

Vendor metrics: use E: only when the product's own vendor/CNA set it. A third-party CNA (e.g.,
VulDB) is not the vendor. E:U / E:X are not evidence; ignore them and continue.

Vendor assertions (one rule, used everywhere). The product vendor's own CVSS E: value is accepted
as the vendor's statement of the evidence level, because the vendor can see exploit material that
is not public: E:P -> Demonstrated (source 5); E:F or E:H -> Weaponized (sources 4a, 4c); v4.0 E:A
-> Active only when attacks are reported (source 2), otherwise Weaponized (4b). A Weaponized or
Active level that rests only on the vendor's E: value, with no artifact or report located, is
tagged `W-vendor-asserted` (or noted for Active) and reported separately. Every other vendor
statement (an advisory sentence, a response page, a press quote) is not evidence for any level.

The research clause (source 6): require a demonstration against this product. Before scoring
Demonstrated on source 6, check both: (a) the specific product/chip in this CVE is named as
attacked in the cited work (e.g., TPM-Fail explicitly found the Nuvoton chip NOT vulnerable);
(b) the source says the attack was carried out, not just analyzed (if the vendor/researcher says
"theoretical" or "not demonstrated in practice", source 6 does not apply).
If either fails, source 6 does not apply; with no other CVE-specific source the level is Theoretical.

CAPEC roll-up (for the context annotation): if the CWE has no CAPEC mapping, walk up its ChildOf parents in the
CWE Research View to the nearest ancestor that has one; never take the mapping from a Pillar
(e.g., CWE-664, 693, 707, 710). Use the strongest result across all listed CWEs.

CWE reference for the CAPEC annotation (CAPEC 3.9, CWE 4.20) — none of these sets the ES level:
- CAPEC High/Medium, direct mapping: 20, 22, 77, 78, 79, 94, 119, 120, 122, 129, 190, 200, 276, 284,
  287, 288, 294, 295, 306, 311, 312, 319, 327, 345, 353, 354, 362, 367, 489, 521, 522, 538, 640,
  642, 732, 798, 923, 1190, 1191, 1220, 1299, 1300, 1326
  (CWE-693 removed: it is a Pillar — see the roll-up rule; it yields no usable CAPEC mapping)
- CAPEC High/Medium, by roll-up: 121, 123, 124, 415, 416, 787 -> 119; 401, 459, 763, 772 -> 404;
  457, 908, 909, 1221 -> 665; 203 -> 200; 256, 549 -> 522; 259, 321 -> 798; 313, 316 -> 312;
  863 -> 285; 266 -> 269; 281 -> 732; 299 -> 295; 540 -> 538; 1234 -> 667; 1284, 1287 -> 20
- CAPEC Low only: 125, 126, 208, 326, 347, 400, 862, 1247, 1263, 1295, 1319
- No usable CAPEC mapping: 191, 193, 212, 232, 252, 358, 369, 385, 476, 592, 636, 668,
  670, 749, 754, 755, 912, 922

Calibration:
- Active: in CISA KEV (Apple USB Restricted Mode, CVE-2025-24200).
- Weaponized: a released runnable PoC/tool for this CVE (Obermaier STM32F1/GD32F130 PoCs,
  CVE-2020-13466 and CVE-2020-13468; alloc8/ipwndfu, CVE-2019-9536); OR a published numbered
  reproduction procedure for a logical/procedural physical attack (TOZED ZLT M30s UART,
  CVE-2025-15083; Flock OpenQ 624, CVE-2025-47822, a numbered procedure plus a released loader).
- Demonstrated: a research demonstration of a side-channel or fault-injection attack with no
  released tool, because reproduction needs re-derived instance-specific parameters (EUCLEAK,
  CVE-2024-45678; ESP32 EMFI, CVE-2023-35818; the SySS Verbatim advisory, CVE-2022-28383).
- Demonstrated via reproducer: a syzbot report with "syz repro" or "C reproducer" links; an
  OSS-Fuzz testcase.
- Theoretical, not Demonstrated: replication commands for the named product that leave a step
  unspecified and report no result; a repository holding only an enumeration script, with no
  reported run on the named product; an advisory saying an attacker "is able to" do something,
  with no reported result.
- Theoretical despite an Exploit-tagged reference: an advisory that describes the bugs with code
  snippets and conditional wording and provides no inputs; a vendor response page saying the
  attack was not shown on its device; a disclosure saying an attack "is possible" without saying
  it was done on the named product; a syzkaller report whose author says "I don't have a
  reproducer".
- Theoretical: no CVE-specific demonstration (wolfSSL Curve25519 blinding, CVE-2025-7396); a
  weakness class with a CAPEC High likelihood but no demonstration on the named product (Nuvoton
  TPM, CVE-2020-25082, where TPM-Fail found the chip not vulnerable).

The NVD "Exploit" tag is a pointer, never evidence. The tag only says a reference is worth
opening; NVD applies it inconsistently (the same advisory is tagged for one CVE and not for its
sibling). It sets no level by itself, in either direction: a tagged reference can turn out to be a
vendor statement, and an untagged one can contain a full exploit. Open every reference, tagged or
not, and classify what it contains.

Other pointers that never set a level. Treat these exactly like the NVD "Exploit" tag: they tell
you where to look, and the level comes only from what the references contain.
- CISA SSVC "Exploitation" (none / poc / active), found in the CISA-ADP section of a CVE record.
  "poc" is assigned when a public PoC exists OR "the vulnerability has a well-known method of
  exploitation"; the second clause is about the weakness type, not this CVE, and the value can be
  derived from reference tags.
  - poc or active: open every reference and classify it. It does not make the row Demonstrated.
  - active: also check CISA KEV. KEV, not this field, is what makes a row Active.
  - none: NOT evidence of absence. A demonstration can exist while the field says none (EUCLEAK,
    CVE-2024-45678, is "none" yet was demonstrated on a YubiKey in a published paper).
- A CVSS E: value set by a third-party CNA such as VulDB, and phrases such as "the exploit has been
  publicly disclosed and may be utilized" in a third-party description: pointers only.
- Record the pointer in the reason when it was the cue to look (e.g. "SSVC: poc"), so the analysis
  can measure how often pointers and content agree.

Classifying a reference (do this for each reference; take the highest level any supports):

| What the reference contains | How to recognise it | Level |
|---|---|---|
| Released exploit code or tool for this CVE | A repository, script, module or hardware design that performs the attack; you can point to the file | Weaponized (3a) |
| Numbered reproduction procedure for a logical attack | Ordered, device-specific steps with concrete commands/actions, and a statement that it worked. Not side-channel/fault-injection | Weaponized (3b) |
| Demonstration on the named product | The text says the attack WAS carried out on this product and reports the result ("we extracted the key", "we gained a root shell"); no tool, no full procedure | Demonstrated (6a) |
| Reproducer or crash input | A syz/C reproducer link, an OSS-Fuzz testcase, a triggering unit test, an attached crash input | Demonstrated (6b) |
| Partial replication steps | Concrete commands for the named product, but a step is left unspecified (e.g. "extract the file from the device") | Demonstrated (6a) only if the source also reports the result on the named product; otherwise Theoretical. Never Weaponized |
| Scanner, enumerator or detector | Code that lists or detects the weakness but does not perform the attack | Not Weaponized; Demonstrated only if the source reports running it on the named product and what it found; otherwise Theoretical |
| Descriptive analysis only | Describes the flaw and how it "could" / "might" / "can" be triggered; code snippets; no statement that the attack was carried out, no input provided | Theoretical |
| Demonstration on a different product | The work was done on another device or chip; this product is "assumed affected" because it shares a part | Theoretical (research clause a) |
| Vendor statement, response, press article | No technical demonstration; may dispute or acknowledge the issue | Not evidence. The one exception is the product vendor's own CVSS E: value, read under sources 2, 4 and 5 (see "Vendor assertions") |
| Crash report without a reproducer | A fuzzer report or stack trace only | Not evidence |
| Cannot be read (dead link, blocked, login) | Record `source-unread` with the date | Not evidence; score from the references that could be read |

Rules that go with the table:
- Quote it. A Demonstrated or Weaponized reason must quote the words (or name the file) that show
  the attack was carried out or the artifact exists. "NVD tagged it Exploit" is not a reason.
- Sibling consistency. CVEs that rest on the same reference get the same ES level unless the
  reference itself distinguishes them (one bug has a reproducer, the other does not).
- `source-unread` is an annotation. If the only reference that could support a level cannot be
  read, the row is scored from what was read (usually Theoretical) and tagged, so it can be
  re-checked when the source is available.
- Moved sources. If a reference is dead but the same authors published the same work at another
  address (a conference paper, a white paper, the company's new domain), read that copy and cite
  it in the reason; it replaces the dead link. A different party's summary of the work does not.

Reason format for ES (use it for every row):
  ES: <content type from the table> | "<quote or artifact name>" | <reference> -> <level>

Link rot: ES Weaponized requires a currently verifiable artifact or reproduction procedure. If the
only supporting reference is dead (404 / removed) and not recoverable (e.g. no web archive), ES
falls to the level the surviving evidence supports (another CVE-specific source or a vendor metric; otherwise Theoretical). Record Low
confidence (for example, a researcher disclosure that is now a dead link, with no other
CVE-specific source, leaves ES at Theoretical).

---

## 3. Hardware Layer (HL)

What layer the weakness's root cause lives in, not what the patch touches. Layers top to bottom:
application, OS, firmware, hardware. An OS or kernel defect counts at the Firmware level.

| Level | The root cause is in... |
|---|---|
| Volatile | An application or userspace library. |
| Firmware | An OS, kernel, driver, bootloader, BIOS/UEFI, management-engine firmware or device firmware: a logic defect in that code, wherever the code is stored. |
| Hardware | A physical or electrical property of the silicon or package: fault-injection susceptibility, power/EM emanation or side-channel, a hardware root of trust absent from the silicon (no secure element, fuses or verification logic to anchor the trust chain), or debug access built into the silicon with no software gate. The flaw is not in code or configuration. A security feature the silicon provides but that was never enabled or provisioned is Firmware (see the key distinctions). Immutable ROM does NOT by itself make a defect Hardware — a logic bug stored in mask ROM is Firmware (see the one-way rule and immutability note below). |

The deciding test (mechanism, not repairability): is the flaw a physical/electrical property of
the circuit (Hardware), a logic error in device code — bootloader, firmware, OS/kernel, driver
(Firmware), or a check in an application/userspace library (Volatile)? Classify by what kind of
thing is wrong, not by whether or where a fix can ship. A physical attack *vector* (opening the
case, attaching probes) is PAD, not HL, and must not pull HL toward Hardware.

Score it:
1. Root is a physical/electrical property of silicon or package — emanation/side-channel, fault-
   injection susceptibility — a hardware root of trust absent from the silicon, or silicon debug
   access with no software gate: Hardware. (A logic bug that merely happens to sit in immutable ROM is Firmware, not Hardware.)
2. Root is a logic defect in an OS, kernel, driver, bootloader, BIOS/UEFI or device firmware — the
   kind of thing a code change could fix in principle: Firmware. (Whether the chip holding that code
   is actually rewritable is an MS question, not an HL one.)
3. Root is a defect in an application or userspace library: Volatile.
4. If unsure: kernel/driver bug -> Firmware; standalone app/library bug -> Volatile; micro-
   architectural/silicon/physical flaw -> Hardware. Reboot behaviour is never a criterion.

One-way rule (non-negotiable): HL is decided from the mechanism ALONE, before and independently of
any fix information. The presence or absence of a vendor fix, patch or advisory is NEVER evidence
for an HL level — "no fix exists" does not imply Hardware (an unpatched firmware logic bug is also
unfixed). A firmware patch's existence MAY corroborate Firmware (silicon can't be fixed in
firmware); a fix's absence corroborates nothing.

Immutability recorded separately: whether the defect's storage is rewritable (flash) or frozen
(mask ROM / immutable silicon) is a remediation fact, not an HL fact. Record it as its own
attribute and feed it to the MS unfixable-root rule (MS rule 1). A mask-ROM logic bug is HL =
Firmware AND flagged unfixable; the flag only rules out a field patch, and MS is then decided by
the evidence under rule 1 (it does not automatically become Unremediated). HL does not change because the
code sits in frozen memory.

Key distinctions:
- Logic vs physical side channel. A timing or padding oracle that constant-time code removes is
  Volatile/Firmware (the layer of the code). A power or EM leak that firmware only masks is Hardware.
- Fault injection: score the weakness, not the trigger. FI that triggers a firmware code bug a
  code fix removes -> Firmware. The silicon's susceptibility to FI -> Hardware.
- PAD depth is not HL layer. A firmware bug reached by opening the case is PAD Extended, HL Firmware.
- Packaging doesn't set HL. A bootloader is Firmware; an application library is Volatile, even as a
  distro/SDK package.
- Root of trust: absent vs not enabled. A root of trust absent from the silicon (the controller
  has no signature-verification capability, no secure element, no fuses to anchor trust) is
  Hardware, even when a firmware update mitigates. A root of trust the silicon provides but that
  was never enabled or provisioned (secure-boot fuses not blown, signature checking switched off,
  bootloader shipped unlocked) is a configuration defect: Firmware. CWE-1326 is used for both, so
  decide from the chip's capability, not the CWE. (Hardware: Verbatim INIC-3637, CVE-2022-28383,
  where validation is only a CRC; Firmware: Flock OpenQ 624, CVE-2025-47822, where the SoC
  supports secure boot but it is disabled.)
- Debug interfaces (CWE-1191, CWE-1299). Decide by what gates access. Debug access built into the
  silicon with no software gate (a JTAG/debug path that exposes secrets whatever the firmware
  does) is Hardware. A debug interface or console whose access control
  is a firmware or configuration choice (an unauthenticated UART boot console, a debug port left
  enabled, a console that logs credentials, DMA left unrestricted by the software stack) is
  Firmware (TOZED and Beetel UART consoles, CVE-2025-15083, CVE-2026-1410/1411; Mercedes HERMES
  debug interface, CVE-2019-19560). An open debug port is usually a
  provisioning choice, not a silicon property. A logic bug in boot ROM is Firmware (classified by mechanism); its
  immutability is recorded for MS, not HL.
- Code-signing / secure-boot / verified-install failures: score the layer whose code performs the
  check, not the word "boot" or "firmware" in the title. An application, service, update-client or
  launcher that fails to verify a signature (app-level code-signing, an app-store/installer check)
  -> Volatile. An OS, bootloader or UEFI Secure Boot / verified-boot stage that fails to verify the
  next stage -> Firmware. No hardware anchor for the trust chain at all (no secure element / fuses to
  root it) -> Hardware; an anchor the chip provides but that is not enabled (secure-boot fuses never
  blown) -> Firmware. Decide by where the failing verifier runs.
- The same CWE can sit at different layers; follow the component, not the CWE.

Calibration:
- Volatile: a userspace crypto library (wolfSSL Curve25519, CVE-2025-7396); a userspace daemon
  (wpantund, CVE-2021-33889); application-level signature validation fixed by a software update
  (Dominion ImageCast X, CVE-2022-1739).
- Firmware: Linux kernel driver; bootloader; management-engine firmware; a timing oracle removed by
  constant-time firmware (Nuvoton TPM, CVE-2020-25082); a logic flaw in boot ROM code (iPhone 3GS
  alloc8, CVE-2019-9536; NXP SDP, CVE-2022-45163) and a non-constant-time crypto routine observed
  through EM (EUCLEAK, CVE-2024-45678) — Firmware by mechanism, with the unpatchable part recorded
  for MS rule 1.
- Firmware (configuration): secure boot supported by the SoC but never enabled (Flock,
  CVE-2025-47822); unauthenticated UART boot console (Beetel, CVE-2026-1410).
- Hardware: FI susceptibility of the silicon (ESP32, CVE-2023-35818 and CVE-2019-17391;
  STM32F1, CVE-2020-13466); a property of the chip package (GD32F130, CVE-2020-13468); a hardware root of trust absent from the silicon
  (Verbatim/INIC-3637, CVE-2022-28383); a power/EM leak inherent to a circuit that firmware can only
  mask; a silicon debug path with no software gate.

---

## 4. Attack Spread (AS)

How broadly the vulnerable design is shared. Whether the attacker must reach each device
individually is PAD, not AS. Self-spreading malware is not AS.

| Level | Meaning |
|---|---|
| Isolated | One product model only, across any number of firmware versions or hardware revisions of that model. |
| Product | Two or more distinct models in one vendor's line, or a separately distributed software/firmware component (a vendor's firmware, kernel, library or SDK, a third-party firmware module, an open-source component), however many device makers include it. |
| Architectural | In a chip reaching devices from more than one manufacturer — the silicon design itself or anything built into the chip at manufacture (boot ROM code, a library inside a secure element, a controller) — or in a hardware mechanism/standard that multiple vendors build on, or in a cross-vendor specification itself (any conforming implementation is vulnerable). |
| Contagious | Self-replicating logic on reconfigurable hardware (FPGA). Extremely rare. |

Score it:
1. Self-replicating logic on reconfigurable hardware: Contagious.
2. Root in a chip/silicon design used by more than one manufacturer, or a cross-vendor mechanism/
   standard (speculative execution, a memory/interconnect/storage standard such as RPMB, a
   chipmaker's crypto library or bridge controller shipped in other vendors' products):
   Architectural.
   - Swap test: put a different vendor's software on the same chip. If the weakness remains, it is
     silicon -> Architectural.
   - Code built into the chip at manufacture (boot ROM) follows the chip: Architectural if the chip
     is sold to more than one manufacturer; Isolated or Product if the chipmaker uses it only in its
     own products.
   - A bootloader stored in flash and shipped as part of the device or chipmaker firmware (U-Boot, a
     vendor preloader), a kernel, a library, or vendor firmware is software -> Product, however
     widely used.
3. Two or more distinct models in one vendor's line, or a shared software component: Product.
4. Confined to one product model (any firmware versions or hardware revisions of it): Isolated.
5. Fallback. When the sources do not establish whether other products share the flaw, score what
   the CVE itself names: one product model -> Isolated; several models of one vendor, or a named
   software component -> Product. Tag the row `as-unknown` so it can be reported separately.

`as-unknown` (annotation — NOT a scored level). The spread of the flaw cannot be established from
any source, so the level comes from the fallback in rule 5. Tag these rows so the analysis can
report them separately and run a with/without check, as for PAD `depth-unknown` and MS `unknown`.

Key distinctions:
- Chipmaker silicon sold to other manufacturers is Architectural (NXP i.MX, ESP32, STM32,
  GD32, Initio INIC-3637, Infineon secure elements). Score Product/Isolated only when the silicon
  is used solely in the chipmaker's own products. The reason must name its evidence that the
  design reaches more than one manufacturer, tagged as one of: `catalog part` (the CVE names a
  chipmaker's general-purpose MCU, SoC, CPU or controller sold by part number); `multi-maker list`
  (the CVE's product list, or sibling CVEs for the same flaw, span more than one maker);
  `second maker named` (a source names another maker's product built on the chip). Without one of
  these, apply rule 5. A spec-level flaw needs a source showing the specification itself is at
  fault; an author saying other implementations "may be" or "are similarly" vulnerable is a claim
  about other code, and the row stays Product.
- Vendor firmware across many chips/platforms is Product, not Architectural (management-engine
  firmware, modem firmware). These are software. Wide cross-vendor deployment does NOT by itself
  make firmware Architectural.
- What is shared decides the level, not whether it can be fixed. Ask: is the shared thing the chip
  (including what is built into it at manufacture), or a software/firmware component distributed
  separately from the chip? A device maker who buys the chip gets a built-in flaw with it ->
  Architectural (the Infineon crypto library inside the secure element, EUCLEAK; boot ROM code in
  NXP i.MX). A component each device maker chooses to include in its own firmware image is Product,
  even when authored by a third party and embedded by many makers (a third-party module embedded in
  OEM BIOS; management-engine firmware). Whether the shared part can be updated is an MS question
  and is never an AS criterion.
- CNA per-vendor splits don't lower AS: score the shared design (INIC-3637 across vendors is
  Architectural, though each vendor got its own CVE).
- The same mistake made independently by many products is scored per product.
- The deciding test, in two steps.
  Step 1 — shared or independent? If exploiting the flaw needs NO per-product adaptation because
  every affected product contains the same component, standard or design, it is shared: go to
  step 2. If each product would need its own distinct exploit because the weakness is a common
  anti-pattern re-implemented separately with no shared artifact (a hardcoded password, a missing
  auth check), it is the same-mistake-independently case: score per product (Isolated). When the
  sources do not show whether a shared artifact exists, apply the fallback (rule 5) and tag
  `as-unknown`.
  Step 2 — what is shared? This step alone chooses between Product and Architectural.
  - A chip, or something built into it at manufacture (a specific controller/SoC, boot ROM code,
    a library inside a secure element) -> Architectural.
  - A hardware standard or credential technology multiple vendors build on -> Architectural.
  - A flaw in a cross-vendor specification itself, where any conforming implementation is
    vulnerable whoever wrote the code (the RPMB protocol, CVE-2020-13799) -> Architectural.
  - A separately distributed software or firmware component (the Linux kernel, an open-source
    library, a vendor SDK, a third-party firmware module) -> Product, however many products
    contain it. A bug in one implementation of a standard is this case, not a specification flaw.

Calibration:
- Isolated: one model (Dominion ImageCast X, CVE-2022-1739; Beetel 777VR1, CVE-2026-1410;
  TOZED ZLT M30s, CVE-2025-15083).
- Product: Linux kernel; an open-source library or daemon (wolfSSL, CVE-2025-7396; wpantund,
  CVE-2021-33889); a vendor SDK across its product line; several models of one vendor (Cisco IP
  phones, CVE-2022-20660).
- Architectural: NXP i.MX boot ROM (CVE-2022-45163); the Infineon crypto library inside secure
  elements used by other vendors (EUCLEAK, CVE-2024-45678); INIC-3637 bridge controller
  (CVE-2022-28383); ESP32, STM32 and GD32 silicon; the RPMB specification (CVE-2020-13799).

---

## 5. Mitigation Status (MS) — four levels

Whether a fix exists for the named product, and what devices already deployed have. Each level
carries a tag that records which scenario applies. Tags never change the score; they let the
analysis count scenarios and test them.

| Level (code, value) | Meaning |
|---|---|
| Fixed (F, 0.1) | The party responsible for the named product has released a fix for ALL named affected products. "Released" means available to install, not verified as installed. |
| Partly fixed (P, 0.4) | A fix exists, but its reach is incomplete or cannot be confirmed: it covers some named products and not others, or a rollout is reported but is optional, in progress or unverifiable. |
| Mitigated (M, 0.7) | No fix reaches deployed devices, but a TECHNICAL mitigation reduces the risk on them. The root remains. |
| Unremediated (U, 1.0) | Deployed devices have neither a fix nor a technical mitigation, and a source establishes this. Also the computed value for rows tagged `unknown`. |

Tags (one per row):

| Level | Tag | When it applies |
|---|---|---|
| Fixed | `direct` | The vendor ships the fix to its own named devices or software. |
| | `upstream` | An upstream project or chipmaker released the fix for the named component; delivery to end devices depends on device makers. |
| | `unversioned` | A vendor or CERT states that a fix exists but gives no version or per-product table. Record Low confidence; coverage is unconfirmed (label status `unconfirmed`). |
| Partly fixed | `partial-coverage` | The fix reaches some named products and not others. |
| | `rollout-unverified` | A fix is reported as rolling out, optional, or delivered through a channel that cannot be confirmed. |
| Mitigated | `vendor-mitigation` | The vendor provides a technical mitigation for deployed units. |
| | `not-vendor-delivered` | A technical mitigation exists but comes from a researcher, or the vendor says other parties must provide it. |
| Unremediated | `declined` | The vendor states it will not fix or mitigate. |
| | `end-of-life` | The product is no longer supported. |
| | `no-response` | A documented disclosure attempt got no vendor response (documented abandonment). Vendor silence does not prove that no fix was ever released, so the label status is `unconfirmed`. |
| | `fix-pending` | A fix is written or promised but not released. Becomes Fixed when it ships. |
| | `advice-only` | Only operational or generic advice is offered. |
| | `unknown` | The remediation status cannot be established. Computed as Unremediated (1.0) but NOT confirmed; report these rows separately and run the analysis with and without them. |

Coverage confirmed vs unconfirmed. Fixed and Partly fixed are verified labels only when the source
confirms coverage: a fixed version or a per-product table (Fixed), or a statement naming which
products have and lack the fix (Partly fixed). `unversioned`, `rollout-unverified` and
`no-response` keep their level for ranking but are `unconfirmed` labels (see "Label status").

Two attributes are recorded alongside the tag:
- `root-unpatchable`: the root is a Hardware-layer defect or a logic defect frozen in mask ROM /
  immutable silicon, so a field update cannot earn Fixed (rule 1).
- `new-device-fix`: a fix exists only in new devices or new silicon. Noted, never scored.

What counts as a mitigation: only a TECHNICAL control that reduces the attack's feasibility or
impact GIVEN the physical access the threat model already assumes — a firmware or configuration
setting, a credential change, disabling the vulnerable interface, bus/key hardening, or signal
masking. Purely OPERATIONAL advice that merely restates the attack's precondition — "maintain
physical control", "use in a controlled/private environment", "restrict to authorized personnel",
chain-of-custody, "apply general security practices" — is NOT a mitigation. If such advice is the
only remedy, score Unremediated (`advice-only`, or `declined` when the vendor also states it will
not issue a fix).

Score it. Apply rule 1 first, then rules 3 to 5 in order, stopping at the first that matches. Rule 2 never sets a level by itself; it only says how to read a vendor RL value.

1. Unpatchable-root rule (a cap, not an automatic Unremediated). When the root cannot be patched in
   the field (`root-unpatchable`), a field update cannot earn Fixed. Immutability rules out
   rewriting the part; it does NOT by itself establish that no remedy exists. Score from the
   evidence:
   - Fixed: a vendor recall or replacement programme reaches the already-deployed units.
   - Mitigated: deployed devices have a technical mitigation (firmware masking, configuration or
     board-design lockdown).
   - Unremediated: a source establishes that deployed units have no fix and no mitigation — the
     vendor/advisory says so (won't fix, no mitigation, replace at own cost, end-of-life), or a
     researcher documents a disclosure attempt and its outcome.
   - `unknown`: the sources do not establish the remediation status.
   This rule keys off whether the root can be patched on deployed units, NOT off the HL letter
   alone, so an immutable-firmware bug triggers it even though its HL is Firmware. A fixed version
   in NVD does not override the cap, and neither does a fixed ROM in new silicon.
2. CVSS Remediation Level (RL) is a pointer, not a rule that sets the level. Use it only when the
   product's own vendor/CNA set it (a third-party CNA such as VulDB does not count), and only to
   decide what to look for in the advisory:
   - RL:O (official fix): look for the fix under rule 3, where it counts as evidence of a released
     fix; the coverage test still applies.
   - RL:T or RL:W (temporary fix / workaround): read what the workaround is under rule 4. It is
     Mitigated only if it is a technical control; operational advice is `advice-only`.
   - RL:U (unavailable): corroborates Unremediated, but the tag comes from the advisory text; with
     nothing else, tag `unknown`.
   - RL:X or not set: ignore.
   When the advisory text and the RL value disagree, the advisory text wins.
3. A fix has been released for the named product. Any of these is evidence of a released fix:
   - NVD CPE shows a range "up to (excluding) X".
   - The description says "before X", "prior to X" or "fixed in X" (X may be a release name).
   - The description gives a patch ID (e.g., "Patch ID: ALPS06160806").
   - An NVD reference tagged Patch (or a link to the fixing commit/release) points to the fix.
   - A vendor bulletin says its update contains the fix.
   - The product vendor's own CVSS vector has RL:O (see rule 2).
   Then apply the coverage test:
   - The fix covers all named affected products: Fixed. Tag `direct` when the vendor ships it to
     its own devices, `upstream` when the named product is an upstream component or chip firmware
     that device makers must integrate, `unversioned` when no version is given.
   - The fix covers some named products and not others (some models fixed, the rest mitigated,
     promised, or unable to take the patch): Partly fixed (`partial-coverage`).
   - Not Fixed: the CVE names end devices and the only fix is in an upstream component those
     devices have not picked up; or the advisory itself says other parties must provide the fix
     (score from what the named products have, usually Mitigated `not-vendor-delivered`).
4. Advisory text, then the CVE description:
   - A fix is reported as rolling out, optional, or available only on request, with no way to
     confirm delivery: Partly fixed (`rollout-unverified`).
   - Only a technical mitigation: Mitigated.
   - A fix written or promised but not released: Unremediated (`fix-pending`).
   - No fix, end-of-life, won't fix, or no vendor response: Unremediated.
   - Only operational or generic advice: Unremediated (`advice-only`).
   - An advisory exists but does not state the fix status: if other evidence supports a level,
     score that at Low confidence; if nothing does, tag `unknown`.
   - An advisory is one from the vendor, a CERT/government agency, or a Linux distribution. A
     researcher write-up is not an advisory: it cannot speak for the vendor.
   - Researcher evidence. A researcher can report what they observed first-hand. A documented
     disclosure attempt and its outcome ("vendor notified on <date>, no response", "vendor
     notified, solution status open") establishes Unremediated (`no-response`). A bare statement
     that no fix exists as of some date, with no record of contacting the vendor, does not: tag
     `unknown`. Either way the statement is dated; record the date in the reason.
5. No fix/mitigation information located (no advisory, nothing found): tag `unknown`.

Combined cases:
- Both a technical mitigation and a released fix covering all named products: Fixed, unless rule 1
  applies.
- MS is scored for the products named in this CVE. One vendor fixing its product does not fix
  another vendor's deployed devices.
- New-device rule. A fix that exists only in new devices or new silicon never counts toward MS,
  whatever the root: MS is about deployed units. Score from what deployed units have — a technical
  mitigation -> Mitigated; nothing, and a source says so -> Unremediated; nothing stated ->
  `unknown`. Record `new-device-fix` as a note (it shows the vendor acknowledged the flaw).

Key distinctions:
- Logic vs physical side channel. Constant-time code that removes a timing oracle is Fixed.
  Firmware masking of a power/EM leak is Mitigated.
- HL and MS move together: a hardware root with a masking-only fix is (Hardware, Mitigated); a
  software root with a real fix is (Firmware/Volatile, Fixed). Report this coupling.

Calibration:
- Fixed, `direct`: an iOS/iPadOS update from the vendor (Apple, CVE-2025-24200).
- Fixed, `upstream`: Linux kernel commits; chipmaker security bulletins delivered to device makers;
  Nuvoton TPM firmware 7.2.2.0 (CVE-2020-25082); wolfSSL 5.8.2 (CVE-2025-7396).
- Fixed, `unversioned`: "addressed in subsequent software versions" (Dominion, CVE-2022-1739).
- Partly fixed, `partial-coverage`: fixed firmware for most phone models, end of maintenance with
  no fix for others (Cisco IP phones, CVE-2022-20660); a kernel update for most named models with
  a mitigation only for the rest.
- Partly fixed, `rollout-unverified`: a fix reported through vendor communication only, with no
  version to confirm delivery (Mercedes HERMES, CVE-2019-19560); optional updates through a
  dealer network.
- Mitigated, `vendor-mitigation`: boot ROM flaw with a configuration lockdown for deployed boards
  (NXP i.MX SDP, CVE-2022-45163); a code flaw on non-updatable keys with technical mitigations and
  no replacement programme (EUCLEAK, CVE-2024-45678); a power/EM leak with masking-only firmware.
- Mitigated, `not-vendor-delivered`: countermeasures described only by the researchers;
  "updates should be provided by vendors of host systems" (RPMB, CVE-2020-13799).
- Unremediated, `declined`: the only fix is "improved factory settings for new devices" and the
  vendor has "not at this time determined a need to remediate devices currently deployed" (Flock,
  CVE-2025-47822); "Currently no fix is planned"; a tested patch the vendor will not ship for some
  products.
- Unremediated, `end-of-life`: a discontinued product with an unpatchable boot ROM flaw (iPhone 3GS,
  CVE-2019-9536).
- Unremediated, `no-response`: Verbatim INIC-3637 (CVE-2022-28383); unresponsive consumer IoT.
- `unknown` (computed Unremediated): a hardware root where the paper only recommends "an updated
  hardware revision" and no vendor statement on deployed units exists (GD32F130, CVE-2020-13468).
- Unremediated, `fix-pending`: a fix that exists only as an unmerged pull request (CVE-2021-33889).
- Unremediated, `advice-only`: "apply general security practices" (CVE-2025-27460).

---

## Label status (for evaluation)

Every scored cell carries one label status, recorded in the workbook's "Label status" column. The
level is always used for the H-SCORE ranking; the status decides how the cell counts when the
pipeline's labels are compared with the reference labels.

| Status | When | In the accuracy figures |
|---|---|---|
| verified | The level rests on a source that was read and that settles it. | Counted as ground truth. |
| unconfirmed | A level is scored, but the evidence cannot confirm it: MS `unversioned`, `rollout-unverified`, `no-response`; ES `source-unread` or `W-vendor-asserted`. | Reported separately. |
| computed-default | No source settles the level, so the conservative default is used: PAD `depth-unknown`, MS `unknown`, AS `as-unknown`. | Excluded; reported separately. |

## Scoring discipline (read before every row)

1. Read the primary source; don't recall it. Open the NVD References, the vendor advisory and the
   research artifact, and find the product named in the source.
2. Each dimension answers only its own question. Do not: raise PAD because an attack is
   "sophisticated" or "invasive"; set HL from the patch; score ES Weaponized from the NVD tag or a
   bare GitHub link; lower AS for a per-vendor CVE split; change HL to explain an MS value.
3. For ES Weaponized, confirm a reusable means of reproduction exists: a released artifact/tool, OR
   an explicit ordered reproduction procedure for a logical/procedural physical attack (not a
   side-channel/fault-injection attack). If neither, the ceiling is Demonstrated.
4. Mark confidence and cite the rule that fired. Use Low confidence when a score hinges on an
   unread advisory, a missing description, or an unverified artifact.

## Quick reference

| Dim | Level (code) | Pick when |
|---|---|---|
| PAD | Transient (T) | A route needing no physical access; external port/connector/card slot/wireless/passive emanation. "Physical access" with no detail = `depth-unknown` tag (computed as Transient). Score the shallowest path |
| | Extended (E) | Open or destroy the enclosure to reach an internal connector/chip, or clip/probe a packaged chip |
| | Invasive (S) | Decapsulate, desolder/remove a chip, or modify the board |
| ES | Theoretical (T) | No CVE-specific evidence of a demonstration or exploit, whatever the CWE (CAPEC likelihood is recorded as context only) |
| | Demonstrated (D) | Vendor E:P; a source reporting the result of the attack on this product (incl. a side-channel/FI attack with no released tool); a reproducer or crash input. No reported result = Theoretical. The NVD Exploit tag and CAPEC never set the level |
| | Weaponized (W) | Released artifact/tool (Exploit-DB, Metasploit/Nuclei, executable PoC/kit) OR an explicit ordered reproduction procedure for a logical/procedural physical attack (not side-channel/FI); or vendor v3.x E:F/E:H, or v4.0 E:A without reported attacks (flag W-vendor-asserted if nothing can be located). NOT the NVD tag |
| | Active (A) | In CISA KEV, or vendor v4.0 E:A with attacks reported |
| HL | Volatile (V) | Root in an application or userspace library |
| | Firmware (F) | Logic or configuration defect in OS/kernel/driver/bootloader/BIOS-UEFI/device firmware, including code in boot ROM, an unprovisioned security feature, or a firmware-gated debug console |
| | Hardware (H) | Physical or electrical property of silicon/package (side-channel, FI susceptibility), a RoT absent from the silicon, or ungated silicon debug access. Not a code or configuration defect, even one in ROM |
| AS | Isolated (I) | One product model (any firmware versions/hardware revisions). Spread unclear = fallback + `as-unknown` tag |
| | Product (P) | Two or more models in one vendor's line, or shared software/firmware incl. a flash-resident bootloader (incl. open source) |
| | Architectural (A) | Silicon used by more than one manufacturer, or a cross-vendor mechanism/standard |
| | Contagious (C) | Self-replicating logic on reconfigurable hardware |
| MS | Fixed (F) | A fix is released for all named affected products (tags: direct, upstream, unversioned) |
| | Partly fixed (P) | A fix exists but covers only some named products, or its rollout cannot be confirmed (tags: partial-coverage, rollout-unverified) |
| | Mitigated (M) | Technical mitigation only; the root remains (tags: vendor-mitigation, not-vendor-delivered) |
| | Unremediated (U) | Confirmed: no fix and no technical mitigation for deployed units (tags: declined, end-of-life, no-response, fix-pending, advice-only). Status not established = `unknown` tag, computed as Unremediated |

---

## Limitations / design choices

These are deliberate scoping decisions, stated so a reviewer sees them as choices, not oversights.

- **AS is a chip-rooted spread measure.** Architectural is reserved for a vulnerable design in a
  chip shared across more than one manufacturer — the silicon or anything built into the chip at
  manufacture (ROM / secure element / controller) — or a cross-vendor hardware mechanism/standard.
  A separately distributed software or firmware component is scored Product even when it is
  authored by a third party and embedded across many device makers (for example a third-party
  module embedded in OEM BIOS, or management-engine firmware). The test is what is shared, not whether it can be fixed. Rationale: it keeps
  Architectural rare and meaningful (otherwise every shared open-source library would be
  Architectural) and it is objectively assessable at scale ("is the flaw in the chip as
  manufactured?"). Known trade-offs:
  - AS measures the kind of thing shared, not the number of devices sharing it. A Linux kernel bug
    present in thousands of products is Product (0.6), while a flaw in a chip used by two
    manufacturers is Architectural (0.9). This under-weights the systemic reach of widely embedded
    software, including a closed third-party firmware component shared across vendors (one row in
    the reference set).
  - What is built into a chip usually cannot be updated, so AS remains correlated with HL and MS
    even though updatability is not a criterion.
  - The chip-versus-separate-component question needs information advisories often omit
    (chipmaker modem firmware, reference bootloaders and SDK libraries are the hard cases), so
    some rows carry Low confidence.
  - Deciding "shared or independent" requires knowing what is inside each product. Products that
    share one supplier's white-label firmware can look like independent mistakes; when the sources
    do not show the shared artifact the row falls back to what the CVE names and is tagged
    `as-unknown`, which may under-count spread.
  - Product is a wide level: it spans two models of one vendor up to the Linux kernel.

- **ES Weaponized is reusability-based, and its Demonstrated/Weaponized edge is the rubric's most
  judgment-laden point.** W is earned by a released artifact/tool OR an explicit, carried-out,
  device-specific reproduction procedure for a logical/procedural physical attack; side-channel and
  fault-injection attacks stay Demonstrated without a released tool (reproduction needs re-derived
  instance-specific parameters). This intentionally lets no-code hardware attacks reach W (a
  code-only bar would make W unreachable for them), at the cost of a judgment call on "explicit
  procedure vs high-level description" in the no-tool physical lane.

- **ES is bounded by currently-verifiable evidence (link rot).** When the only artifact/procedure
  reference is dead and unrecoverable, ES falls to the level the surviving evidence (another CVE-specific source or a
  vendor metric; otherwise Theoretical) supports, at Low confidence. Some older hardware disclosures live on researcher
  blogs that have since disappeared, so a few cells are capped below their likely historical level.

- **PAD rows with no described physical action are computed as Transient.** Transient is the highest
  PAD value, so these rows (31 of the 106 reference rows) carry the `depth-unknown` tag and should
  be reported separately. PAD also ignores privilege: a CVE exploitable by an authenticated
  administrator without physical access scores Transient on that route.

- **MS Partly fixed (0.4) is a thinly populated level.** It sits midway between Fixed and Mitigated
  and holds the cases where a fix exists but does not demonstrably reach every named product (4 of
  the 106 reference rows). Its value is a design choice, not an estimate; the sensitivity analysis
  should vary it. Fixed means "released", not "installed": for `upstream` fixes, delivery to end
  devices depends on device makers and is not verified per CVE.

- **H-SCORE carries no impact dimension by design.** It complements CVSS, which already encodes
  impact; a high H-SCORE denotes hardware-rooted, broadly-shared, physically-accessible,
  hard-to-mitigate exposure, not necessarily high information impact.
