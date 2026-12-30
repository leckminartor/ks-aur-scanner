# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
[Semantic Versioning](https://semver.org/).

## [2.6.1] - 2026-12-30

### Fixed — zwei gemessene False Positive auf legitimen Paketen

Beide wurden auf Klaus' eigenem System gegen die installierten AUR-Pakete
gemessen, nicht aus der Dokumentation abgeleitet:

- **PERSIST-003 (Cron job creation)** feuerte auf `google-chrome`, weil die Regel
  den blanken Pfad `/etc/cron` matchte — das Paket *entfernt* aber einen
  Upstream-Cronjob (`rm -r "$pkgdir"/etc/cron.daily/`). Die Regel verlangt jetzt
  eine Erzeugungsform: schreibendes Kommando (`install`/`cp`/`mv`/`ln`/`dd`/
  `tee`/`touch`) auf einen Cron-Pfad, einen Redirect in eine Cron-Datei oder
  `crontab <datei>` (`-l`/`-r` feuern nicht).
- **DEEP-001 (Decode-and-execute, Critical)** feuerte auf `sdrsharp`, weil
  `unzip` als Decode-Stufe und `… | install -Dm644 /dev/stdin` als Exec-Sink
  galten. `unzip` zählt jetzt nur mit `-p`/`-c` (die einzigen Formen, deren
  Ausgabe einen Sink speisen kann), und `/dev/stdin` nur noch als Argument einer
  Shell (`sh /dev/stdin`) — der übliche Icon-Pipeline-Idiom bleibt still.
- **FUNC-001** feuerte auf **jedem** Paket, dessen `package()` einen Dateinamen
  mit `fetch` nennt (`neofetch`, `fastfetch`, `cpufetch`:
  `install -Dm755 neofetch "$pkgdir/usr/bin/neofetch"`). Die Prüfung ist jetzt
  eine echte Kommandoposition (mit Kommentar-Zeilen-Filter); `sudo curl …`,
  `x=$(curl …)`, `cd x && wget …` und absolute Pfade (`/usr/bin/curl …`) feuern
  weiter, `prepare()` wird jetzt ebenfalls geprüft.

### Added — Payloads in committed Repo-Dateien (ATOMIC-016/017/018)

Der Regel-Engine las bisher nur `PKGBUILD`, das `install=`-Scriptlet und `.hook`-
Dateien; der ELF-Analyzer nur kompilierte Binaries unter sechs Tarnnamen. Damit
waren zwei dokumentierte Angriffsformen unsichtbar, jeweils per Fixture gemessen:

- **ATOMIC-016 — Text-Payload in einer committeten Helper-Datei.** Der
  DirtyBlanket-Wurm (Sep 2026) und der `xsnow`-Dropper (Aug 2026, `B8`) legen den
  ganzen Payload in ein committetes (oft dot-präfigiertes) Shell-Skript; das
  `build()` ruft es nur auf. Erkannt werden Pipe-to-Shell, `base64 -d | sh`,
  Fetch-nach-`/tmp`-und-Ausführen, Tor-Proxy (auch `127.0.0.1:9150` /
  `--socks5-hostname`), `known_hosts`-Sweep (beide Reihenfolgen), Reverse-Shell,
  Shell-RC-Write und Backdoor-Artefakte. **Critical**, wenn `prepare()`/
  `build()`/`package()` oder das Install-Scriptlet die Datei wirklich aufruft
  (Kommentarzeilen werden vorher entfernt), sonst **High**.
- **ATOMIC-017 — als Font/Medien-Datei deklarierter Code.** Die B12-Pakete
  `glanced`, `tokentracker-cli`, `tokentracker-bin`, `claude-config-bin`
  (Sep 2026) versteckten JavaScript in einer Fake-`.woff2`. Geprüft werden
  `.woff2/.woff/.ttf/.ttc/.otf/.eot/.png/.jpg/.gif/.ico/.webp/.svg/.pdf/.mp4/
  .wasm/.zip`; auch ein Polyglot mit gültigem Magic-Prefix plus JS feuert.
- **ATOMIC-018 — Scan-Truncation wird gemeldet.** Ein Repo mit mehr Dateien als
  das Inspektionsbudget (8 000 Dateien / 200 000 Einträge) kann einen Payload
  hinter tausenden Decoy-Dateien verstecken; das Ergebnis ist jetzt „unvollständig
  geprüft" statt „clean".

### Changed — Härtung nach Dual-LLM-Review

- Text-Scan liest die **ganze Datei** (bis 512 KiB) und dekodiert verlustbehaftet
  (`from_utf8_lossy`): vorher deaktivierten ein einziges Nicht-UTF-8-Byte oder
  ein 8-KiB-Fenster die Critical-Regel.
- Symlinks auf committete Dateien werden **einen Hop innerhalb des Clones**
  aufgelöst, damit `ln -s readme.txt .helper.sh` den im Build aufgerufenen Namen
  nicht versteckt.
- `vendor/`, `dist/`, `out/` werden nicht mehr übersprungen (dort versteckte
  Payloads waren unsichtbar); `src/`/`pkg/` werden übersprungen, weil ein lokaler
  `system`-Scan das Paketverzeichnis *nach* dem Build sieht und dort der
  extrahierte Upstream-Quellbaum liegt.
- Verschachtelte `.install`-Dateien, die kein PKGBUILD-Feld referenziert, werden
  gescannt (die Regel-Engine liest nur das eine deklarierte Scriptlet).

### Abgelehnte Review-Vorschläge (FP-Disziplin, bewusst)

- **Kein Repo-weites Korrelieren von „Download" und „Exec" über Dateigrenzen**
  (Vorschlag aus dem Security-Review): ein AUR-Repo mit `curl`-Aufruf in einer
  Datei und `sh` in einer anderen ist bei Build-Wrappern normal; die
  Datei-lokale Paarung bleibt.
- **Kein Staging-Path-IOC (`codeberg.org/hellscripter/`, `gitflic.ru/hellscripter/`)**
  in diesem Release: das gehört in die IOC-Datenbank (host+PATH-Prefix), nicht in
  eine Analyzer-Regex, und braucht eine eigene Runde mit Re-Registrations-/
  Falsch-Positiv-Prüfung.
- **Keine Commit-Delta-/Provenance-Kopplung** („dieses Repo hat eine neue
  Dot-Datei bekommen"): sinnvoll, aber ein eigener Feature-Schnitt über den
  Provenance-Store — nicht als Nebeneffekt einer Regel-Runde.

### Test

`cargo test --workspace`: 306 Core-Tests (+17 gegenüber v2.6.0), 0 failed,
2 ignored; Fixture `tests/fixtures/malicious/committed-payload-2026-12/` mit
E2E-Assertion auf ATOMIC-016 + ATOMIC-017 (beide Critical).

## [2.6.0] - 2026-12-11

### Added — Wave-4-Kampagnen-Abdeckung (DirtyBlanket-Wurm + Okt-2026-Typosquat-Welle)

Recherche-Stand 11.12.2026: Zwei Angriffskampagnen seit August 2026 sind jetzt
vollständig abgedeckt — der npm-**SSH/AUR-Wurm „DirtyBlanket"** (29.09.2026, SafeDep;
modifizierter CHAOS-RAT mit randomisierten Keys als Fake-systemd-„fontd", C2 über
Tor-Proxy-Env, Laundering über unpinned `web.archive.org`-Snapshots, Ausbreitung über
gestohlene SSH-Keys via `known_hosts`, npm-Tokens und AUR-`.install`-Poisoning) und
die **„marchos1as"-Typosquat-Welle** im AUR (13./14.10.2026; gebannte Near-Miss-Klone
von yay/paru/Brave/Dropbox mit byte-identischem legitimen Tarball und dem Payload
top-level in der committed `.install`-Datei).

- **ATOMIC-013** — Archival-laundered payload delivery: unpinned Wayback-Umleitung
  (`/web/https://`, percent-encoded `/web/https%3a%2f%2f`, Wildcard `/web/*/`),
  Wayback-Staging-API (`archive.org/wayback/available`), andere Read-Only-Archive
  (archive.ph/today, Memento-Aggregator) und Executing jedes Wayback-Inhalts — auch
  pinned (pinned-Snapshot-Download bleibt legitimer Dead-Upstream-Rescue, FP-arm).
- **ATOMIC-014** — Tor-tunnelled proxy env: Proxy-Variablen auf lokale Tor-Ports
  (905x / 9150/9151), curl-`--socks5[-hostname]`-Formen, Tor-Bootstrap
  (`SocksPort 905x`, `tor -f …`) in Build/Install-Scriptlets; ORPort 9001 bewusst
  NICHT abgedeckt (legitime Relay-Fläche).
- **ATOMIC-015** — SSH-Wurm-Ausbreitung via known_hosts: Kommandopositions-Anchor
  (ssh/scp + Space/Quote), Pipeline-Formen inkl. `xargs -I{}`, for-/while-Loops,
  `ssh_known_hosts`; Hygiene-Formen (`ssh-keygen -R`, `install … /etc/ssh/known_hosts`,
  `ssh-copy-id`) feuern bewusst NICHT.
- **PERSIST-007** — DirtyBlanket-RAT-Persistenz als systemd-„Font Rendering Service"
  (`systemd-fontd`-Literal oder Description-Phrase; bare `fontd.service`-Unit ohne
  Kontext bleibt PERSIST-006/Files-IOC-Sache).
- **NAME-001** — Typosquat-Heuristik (Medium, review-only): OSA-Damerau-Edit-Distanz
  gegen 15 populäre Toolnamen, Compound-Guard (`telegram-desktop` ok, `yyay` review),
  KNOWN_SAFE-Ausnahmen (`spotifyd`, `discordo`).
- **AurPackage-IOC im Scan-Flow** (wichtiger Fix): gebannte AUR-Paketnamen feuern
  jetzt auch bei `scan`/`check`/`install` — vorher nur im `system`-Scan und
  im `ioc`-Query; die Okt-Welle (byte-identischer Upstream + Name als einziger
  Marker) wäre im Scan-Flow unsichtbar geblieben. Suffix-Normalisierung
  (`yyay-bin`) deckt Varianten.
- **Neue IOC-Kategorie `urls`** — Staging-/Laundering-URL-Präfixe (host + Pfad):
  `gitflic.ru/hellscripter/install-scripts` + `codeberg.org/hellscripter/install-scripts`
  (beide Wellen, FP-frei; bare gitflic.ru-Domain bewusst AUSGESCHLOSSEN — shared
  Code-Host, temp.sh-Präzedenz). Token-Boundary-Matching auf refang-normalisierten
  Zeilen.
- **IOC-Runde 3**: 37 → **50 Indikatoren** — 16 gebannte Typosquat-Namen,
  9 DirtyBlanket-npm-Namen, `fontd.service` als File-IOC, 2 Staging-URL-Präfixe.
  Bewusst AUSGESCHLOSSEN (FP-Disziplin): 2-Zeichen-Namen (ay/ya), Wort-Namen
  (hay/tay — Heuristik-Puffer), `firefox-git(-bin)` (hijacked-then-restored legit).
- **E2E-Fixtures committed** (`tests/fixtures/malicious/aur-typosquat-2026-10/`,
  `dirtyblanket-2026-09/`) mit Integrationstests, die die komplette
  Erkennungskette pinnen.
- **CLI**: `rules`-Showcase um die 4 neuen Regeln ergänzt.

**Verifizierung**: 337 Tests (0 failed, 2 ignored), Release-Build clean,
E2E-Fixtures bestätigen die vollständige Erkennungskette. Dual-LLM-Review
(Code-Qualität + Security-Architektur) — alle HIGH/MED-Findings umgesetzt.

**Abgelehnte Review-Vorschläge (FP-Disziplin, dokumentiert)**: ORPort-9001-
Abdeckung, bare gitflic.ru-Domain-IOC, proxychains/torsocks-Regel (v2.6.1-
Kandidat), rsync/sshpass in ATOMIC-015.

**v2.6.1-Kandidaten**: `curl -o X; bash X`-Semikolon-Form (DLE-003-Erweiterung),
structural INSTALL-005 (top-level-Statements in .install), proxychains/torsocks,
rsync/sshpass-Pipeline-Formen.

## [2.5.3] - 2026-09-26

### Fixed — ehrliche Multi-Package-Semantik + konfigurierbare Policy (Security-Review-Follow-up)

Der Security-Architektur-Review des v2.5.2-Merges stellte fest, dass die
"Skip"-Semantik **nicht real** ist: Ein pacman-`PreTransaction`-Hook mit
`AbortOnFail` kann nur die GESAMTE Transaktion abbrechen (exit ≠ 0) oder
komplett durchlassen (exit 0) — es gibt keinen Mechanismus, einzelne Targets
zu entfernen. Das CRITICAL-Paket wurde also tatsächlich **mitinstalliert**,
während Warnung und CHANGELOG ("Skipping these package(s)") das Gegenteil
behaupteten — False Assurance.

- **Ehrliche Warnung**: Der Proceed-Hinweis nennt die betroffenen Pakete und
  sagt ausdrücklich, dass ein pacman-Hook einzelne Targets nicht entfernen
  kann und diese Pakete **installiert werden**, sofern der Nutzer nicht
  abbricht. Kein "Skipping"-Spruch mehr. Auch der Hinweis, wie man auf
  fail-closed umschaltet, steht in der Meldung.
- **Neue Config-Option** `multi_package_policy = "warn" | "abort"` (Default:
  `warn`) in `/etc/aur-scanner/config.toml` (über `ScanConfig`):
  - `warn` (Default): Transaktion läuft mit der ehrlichen Warnung durch.
  - `abort`: stellt das ursprüngliche fail-closed-Verhalten wieder her —
    jede CRITICAL-Finding bricht die Transaktion ab, unabhängig von der
    Paketanzahl.
- **Semantik-Dokumentation**: `MultiPackagePolicy`-Enum in
  `aur-scanner-core` dokumentiert die pacman-Hook-Grenzen im Doc-Kommentar.
- **Tests**: bestehende Decision-Tests auf Policy-Signatur migriert; neuer
  `abort_policy_fail_closes_multi_package_transactions` deckt Abort-Policy,
  Policy-übergreifendes Single-Package-fail-closed, Scan-Failure-Dominanz und
  Clean-Run-Proceed ab; der Warn-Test dokumentiert die echte Semantik
  ("warning, not a skip").

### Threat-Modell-Hinweis (bewusst akzeptiertes Risiko)

Bei `warn` ist CRITICAL auf dem Multi-Package-Pfad (der Normalfall bei
`-Syu`) advisory, nicht fail-closed. Diese Abwägung ist jetzt explizit
konfigurierbar und dokumentiert statt stillschweigend. Nutzer, die
fail-closed wollen, setzen `multi_package_policy = "abort"`.

## [2.5.2] - 2026-09-26

### Fixed — multi-package transaction handling

*Semantik-Korrektur 2026-09-26 (v2.5.3): Der folgende Eintrag beschrieb das
Verhalten ursprünglich so, als würde das bösartige Paket "skipped" (übersprungen).
Das ist technisch unmöglich — ein pacman-PreTransaction-Hook kann keine einzelnen
Targets entfernen. Was tatsächlich geschah: Die gesamte Transaktion lief
mit Warnung durch, d.h. das CRITICAL-Paket wurde MITINSTALLIERT. v2.5.3
korrigiert Warnung, Doku und Konfiguration (siehe 2.5.3-Eintrag).*

Previously,
  a single CRITICAL finding in any package aborted the entire pacman
  transaction — blocking all safe packages along with the offending one. Now the
  hook tracks the number of scanned packages: in a multi-package transaction
  (scanned_count > 1), a CRITICAL finding proceeds with a prominent warning
  naming the offending package(s), so the safe packages can be installed. In a
  single-package transaction, CRITICAL still aborts (fail-closed). Scan failures
  (un-analyzable PKGBUILDs) remain fail-closed regardless of transaction size.

  **Live-tested on CachyOS:** installing `abracadabra`, `gqrx-git`,
  `natpos-sdr`, and `sdrsharp` together — `sdrsharp` has a CRITICAL DEEP-001
  finding. Before the fix, all 69 packages were blocked. After the fix, all
  packages installed successfully with a warning naming `sdrsharp`.

- **Merge-review follow-up (dual-LLM review finding):** the terminal summary
  now prints the high-severity notice independently of the critical-skip notice.
  The merged branch used `else if`, so a multi-package transaction with BOTH
  skipped CRITICAL packages and HIGH findings in the proceeding packages showed
  only the critical-skip warning and silently dropped the high-severity summary.
  Both notices are now printed whenever both conditions hold.

## [2.5.1] - 2026-09-25

### Added — `validator` disguise name (openconnect-sso Wave-3 anchor coverage)

The late-July 2026 Atomic Arch wave's first confirmed malicious package,
`openconnect-sso`, added a stripped ELF binary named **`validator`** to the
package sources and executed it with `sudo` during packaging. The embedded-ELF
detection chain (ATOMIC-011 text rule + ATOMIC-012 binary analyzer) recognized
six disguise names (linter / minifier / parser / assembler / translator /
optimizer) but not `validator`, leaving the sudo-free execution form of exactly
this delivery undetected.

- **ATOMIC-011** (`rules/mod.rs`): both regex patterns (direct execution and
  `chmod +x` preparation) now match `$srcdir/validator` as well; rule
  description updated.
- **ATOMIC-012** (`analyzer/elf.rs`): `validator` added to `DISGUISE_NAMES`,
  keeping the documented lockstep with ATOMIC-011's regex; module doc and
  catalog description updated.
- ATOMIC-005 already covers the reported root-elevation form
  (`sudo "$srcdir/validator"`) via its generic `$srcdir` pattern — pinned with
  a new test case.
- New regression tests: `test_atomic011_embedded_elf_helper_fires` gains
  `validator` execution and chmod cases; `test_atomic005_root_build_helper_fires`
  gains the sudo-`validator` vector; `executed_in_build_detects_direct_and_srcdir_invocation`
  gains a `validator` case; new end-to-end
  `elf_validator_executed_in_build_is_critical` pins Critical severity +
  `executed_in_build` correlation for the `validator` ELF.

### Note — no new Atomic Arch wave since August 11

Arch's aurweb 6.5.0 review gates (adoption approval queue) have held since
2026-08-11; no post-freeze supply-chain incident has been reported as of
2026-09-25. This release closes the detection gap for the July wave's anchor
package, it is not a response to a new campaign.

## [2.5.0] - 2026-08-06

### Added — IOC database expansion (Atomic Arch June 2026 Wave 1-5 coverage)

The embedded IOC database (`ioc_default.toml`) grew from 12 to 19 indicators,
closing gaps against the June 2026 "Atomic Arch" campaign (Wave 1-5) that were
documented in the threat-intel references but not yet in the database.

- **npm/bun payloads:** added `nextfile-js` (Wave 3 obfuscated `bun add`
  payload) alongside the existing `atomic-lockfile` / `js-digest` /
  `lockfile-js`.
- **eBPF rootkit artifacts:** added the pinned-map names `hidden_pids`,
  `hidden_names`, `hidden_inodes` (Wave 1-2 rootkit maps under `/sys/fs/bpf/`).
- **C2 domain:** added the Wave 1-2 onion C2
  `olrh4mibs62l6kkuvvjyc5lrercqg5tz543r4lsw3o6mh5qb7g7sneid.onion`.
- **Payload hashes:** added the Wave 1-2 `deps` credential-stealer ELF
  (`6144d433…c98b`) and the `~/.local/bin/sudo` credential-shim
  (`fd485233…2ebfe`) SHA-256s.

All new indicators follow the established match semantics with both positive
and no-false-positive regression tests (6 new `v250_*` tests). Generic artifact
basenames (`deps`, `agent`, `optimizer`, `.torrc`) and the legitimate `temp.sh`
service remain deliberately excluded — they are covered by the
ATOMIC-003/005/006/007 content rules and the network blocklist, not name
indicators.

The file-artifact matcher is now **basename-aware** (a finding from the
security-architecture review): a `files` indicator matches a whole token *and*
the last `/`-path segment, so the real drop path `/sys/fs/bpf/hidden_pids`
catches the `hidden_pids` indicator instead of the previous bare-token-only
detection escape. Basename equality is exactly as specific as a whole-token
match (no substring over-match), so this adds no false-positive risk.

### Added — new verified Wave-3 (July/Aug 2026) indicators + `pubkeys` category

A second research round added two **new, source-verified** Wave-3 indicators
and a new IOC category (schema 1 → 2):

- **New `pubkeys` category:** C2 / exfil static **crypto public keys** (e.g. an
  X25519 server static pubkey the agent embeds to authenticate/encrypt its C2
  channel), distinct from payload SHA-256 hashes. Matched whole-token,
  case-insensitively.
- **C2 X25519 server static pubkey** `2d15205b…b6a48` of the Wave-3 stage-2 Rust
  infostealer/RAT/SSH-worm (source: ysf stage-2 analysis gist) →
  `atomic-arch-2026-08`.
- **meshcore-open-git malicious PKGBUILD SHA-256** `6126c3e4…521e1`
  (source: orhun/aur-report.md gist) → `atomic-arch-2026-08`.
- **malicious AUR snapshot tarball SHA-256** `b97a762f…78d4`
  (source: orhun/aur-report.md gist) → `atomic-arch-2026-08`.

The database now carries **22 indicators**. New regression tests cover the
PKGBUILD-hash whole-token match, the C2-pubkey whole-token + case-insensitive
match, the pubkey-vs-sha256 semantic distinction, and a file-hash hook test.

The IOC analyzer now also **hashes scanned files** (a security-architecture
review finding): a `db.sha256` payload hash that lives in a file *bytes* — not
its text — can never fire via text matching alone, so `analyze()` now computes
the SHA-256 of the PKGBUILD and install script on disk and matches it against
`db.sha256`. This makes the `6126c3e4…` PKGBUILD hash and `b97a762f…` snapshot
hash actually effective instead of advisory-only.

### Verification

- **Dual-LLM review** (code-quality + security-architecture). Both reviewers
  found **no release blocker** and **no CRITICAL/HIGH**. The security-architecture
  reviewer flagged the `hidden_*` path-form detection escape (now closed with the
  basename-aware matcher above) plus two cosmetic items addressed in this release
  (overloaded "Wave 3" naming disambiguated; the negative test now also exercises
  the `deps` and `.torrc` exclusions). The code-quality reviewer confirmed the
  TOML parses with no duplicate keys and every new test is valid and correct.
- **Tested in a fresh Arch Distrobox container** (`aur-shield-test`,
  `archlinux:latest`): `cargo build --release --workspace` + `cargo test`
  (**262 core tests green**, 2 ignored live-network). `aur-scan ioc` shows the
  expanded indicator set including the new `pubkeys` category.

## [2.4.1] - 2026-08-06

### Fixed — ATOMIC-012 severity + scan-cost hardening (dual-LLM follow-up review)

The dual-LLM review of v2.4.0 surfaced two HIGH security findings that were
shipped unaddressed and are now fixed in this patch release.

- **ATOMIC-012 no longer fires Critical on presence alone** (HIGH-2 fix). The
  six Wave-3 disguise names (`linter`/`minifier`/`parser`/`assembler`/
  `translator`/`optimizer`) are also real product-binary names for legitimate
  projects, so a compiled ELF merely *present* under one of them is now
  **High** (elevated for manual review), not Critical. It becomes **Critical**
  only when the file is actually **executed** in a `build()`/`package()` body,
  or made executable via **`chmod +x`** (the Wave-3 preparation step). A new
  `chmod_in_build()` correlation mirrors ATOMIC-011's `chmod` pattern. The
  finding metadata now carries `executed_in_build`, `chmod_in_build`, and
  `correlated` so operators can see exactly why it was raised.
- **Bounded source-tree walk** (HIGH-1 fix): the walk now skips heavy /
  non-source dirs (`node_modules`, `target`, `dist`, `build`, `vendor`,
  `.cargo`, `.hg`, `.svn`, `.gradle`, `out`) and enforces hard caps
  (`MAX_WALK_ENTRIES = 200_000`, `MAX_ELF_CANDIDATES = 512`), so a hostile repo
  that ships millions of tiny files (or an unpruned vendored tree) can no
  longer stall a single scan or an entire bulk/batch run — a self-inflicted DoS
  otherwise.
- **Robustness tidy-ups**: transient I/O errors in the walk are now logged
  (`tracing::debug`) instead of silently swallowed (a silent `continue` could
  hide a detection); `Regex::new` uses `.expect()` instead of `.unwrap()`;
  `Location.file` now stores the relativized path so the absolute temp/clone
  layout never leaks into reports; the misleading `is_elf` symlink doc was
  corrected (it follows symlinks and must only be called on filtered paths).

### Verification

- **Dual-LLM review** (code-quality + security-architecture, v2.4.0). The
  code-quality reviewer empirically confirmed the symlink-escape concern is a
  non-issue and found two `executed_in_build` regex defects (false positive on
  `linter-helpers`/`linter=1`, false negative on `then`/`do`/`else` separators)
  that were fixed in v2.4.0. The security-architecture reviewer found **no**
  code-execution/exfiltration/escape hole but flagged the two HIGH issues above,
  which this release addresses. Regression tests added for each.
- **Tested in a fresh Arch Distrobox container** (`aur-shield-test`,
  `archlinux:latest`): `cargo build --release --workspace` + `cargo test`
  (**252 core tests green**, 300 total). Live binary checks: a package whose
  ELF `optimizer` is executed in `build()` fires ATOMIC-012 **Critical** (exit
  1); a package that merely ships an `optimizer` binary (installed, never run)
  fires ATOMIC-012 **High** — reviewable, not auto-blocked as a confirmed
  trojan.

## [2.4.0] - 2026-08-06

### Added — ATOMIC-012: Compiled ELF binary disguised as a source tool

ATOMIC-011 (v2.3.0) flags the *execution line* of a Wave-3 embedded-ELF helper
in the PKGBUILD text. ATOMIC-012 supplies the **confirming, binary-level half**:
it inspects the **already-cloned source tree** on disk and verifies that the
disguised file (linter / minifier / parser / assembler / translator / optimizer)
is genuinely a **compiled ELF** (magic bytes `\x7fELF`), not a shell script or a
placeholder. The `check` command already clones the full AUR repo into a temp
dir via `client.fetch_pkgbuild()` before scanning, so ATOMIC-012 walks that
existing tree at **zero additional download cost**.

- **ATOMIC-012 — Compiled ELF binary disguised as a source tool** (Critical,
  CWE-506, detector `elf`): a new `ElfAnalyzer` walks the source-tree root
  (the PKGBUILD's parent dir, i.e. the clone's temp dir) iteratively, skipping
  `.git`, refusing to follow symlinks, and reading only the first 4 bytes of
  each candidate for the `\x7fELF` magic (read-only, never executes). Findings
  are emitted for any disguise-named regular file that is a real ELF, and
  correlated with whether a `build()`/`package()` body actually executes it
  (`executed_in_build`), so the report states both halves of the attack.
- **Architecture note**: the source tree is scanned *in addition to* PKGBUILD +
  install + `.hook` — the previously-uninspected remainder of the clone. A
  trojan that ships an embedded ELF but never mentions it textually is now
  caught on the strength of the binary itself.

### Notes

- The `ElfAnalyzer` is registered in the always-on default scanner, so it runs
  on both `check` (network clone) and `scan_directory` / `--local` paths.
- **False-positive guard**: only the six Wave-3 disguise names are inspected,
  and only if the file is a genuine ELF. A compiled `app`/`main.o`/`configure`
  in a normal Makefile project does **not** fire; a shell script named
  `optimizer` does **not** fire (name alone is insufficient — it must be a real
  compiled binary).
- The `executed_in_build` correlation matches the same command-position
  separator set as ATOMIC-011 (start-of-line, `; | & && (`, and the
  `then`/`do`/`else` keywords) and rejects `-`/`.`/`=` suffixes (`linter-helpers`,
  `optimizer.c`, `linter=1` never count as execution of the exact name).

### Verification

- **Dual-LLM code review** (code-quality + security-architecture): both models
  read the actual code. The code-quality reviewer empirically confirmed the
  symlink-escape concern is a **non-issue** (the walk is confined to the clone)
  and found two `executed_in_build` regex defects that were fixed — a **false
  positive** (`; linter-helpers`, `linter=1` matched via `\b`) and a **false
  negative** (`then`/`do`/`else` command separators were not matched). The
  security-architecture reviewer found **no** code-execution, exfiltration, or
  directory-escape hole: the analyzer is strictly read-only.
- **Tested in a fresh Arch Distrobox container** (`aur-shield-test`,
  `archlinux:latest`): `cargo build --release --workspace` + `cargo test`
  (247 core tests green). Live binary checks: a fake package shipping a real
  ELF `optimizer` executed in `build()` fires both ATOMIC-011 **and** ATOMIC-012
  (gate trips, exit 1); a legit Makefile project with a compiled `app` binary
  does **not** fire (exit 0).

## [2.3.0] - 2026-08-06

### Added — ATOMIC-011: Embedded ELF helper execution in build()/package() (no sudo)

A further Wave-3 (Aug 2026) Atomic Arch variant embeds compiled ELF binaries
directly into the PKGBUILD build script under a benign tool name (linter,
minifier, parser, assembler, translator, optimizer). The helper runs during
`makepkg` with **no network call and no npm/bun cache**, so it evades the
earlier delivery-based detection (ATOMIC-001/002). ATOMIC-005 already catches
the root-elevation form (`sudo "$srcdir/<helper>"`); ATOMIC-011 extends coverage
to the **sudo-free execution** and to the **`chmod +x` preparation step**.

- **ATOMIC-011 — Embedded ELF helper execution (no sudo)**: Flags a
  `build()`/`package()` step that executes a `$srcdir` source-tree file under a
  benign tool name as a command (start-of-line, or after `;`/`|`/`&`/`&&`/a
  newline, or a command-position keyword like `then`/`do`/`else`, or a subshell
  open) — but **not** as an argument to `install`/`cp`/`mv` (legitimate). Also
  flags the `chmod +x` preparation of such a helper, covering symbolic who forms
  (`u+x`, `ug+x`, `a+x`, `+x`), flag forms (`chmod -R +x`), and numeric modes
  (`chmod 755`). The tool name must be a complete path component, so
  `optimizer.bin` / `linter-helper` do not false-fire.

### Notes

- Legitimate PKGBUILDs do not execute arbitrary source files under these tool
  names during the build phase — they use `make`/`configure` or `install` them.
- The `${srcdir}` brace form, indentation, and `chmod` who/numeric variants are
  all handled; the undo/redo false-positive (a helper that is later removed)
  and the `optimizer.bin` suffix false-positive are explicitly excluded.

### Verification

- **Dual-LLM code review** (code-quality + security-architecture) — all HIGH
  and CRITICAL findings addressed (indentation, `${srcdir}` brace, undo/redo
  FP, `chmod` who/numeric, `optimizer.bin` FP).
- **Tested in a fresh Arch Distrobox container** (`aur-shield-test`,
  `archlinux:latest`): `cargo build --release --workspace` + `cargo test`.
- Workspace test suite: **233 tests green**.

## [2.2.0] - 2026-08-05

### Added — "Atomic Arch Wave 3" two-stage loader/stealer coverage (July/Aug 2026)

A third wave of the Atomic Arch campaign triggered the AUR push lockdown on
2026-08-01. Unlike Waves 1-2 (npm/bun delivery), this campaign uses a two-stage
attack: a C loader run as **root via `sudo "$srcdir/optimizer"` inside `build()`**
— *before* any pre-install hook can scan it — which bootstraps a private Tor
client, dials a `.onion` C2, downloads a Rust infostealer/RAT/SSH-worm, and
launches it via `systemd-run --user --scope`. Analysis: orhun/aur-report.md,
ysf/stage2.md, IFIN Threat Intel thread 698.

- **ATOMIC-005 — Root-privileged build-time helper execution**: Flags any
  `sudo "$srcdir/<file>"` in a PKGBUILD's build/package phase. This is the exact
  Wave-3 loader vector — root elevation before any hook fires.
- **ATOMIC-006 — Private Tor client / onion C2 (stage-1 loader)**: Detects the
  loader-specific Tor bootstrap (`--DataDirectory`/`--SocksPort` under /tmp,
  `LD_LIBRARY_PATH=/tmp/tb`) and the known Wave-3 C2 onion
  `p4ayykxcrxfyzrgfbbkazernntjbz43hgclrheguylzd7kijmtce6zqd.onion`. Generic Tor
  usage (`archive.torproject.org` download, `Bootstrapped 100%`) is deliberately
  NOT flagged to avoid false positives.
- **ATOMIC-007 — Stage-2 drop paths / systemd-run launch**: Detects
  `/dev/shm/.agent.bin`, `/tmp/linux-x86_64/agent`, `systemd-run --user --scope`,
  and `loginctl enable-linger`.
- **ATOMIC-008 — Tor-exfil argv[0] masquerade / xattr marker**: Detects the
  `dbus-daemon` process-masquerade, `AllowSingleHopCircuits`, and the
  `security.selinux` reinfection-marker (now matched with its `0x01` value).
- **ATOMIC-009 — SSH key exfil / lateral movement (SSH worm)**: Detects
  `~/.ssh/id_rsa`/`id_ed25519` reads, `authorized_keys`/`known_hosts` tampering,
  and `ssh`/`scp` with `BatchMode`/`StrictHostKeyChecking=no`.
- **ATOMIC-010 — Cloud metadata endpoint exfiltration**: Detects the link-local
  IAM metadata endpoint (`169.254.169.254`, `169.254.170.2`,
  `metadata.google.internal`, `latest/meta-data`).
- **IOC database**: New campaign `atomic-arch-2026-08` with the C2 onion domain
  and 3 known payload hashes (2 stage-1 loaders, 1 stage-2 agent).

### Notes

- Generic file names (`agent`, `optimizer`) were intentionally **not** added to
  the `[files]` IOC map to avoid false positives — they are caught by the
  ATOMIC-005..008 content rules instead.
- `torproject.org` / `archive.torproject.org` / `Bootstrapped 100%` are
  **not** content-rule patterns — they are legitimate Tor usage; network-level
  blocking of the loader's bundle host lives in arch-shield's C2 blocklist.

### Verification

- **Dual-LLM code review** (code-quality + security-architecture) — all HIGH and
  CRITICAL findings addressed (sha256 IOC matching, FP on legitimate Tor/SELinux
  usage, SSH-worm and cloud-metadata coverage).
- **Tested in a fresh Arch Distrobox container** (`aur-shield-test`,
  `archlinux:latest`): build + install `aur-scan 2.2.0`, then scanned simulated
  Wave-3 PKGBUILDs — ATOMIC-005/006/007/009/010 fire correctly; legitimate Tor
  usage and clean PKGBUILDs stay clean (exit 0, zero ATOMIC findings).
- Workspace test suite: **275 tests green**.

## [2.1.0] - 2026-07-10

### Added — Atomic Arch supply-chain attack coverage (June 2026)

The June 2026 "Atomic Arch" AUR supply-chain attack unfolded in five waves, each
mutating to evade prior detection methods. This release closes coverage gaps
identified against all five waves.

- **Wave 1 & 2 — npm `atomic-lockfile` / bun `js-digest`**: Already covered by
  ATOMIC-001 (malicious package names) and ATOMIC-002 (npm/bun in install hooks).

- **Wave 3 — Obfuscated `bun add nextfile-js`**: Shell-obfuscated payloads
  (ANSI-C `$'\x..'` + empty-quote concatenation) were already caught by the
  de-obfuscation engine, but `nextfile-js` was missing from ATOMIC-001's
  known-malicious package list. **Added `nextfile-js` to ATOMIC-001**.

- **Wave 4 — ALPM `.hook` file delivery**: Attackers delivered payloads in
  packaged `.hook` files alongside (or instead of) `.install` scripts, escaping
  scanners that only look at `.install` files. **Added full `.hook` file scanning**
  — the scanner now discovers `<pkg>.hook` files in the package directory and
  scans them with the same rule engine (FileType::HookFile). Malicious `.hook`
  files from the campaign (e.g. `archlinux-themes-slim.hook`, `autologin.hook`)
  would now be caught.

- **Wave 5 — Shell-RC injection ("Russian spam")**: Copycat attackers appended
  offensive messages to shell startup files (`/etc/bash.bashrc`, `/etc/zsh/zshrc`,
  `/etc/fish/config.fish`, `/etc/profile.d/*.sh`). **Expanded ENV-003** to cover
  all target files from the campaign: fish config paths, `/etc/zsh/zshrc`,
  `/etc/zsh/zprofile`, `~/.zprofile`, `~/.zshenv`, and `/etc/profile.d/`.

- **Sudo credential-stealer shim**: The `~/.local/bin/sudo` shim (SHA256
  fd485233…) documented as a campaign IOC was undetected. **Added ATOMIC-004**
  to detect this PATH-shadowing credential theft mechanism.

### Changed

- ENV-003 regex patterns expanded to cover fish shell config and additional
  zsh/profile.d paths targeted by the Russian-spam wave. Recommendation text
  now includes compromise guidance.

## [2.0.0] - 2026-06-17

Major release: optional, opt-in threat-intelligence lookups (VirusTotal +
URLhaus), an active verdict cache, broader AUR-helper coverage (cache discovery
+ shell wrappers + a Nushell integration), and a global `--no-color` flag. The
default scan is unchanged — fully offline and static; threat intelligence stays
off until you enable it and supply your own keys.

### Added — opt-in threat intelligence

- **VirusTotal & URLhaus lookups, wired in for real.** The previously inert
  provider stubs are now working: with `enable_threat_intel` set and a key
  supplied (config or `VT_API_KEY`/`VIRUSTOTAL_API_KEY`/`URLHAUS_AUTH_KEY`), a new
  networked analyzer checks each declared `sha256sums` against VirusTotal and each
  `source=` URL against abuse.ch/URLhaus, emitting `TI-VT-001` / `TI-URLHAUS-001`
  on a malicious verdict. **Off by default** — a default scan stays fully
  offline/static. Only data already public in the PKGBUILD (hashes, source URLs)
  is ever transmitted; every lookup fails open so a provider outage never blocks a
  scan. All third-party network code is isolated in a single auditable file
  (`threat_intel/remote.rs`). URLhaus requires the now-mandatory abuse.ch
  `Auth-Key`.

  The VirusTotal-by-hash approach is credited to **@SuitablyMysterious**, whose
  `vt_lookup` in [PR #9](https://github.com/KiefStudioMA/ks-aur-scanner/pull/9)
  was the reference implementation.

- **Verdict caching is now active.** The hardened, MAC-authenticated `DiskCache`
  (owner-only dir, per-user keyed integrity) — previously built but unwired — now
  caches threat-intel verdicts, so repeat lookups respect VirusTotal's 4-req/min
  public quota. Gated by `CacheConfig`; lookups are also capped per scan.

### Added — broader AUR helper coverage

- **`system` audit and the pacman hook now cover every maintained AUR helper.**
  Cache discovery spans yay, paru, pikaur, aura, pakku, trizen, aurutils, rua, and
  pat-aur — at each helper's real PKGBUILD location (e.g. pikaur's
  `~/.local/share/pikaur/aur_repos`, rua's `~/.config/rua/pkg`, trizen's
  `~/.cache/trizen/sources`), with XDG `*_HOME` overrides honored.
- **Shell integration wraps more helpers** ([#6](https://github.com/KiefStudioMA/ks-aur-scanner/issues/6); diagnosis from [@nikoraasu](https://github.com/nikoraasu) in [#12](https://github.com/KiefStudioMA/ks-aur-scanner/issues/12)).
  `pikaur`, `trizen`, and `pakku` join `paru`/`yay` as pre-build gates (they share
  pacman's `-S`/`-Syu` grammar); helpers with a different model (`aura -A`, and the
  subcommand tools aurutils/rua/pat-aur) are covered by the pacman hook instead.
- **Nushell integration** (`install/integration.nu`, [#5](https://github.com/KiefStudioMA/ks-aur-scanner/issues/5)) — routes
  helper installs through the `aur-scan-wrap` gate; honors `AUR_SCAN_ENABLED=0` and
  provides `<helper>-unsafe` bypasses. Verified on nushell 0.113.
- **pacman hook** now sets `NeedsTargets`, so the transaction's package names reach
  the hook (it reads targets from stdin to locate each PKGBUILD).

### Changed

- Added a global `--no-color` flag; colored output also honors the `NO_COLOR`
  environment variable and auto-disables when not writing to a terminal.

## [1.1.0] - 2026-06-15

Stable promotion of the 1.1.0 release-candidate line, plus a second hardening
wave that closes the residual evasion classes surfaced by an adversarial
self-audit. **Stable.**

### Detection — evasion classes closed

- **Variable-indirection (taint pass).** A fetch/exec hidden behind a shell
  variable (`dl=curl; $dl …`, a `$(printf …)`-assembled command name) is now
  resolved and matched in addition to the raw and de-obfuscated forms — it used to
  evade every rule. Resolution only ever adds a finding, never suppresses one.
- **Case-insensitive analyzers.** The structural analyzers (privilege, remote-exec,
  deep, source) match command/shell/interpreter tokens case-insensitively, so a
  cased-up payload no longer slips a finding. Canonical-casing tokens (env-var
  NAMEs, the `R` interpreter, base64/hex alphabets) stay case-sensitive to avoid
  false positives.
- **Host-aware URL/IOC matching.** Domain and source-host checks parse the real URL
  authority instead of a naive substring, closing a `github.com\@evil.tld` /
  defanged-host evasion and a path-segment-as-host false positive.
- **Supply-chain & packaging-metadata analyzer.** New structural checks over
  `provides`/`replaces`/`epoch`/`backup`/`install`/`validpgpkeys`/checksums
  (dependency confusion, core-package displacement, signature theatre, sensitive
  `backup=`, malformed hashes).
- The printed-message filter is quote-aware: a `;` inside a quoted `echo` no longer
  trips `HIDDEN-001`.

### Hardening

- **Cache verdicts are authenticated** with a per-user keyed MAC — a local writer
  can no longer flip a malicious verdict to benign; a MAC failure is a miss, not
  trusted data.
- The `makepkg` build environment is allowlisted (a poisoned `PATH`/`LD_*`/`GIT_*`
  cannot redirect trusted helpers); `--force` can never override an *unscannable*
  package; a `--local` scan only attributes a cached verdict to a node whose name
  provably matches.
- A community rule that omits `file_types` now defaults to the scanned types
  instead of loading inert.

### Quality

- A **self-adversarial evasion fuzzer** runs as a release gate: every malicious
  fixture is mutated through a library of semantics-preserving evasion transforms
  and the gate must still block each variant — a slip fails the build.

### Credits

The install-hook package-manager detection (`ATOMIC-002`) and the de-obfuscation
pass this release hardens were prompted by community threat reports:
[@LunarEclipse363](https://github.com/LunarEclipse363)
([#2](https://github.com/KiefStudioMA/ks-aur-scanner/issues/2) — the
orphaned-package takeover that pulled the `atomic-lockfile` infostealer through an
install hook) and [@zebulon2](https://github.com/zebulon2)
([#10](https://github.com/KiefStudioMA/ks-aur-scanner/issues/10) — the obfuscated
`bun add` (`nextfile-js`) variant the de-obfuscation pass now sees through).

## [1.1.0-rc3] - 2026-06-15

Security-hardening release: an adversarial pre-ship review of the rc2 code closed
six real defects across the gate, parser, and detection layers, plus an
exhaustive expansion of shell/interpreter download-exec coverage. **Release
candidate.**

### Gate — fail closed
- The AUR-membership classifier no longer treats a network/lookup error as
  "not an AUR package" (which could let an install proceed unscanned); an
  indeterminate result now fails closed and is scanned. The `install` consent
  prompt requires a TTY — a piped `y` no longer counts as consent.

### Parser — no silent evasion, no panic
- Closed a quote-state desync between the array terminator and the inline-comment
  stripper that could silently drop a crafted `source=()`/`sha256sums=()`
  continuation line, hiding a source from every analyzer. An unterminated array is
  now flushed to the analyzers (and warned), never dropped.
- Fixed a panic on a CRLF + multibyte `.install` (byte offset could land
  mid-codepoint).

### Detection
- The privilege analyzer now shares the informational-line filter, so a printed
  `sudo`/`setcap`/`sudoers` message or heredoc no longer raises a Critical finding.
- The printed-message filter is now **quote-aware**: a `;`/`|`/`&`/`>` *inside* a
  quoted `echo`/`msg` string is literal text, so a benign note like
  `echo "config lives in ~/.config; ..."` no longer trips `HIDDEN-001`. An
  unquoted chain (`echo x; touch ~/.evilrc`) and in-string command substitution
  (`"$(curl …)"`) are still scanned.
- De-obfuscation now decodes 2-char quote-splitting and backslash escapes, catches
  `dash` and other shells the old alternation missed, and runs in the deep /
  remote-exec / IOC analyzers too.
- **Exhaustive download-exec sink coverage** — every common shell and interpreter
  reachable via `curl | …`, `<(curl)`, `-c/-e/-r "$(curl)"`, here-strings, path
  prefixes (`/bin/sh`), launchers (`busybox`/`env`/…), and double-launchers
  (24 shells + 20+ interpreters). `npx`/`bunx` lifecycle runners (`ATOMIC-002`).
  New `EXEC-006` (`sqlite3 .shell/.system/.import`) and `EXEC-007`
  (`make -f -` / `make -f /dev/stdin`).
- `HIDDEN-002`/`INSTALL-002` now require an execution context (no longer fire on
  `TMPDIR=/tmp/…`, `mktemp -d /tmp/…`, `./configure`).

### Pacman hook
- The privilege-drop decision/guard logic is now test-covered: it refuses a uid-0
  *or* gid-0 drop target, refuses a symlinked/non-regular PKGBUILD, and fails
  closed on a scan error or a critical finding.

## [1.1.0-rc2] - 2026-06-14

Proactive detection expansion, driven by a live obfuscated AUR campaign and an
adversarial gap analysis of the catalog. **Release candidate.**

### Anti-evasion (the multiplier)

- **De-obfuscation pass.** A new wave hid a `bun add <js-payload>` in a
  `post_install` hook using ANSI-C quoting (`$'\x63'`) and adjacent-quote
  word-splitting (`"b"'u''n'`), which evaded the targeted rules — rc1 caught it
  only as a generic high "hex payload." The scanner now **decodes** ANSI-C
  escapes and **collapses** quote-splitting, and runs *every* rule against the
  decoded text. The whole catalog now resists this evasion at once: that sample
  is correctly flagged **critical** (`ATOMIC-002`, package-manager-in-install-hook).
- `OBF-006` flags the quote-splitting technique itself; `OBF-007/008/011` add
  printf-assembly, base32/16 decode, and interpreter here-strings.

### Detection — +28 rules across six threat classes (catalog 72 → 106)

- **Reverse/bind shells:** `SHELL-005..011` — perl, php, ruby/lua/awk, node,
  openssl `s_client`, `mkfifo` backpipe, busybox-nc/telnet/ncat-ssl.
- **Exfiltration:** `EXFIL-004` (DNS), `EXFIL-006/007` (curl/wget upload),
  `EXFIL-008` (Slack/Teams webhooks), `EXFIL-009` (file-drop/tunnel hosts),
  `CRED-004/005/008` (cloud/CI creds, keyrings/wallets, env dump).
- **Auth/system tampering:** `PRIV-007/008` (privileged account, password),
  `TAMPER-001/002/005/011/013/017` (auth-db write, doas/NOPASSWD, PAM, pacman
  `SigLevel=Never`, disabling security controls, CA trust anchor).
- **Supply-chain trust:** `TRUST-001/002` (pacman-key / gpg import),
  `DEP-003` (index/registry override), `SRC-009` (obfuscated IP in URL).
- **RCE:** `EXEC-002` (`sh -c "$(curl)"`), `EXEC-005` (detached `setsid`/`nohup`).

### Other

- `aur-scan install` now tidies its own build directory after a successful
  install (`--keep-build` to retain).
- Packaging: `options=('!debug' '!strip')` — the release binaries are already
  stripped by cargo, so makepkg's split-debug + re-strip passes were redundant
  (and produced an empty `-debug` package + `gdb-add-index`/libfakeroot noise).
- The fail-closed wrapper and the privilege-dropping pacman hook gained unit
  tests for their deny/refuse/validation paths.

## [1.1.0-rc1] - 2026-06-14

Security-hardening release resolving a full security & quality audit of the
scanner. **Release candidate** — see "Behavior changes" below before upgrading
automation, and the validation checklist in the PR before promoting to stable.

### ⚠️ Behavior changes (read before upgrading)

- **The scanner now fails *closed*.** The `paru`/`yay` wrapper and the pacman
  hook previously continued past a fetch/scan error, a timeout, or a
  non-interactive prompt; they now **deny** in those cases. If you drive
  `paru`/`yay` from a script, cron, or CI (no TTY), an install that cannot be
  fully analyzed will be refused rather than silently proceeding. This is
  intentional — a security gate that fails open is not a gate.
- **`scan --format json` / `--format sarif` now emit only the machine document
  on stdout.** The human-readable summary moved to **stderr**, so
  `aur-scan scan --format json | jq` works. If you were scraping the summary
  text out of stdout, read stderr instead (or use the JSON fields).

### Security

- **Input validation chokepoint** for package names/bases: illegal identifiers
  are rejected before they can become URL path segments or filesystem paths,
  closing a path-traversal vector (`package_base` → `remove_dir_all`) and
  request-injection into the AUR RPC.
- **Network hardening:** redirects refused, HTTPS-only enforced, response bodies
  size-capped (streaming), and all RPC URLs percent-encoded.
- **Pacman hook drops root** (supplementary groups → gid → uid, verified
  irreversible) before reading user cache files, validates names, and refuses
  symlinked PKGBUILDs.
- **Detection-evasion fixes:** backslash-newline line-continuation splicing;
  quote- and comment-aware brace scanning (no more `echo "}"` / `# }`
  truncation); broadened reverse-shell (`/dev/(tcp|udp)/<host>`) and bare
  crypto-address detection; checksum SKIP-laundering across all hash arrays.
- Dependency advisory **RUSTSEC-2026-0007** resolved (`bytes` → 1.11.1).

### Added

- `SRC-007`: warns when a VCS source is not pinned to a commit (Low — a
  reproducibility nudge, since branch-tracking is normal for `-git` packages).
- `Severity::is_at_least()` gate helper with an order-pinning test.
- CLI integration test suite that runs the real binary against the PKGBUILD
  fixtures (JSON/SARIF validity, detection matrix, catalog coverage, exit codes).
- CI (format, clippy-as-error, full tests, release build) and `cargo-deny`
  supply-chain gating, plus a weekly advisory scan.
- The rolling `-git` package now verifies the signed HEAD commit at build time.

### Fixed

- **False positive:** a printed `note "...~/.config/..."` message in an install
  script no longer trips `HIDDEN-001` (it mentions a path; it does not write
  one) — observed on `google-chrome` and `visual-studio-code-bin`.
- `scan` machine-format output no longer corrupted by the summary footer.
- Parser: `source+=(...)` appends are no longer dropped; inline comments are
  handled quote-aware (a `#commit=` fragment in a quoted value is preserved);
  single-line function bodies are captured.
- Cache writes are atomic (`0600`) in an owner-only (`0700`) directory, entries
  are key-bound, and a corrupt entry is a miss rather than trusted data.
- Provenance store distinguishes an absent baseline from a corrupt one (the
  latter is preserved as `.corrupt` and warned, not silently reset).
- Removed a panicking `AurClient::default()` and a response `unwrap`.

### Notes

- The `--locked` updates to the tagged-package PKGBUILDs live in their own AUR
  repositories and are released separately.

## [1.0.3] - 2026-06-13

See the project history prior to the introduction of this changelog.

[2.5.0]: https://github.com/leckminartor/ks-aur-scanner/releases/tag/v2.5.0
[2.4.1]: https://github.com/leckminartor/ks-aur-scanner/releases/tag/v2.4.1
[2.4.0]: https://github.com/leckminartor/ks-aur-scanner/releases/tag/v2.4.0
[2.3.0]: https://github.com/leckminartor/ks-aur-scanner/releases/tag/v2.3.0
[2.2.0]: https://github.com/leckminartor/ks-aur-scanner/releases/tag/v2.2.0
[2.1.0]: https://github.com/leckminartor/ks-aur-scanner/releases/tag/v2.1.0
[2.0.0]: https://github.com/leckminartor/ks-aur-scanner/releases/tag/v2.0.0
[1.1.0]: https://github.com/leckminartor/ks-aur-scanner/releases/tag/v1.1.0
[1.1.0-rc3]: https://github.com/leckminartor/ks-aur-scanner/releases/tag/v1.1.0-rc3
[1.1.0-rc2]: https://github.com/leckminartor/ks-aur-scanner/releases/tag/v1.1.0-rc2
[1.1.0-rc1]: https://github.com/leckminartor/ks-aur-scanner/releases/tag/v1.1.0-rc1
[1.0.3]: https://github.com/leckminartor/ks-aur-scanner/releases/tag/v1.0.3
