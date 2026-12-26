# rust-in-peace — Coordinated Disclosures

[rust-in-peace](README.md) is an AI-assisted vulnerability-research pipeline for Rust codebases,
forked from Anthropic's [defending-code-reference-harness](https://github.com/anthropics/defending-code-reference-harness).
This page tracks every vulnerability reported to a third-party project as a result of that research,
its current status, and — once a report has moved to a public issue, a merged fix, or a vendor-published
advisory — a short summary of the finding.

Reporter of record: Sergey Gordeychik ([@scadastrangelove](https://github.com/scadastrangelove)).

## Disclosure policy

- **Private channel first, when one exists.** If a project supports GitHub's private vulnerability
  reporting or publishes a security contact, we use it. Otherwise we default to a public issue (plus a
  pull request, where a fix is ready) — most Rust crates have no dedicated security channel, and a
  public issue gets a faster, better-tracked response than a cold email.
- **No exploit details before a fix ships.** Advisories sent through a private channel are listed here
  by ID and status only, until the vendor publishes the advisory themselves. We do not describe the
  vulnerability class, mechanism, or proof-of-concept for anything still unfixed and unpublished.
- **Cadence.** A private report gets a follow-up at ~14 days if silent, and moves toward public
  disclosure at ~90 days if the vendor remains unresponsive — standard coordinated-disclosure timing.
- **Standing re-checks.** Closures we don't agree with are re-verified against current source on a
  delay rather than contested in the moment; if a vendor fixes something independently later, this page
  is updated to reflect that, without asking for credit.

## Summary

**This page tracks several distinct disclosure campaigns, run by different pipelines and counted separately — read the counts per campaign, not as one running total:**

1. **Rust open-source crates** — 85 findings across 28 projects. The status breakdown (Resolved / Open / Closed / Private) in the table below *is* this campaign.
2. **Linux kernel** — 16 findings across 3 subsystems, a separate email disclosure (2026-08-17), tracked by subsystem and count only.
   &nbsp;&nbsp;↳ Campaigns **1 + 2** are the mechanically-reconciled **101** total in the table below.
3. **October 2026 wave** — a *separate pipeline* (reproof + the rust-in-peace ai-agent profile): an **AI coding-agent** sub-campaign (ZCode, Pi, goose, OmniRoute, kimi-code), plus a **TR-069 stack** sweep across all three layers — **CWMP CPE-agents & embedded-SOAP** (EasyCwmp, icwmp, CcspTr069Pa, gSOAP), **ACS servers** (GenieACS, FreeACS), and **CPE device firmware** (ZTE F670L, Huawei HG8145V5). See the [TR-069 disclosure update](#tr-069-disclosure-update) for published findings and the pending tables for reports under coordination. This wave is counted separately from the 101 above.

_As of 2026-08-18 — **full ground-up recount**, done after a user question surfaced real drift between
this file and the internal `DISCLOSURES.csv`/`.json` tracker. RustDesk (9 findings) and BoxLite (3
findings) had never been added to the internal CSV/JSON at all; the Linux kernel binder (6) and nova (6)
subsystems were also completely absent there (only IP-TFS's 4 existed, and those were stale-marked
`draft`/`not sent` despite being emailed 2026-08-17); 3 ttf-parser findings from the 2026-08-05 batch
were missing too. All backfilled/corrected; see the 2026-08-18 log entry for the full list of fixes and
methodology. Counts below are now mechanically derived from the reconciled CSV, not hand-maintained._

| | |
|---|---:|
| Reports filed — Rust open-source crates (across 28 projects) | 85 |
| Resolved (fixed / merged) | 45 |
| Open — awaiting vendor action (public issue/PR) | 20 |
| Closed — disputed, not a vulnerability, or declined | 11 |
| Private, still awaiting vendor action (not yet resolved or rejected) | 9 |
| — of which vendor has acknowledged and is actively fixing | 3 (RustDesk's remaining 3 of 9 — six are now fixed in `master` and counted above, incl. #4 Linux-clipboard via merged PR #16329 (2026-09-26); #5/#7/#8 confirmed and pending) |
| — of which still awaiting a first vendor response | 6 (4 ciborium, 2 BoxLite — the 3rd BoxLite finding, egress, is now published GHSA-c7v3 and counted under Resolved) |
| Linux kernel findings (separate email disclosure, 2026-08-17) | 16 across 3 subsystems (Android Binder IPC 6, net/xfrm IP-TFS 4, nova-core GPU 6) |
| **Total — Rust-crate + Linux-kernel campaigns** (campaigns 1 + 2; the October-2026 wave is tracked separately below, status-only) | **101** (85 Rust crates + 16 Linux kernel) |

_Note: the Pending disclosures table below counts by **advisory/row** (BoxLite has 3 distinct findings
but only 2 GHSA filings — two of the three share one bundled advisory — so it shows 2 rows there;
RustDesk's 8 still-private findings share one coordinated email and appear as 1 summary row) — its own
row-count is 10, not 15. The summary above counts by **distinct finding** instead, matching how
Resolved/Open/Closed are counted elsewhere on this page. Both are correct; they're answering different
questions ("how many advisories are open" vs "how many distinct bugs are still private"). Also excluded
from the 85: `rustls-fix-pr` and `fdeflate`'s withdrawn PR#84 (both are supporting-artifact rows for an
already-counted finding, not separate bugs), and the `http2` fork's courtesy notification (same
technical finding as h2 GHSA-8r6j, sent to a second maintainer — tracked, but not a second distinct bug)._

_The Rust-crate row and its status breakdown (Resolved / Open / Closed / Private) cover the open-source-crate campaign across 28 projects. The Linux kernel findings are a separate email disclosure, tracked by subsystem and count only (see Pending disclosures). The two sum to the 101 total._

_**October 2026 wave (separate pipeline — reproof + the rust-in-peace ai-agent profile).** Coordinated disclosures went out in October 2026 across an **AI coding-agent campaign** (ZCode, Pi, goose, OmniRoute, kimi-code/Moonshot) and a **TR-069 stack** campaign spanning three layers — **CWMP CPE-agents & embedded-SOAP** (EasyCwmp, icwmp, CcspTr069Pa, gSOAP), **ACS servers** (GenieACS, FreeACS), and **broadband-CPE device firmware** (ZTE ZXHN F670L, Huawei EchoLife HG8145V5/EG8145V5 — vendor PSIRTs). The [TR-069 disclosure update](#tr-069-disclosure-update) lists published reports. The pending tables track ongoing coordination. This wave is counted separately from the Rust-crate campaign._

## TR-069 disclosure update

**EasyCwmp 1.8.6.** We reported the findings to Piva Software on 8 October.
We published the advisory on 22 November 2026 and added the technical details on
**26 December 2026**. At first publication we had received no vendor reply.
No fixed version is available: on 26 December the latest
upstream commit was still the one we reviewed. An independent reporter described
the command execution issue in
[upstream issue #56](https://github.com/pivasoftware/easycwmp/issues/56) on 14 November.
[EasyCwmp advisory](https://github.com/scadastrangelove/TRON-069/blob/main/EASY-CWMP-ADVISORY.md).

**icwmp (IOPSYS).** On 15 October, IOPSYS confirmed fixes for all six reported
vulnerabilities on its `devel` branch. The 22 November update links the seven
fix commits so operators can check their downstream firmware. On 25 December the
public `release-7.6` and `release-7.6.3` branches still lacked these fixes.
[icwmp bulletin and backport guidance](https://github.com/scadastrangelove/TRON-069/blob/main/PUBLIC-DISCLOSURES.md#icwmp-20261122) ·
[release branch check](https://github.com/scadastrangelove/TRON-069/blob/main/PUBLIC-DISCLOSURES.md#icwmp-releases-20261226).

**gSOAP (Genivia).** We found vulnerabilities in the old 2.7 line and in version
2.8. Genivia calls them critical and says that 2.8.148
[fixes all of them](https://www.genivia.com/advisory.html). Update to 2.8.149, or
at least to 2.8.148, and rebuild the product. We have not tested the fixed builds
ourselves. We plan to publish the technical details and CVE identifiers on
**8 February 2027**. Many thanks to Robert van Engelen of Genivia for the quick
fixes. [gSOAP notice and guidance for 2.7](https://github.com/scadastrangelove/TRON-069/blob/main/PUBLIC-DISCLOSURES.md#gsoap-20261226).

**GenieACS.** We published six advisories on 20 October 2026, following CERT/CC's
recommendation: one critical, four high and one medium. Fixes for several of the
reported issues landed on `master` in October and November. On 26 December the
latest stable release was still v1.2.16 from 29 March, which does not contain
them. The `/ping` fix has been in stable releases since 1.2.15.
[Advisories, upstream status and operator guidance](https://github.com/scadastrangelove/TRON-069/blob/main/PUBLIC-DISCLOSURES.md#genieacs-20261020).

**FreeACS.** Eight findings have been public since 12 October 2026. The project is
archived, so no upstream fix is expected, but its pages are still reachable from
the internet: on 25 December Shodan showed six matches for the FreeACS title.
That is a count of search matches, not of vulnerable servers.
[FreeACS index](https://github.com/scadastrangelove/freeacs/issues/9).

**ZTE ZXHN F670L (partial disclosure).** Four findings from our review of stock
firmware **V1.1.20P3N4D** are public. The numbers follow our report to ZTE PSIRT.

| Finding | Public scope |
| --- | --- |
| #1 | Factory-mode access to a privileged shell, reproduced in isolated emulation |
| #3 | Storage of embedded secrets in the firmware |
| #7 | Static TLS key material in the firmware |
| #8 | An embedded key used to protect configuration backups |

We reported these findings on **12 October 2026** and received a technical
response from ZTE PSIRT on **14 October**. On **27 October**, varun935 published
an independent teardown covering the same four areas on **V9.0.10P1N12A**.
The remaining findings are under coordination. The August CVE records list
F689 and F680V9 builds. Their applicability to F670L remains unconfirmed.
[ZTE disclosure scope and sources](https://github.com/scadastrangelove/TRON-069/blob/main/PUBLIC-DISCLOSURES.md#zte-f670l-public-scope).

## Public disclosures

Findings sent as (or since converted to) a public issue, pull request, or vendor-published advisory.
"Summary" reflects only what's already visible at the linked report — nothing here goes beyond that.

| Target | Reported | Report | Severity | Status | Summary |
|---|---|---|---|---|---|
| wirefilter (cloudflare) | 2026-08-21 | [#194](https://github.com/cloudflare/wirefilter/issues/194) | High | Closed — vendor confirmed accurate, no fix planned (2026-08-21; component using this FFI layer being retired; classified defense-in-depth, requires a trusted caller to pass a null pointer) | Two of five FFI value-ingestion setters have no null-pointer check at all — confirmed real SIGSEGV (not a panic) from a compiled-C caller, both debug and release |
| wirefilter (cloudflare) | 2026-08-21 | [#195](https://github.com/cloudflare/wirefilter/issues/195) | Medium | Closed — vendor confirmed accurate, no fix planned (2026-08-21; component being retired; classified defense-in-depth) | `CompoundType`'s internal 32-layer nesting cap panics instead of rejecting, reachable from both JSON deserialization and the FFI type-builder; confirmed crossing the real C ABI (SIGABRT) |
| wirefilter (cloudflare) | 2026-08-21 | [#196](https://github.com/cloudflare/wirefilter/issues/196) | Medium | Closed — vendor confirmed accurate, no fix planned (2026-08-21; component being retired; classified defense-in-depth, requires a trusted caller to pass an invalid enum value) | `wirefilter_create_primitive_type` receives a `#[repr(u8)]` enum directly by value across the C ABI with no validation (real language-level UB); confirmed via a real C caller in both profiles, resolves to a controlled panic on this specific target |
| wirefilter (cloudflare) | 2026-08-21 | [#191](https://github.com/cloudflare/wirefilter/issues/191) | Low-Medium | Open | A function's declared parameter type isn't enforced against the value it actually receives (parenthesized-field/`IsTrue` coercion delivers an `Array` where a `Map(Bool)` was declared) |
| wirefilter (cloudflare) | 2026-08-21 | [#192](https://github.com/cloudflare/wirefilter/issues/192) | Low | Open | Regex-literal lexer's character-class tracking can silently fold later filter text into one pattern with no parse error |
| wirefilter (cloudflare) | 2026-08-21 | [#193](https://github.com/cloudflare/wirefilter/issues/193) | Low | Resolved — the FFI layer was removed upstream ([`9d65a0f`](https://github.com/cloudflare/wirefilter/commit/9d65a0f), 2026-12-09) | `wirefilter_get_last_error()` returns a borrowed pointer with no documented lifetime, inconsistent with the rest of the FFI's owned-string convention |
| wirefilter (cloudflare) | 2026-08-21 | [#190](https://github.com/cloudflare/wirefilter/issues/190) | Low | Open | `AlwaysListMatcher::match_value` always returns `false`, contradicting its own doc comment ("List that always matches") |
| harfrust | 2026-08-06 | [#410](https://github.com/harfbuzz/harfrust/issues/410) | Medium | Resolved (2026-08-09, via merged [PR #411](https://github.com/harfbuzz/harfrust/pull/411), a maintainer/contributor fix by @youdie006) | GPOS cursive `attach_chain` i16 truncation → out-of-bounds slice index panic (process abort from a crafted font) |
| Codex (openai/codex) | 2026-08-05 | [#37077](https://github.com/openai/codex/issues/37077) | Medium | Open — candidate patch posted 2026-08-07 (`openai/codex` restricts PR creation to collaborators; fix + regression test posted inline plus a cherry-pickable fork branch); no maintainer response yet | MCP OAuth login opens the server-supplied `authorization_endpoint` via `webbrowser::open` with no URL-scheme allowlist — a malicious/MITM MCP server can drive an arbitrary OS URL-handler |
| Codex (openai/codex) | 2026-08-05 | [#37078](https://github.com/openai/codex/issues/37078) | Low-Medium | Open | Command auto-approval "known-safe" list keys on the executable basename, so `./cat` (an attacker-controlled file) is auto-approved without a prompt under `UnlessTrusted` |
| Codex (openai/codex) | 2026-08-05 | [#37079](https://github.com/openai/codex/issues/37079) | Low | Open — candidate patch posted 2026-08-07 (same PR-access restriction; fix + regression test posted inline plus a cherry-pickable fork branch); no maintainer response yet | execpolicy `forbidden`/deny rules bypassable by spelling argv[0] as an unregistered path (`/tmp/git` vs `git`) |
| Codex (openai/codex) | 2026-08-05 | [#37080](https://github.com/openai/codex/issues/37080) | Medium | Open — candidate patch posted 2026-08-07 (same PR-access restriction; fix + regression test posted inline plus a cherry-pickable fork branch); no maintainer response yet | MCP client does not cap the HTTP/SSE response body on the default (Legacy) request — malicious MCP server memory-exhaustion DoS |
| Codex (openai/codex) | 2026-08-05 | [#37081](https://github.com/openai/codex/issues/37081) | Medium | Open | workspace-write `.git` carveout not applied to nested repositories — a sandboxed agent can plant a git hook that runs unsandboxed later (e2e on macOS Seatbelt) |
| Codex (openai/codex) | 2026-08-05 | [#37082](https://github.com/openai/codex/issues/37082) | Low | Open | Windows: a not-yet-existing protected dir (`.codex`/`.git`/`.agents`) gets no deny rule, so a sandboxed agent can create and poison it |
| ttf-parser | 2026-08-05 | [#232](https://github.com/harfbuzz/ttf-parser/issues/232) / [PR #234](https://github.com/harfbuzz/ttf-parser/pull/234) | Medium | Resolved (PR #234 merged 2026-08-05) | c-api `ttfp_get_glyph_name` aborts/UB on a CFF glyph name ≥256 bytes |
| ttf-parser | 2026-08-05 | [PR #235](https://github.com/harfbuzz/ttf-parser/pull/235) (Fixes [#192](https://github.com/harfbuzz/ttf-parser/issues/192)) | Medium | Resolved (PR #235 merged 2026-08-05) | Self-referential GSUB/GPOS extension lookup → stack-overflow DoS; PR fixes the open fuzzer report #192 (credits @llooFlashooll) |
| ttf-parser | 2026-08-05 | [#233](https://github.com/harfbuzz/ttf-parser/issues/233) / [PR #236](https://github.com/harfbuzz/ttf-parser/pull/236) | Medium | Resolved (PR #236 merged 2026-08-05) | CFF/CFF2 interpreter caps recursion depth but not total subroutine invocations (work amplification) |
| fontations (skrifa) | 2026-08-05 | [#2010](https://github.com/googlefonts/fontations/issues/2010) / [PR #2012](https://github.com/googlefonts/fontations/pull/2012) | Medium | Resolved (2026-08-05, merged by `dfrg`) | skrifa panics drawing a VARC glyph with a null `MultiItemVariationStore` offset (upstream-only; OTS strips VARC on the web path) |
| fontations (skrifa) | 2026-08-05 | [#2013](https://github.com/googlefonts/fontations/issues/2013) / [PR #2014](https://github.com/googlefonts/fontations/pull/2014) | Medium | Resolved (2026-08-05, merged by `dfrg`) | Unbounded recursion in skrifa VARC `eval_condition` → stack overflow (upstream-only; same class as their #1993) |
| RustDesk | 2026-08-05 | vendor fix [PR #15693](https://github.com/rustdesk/rustdesk/pull/15693) | High | Resolved — refound: vendor fix merged 2026-08-04, one day before our report (concurrent/independent, not our prompt); not yet in a published release (latest is 1.4.9) | macOS clipboard paste accepted malformed peer-controlled file descriptors and followed destination symlinks; the fix validates clipboard file metadata before creating files. Finding #2 of the 9-finding RustDesk email |
| RustDesk | 2026-08-05 | vendor fix [hbb_common #614](https://github.com/rustdesk/hbb_common/pull/614) + [#16326](https://github.com/rustdesk/rustdesk/pull/16326) | High | Resolved — fixed in `master` 2026-09-23, not yet released | Transport encryption used one shared secretbox key in both directions with both nonce counters starting at zero — a two-time pad a relay/on-path observer can exploit to recover plaintext without the key. Fix: a versioned key-exchange derives a per-direction subkey (keyed BLAKE2b over the handshake transcript). Finding #1 |
| RustDesk | 2026-08-05 | vendor fix [PR #16339](https://github.com/rustdesk/rustdesk/pull/16339) | Medium | Resolved — fixed in `master` 2026-09-24, not yet released | An unauthenticated online-status response could drive an out-of-bounds read and panic the client; the fix validates the response data length. Finding #3 |
| RustDesk | 2026-08-05 | vendor fix [PR #16329](https://github.com/rustdesk/rustdesk/pull/16329) | Medium | Resolved — fixed in `master` 2026-09-26, not yet released | A Linux clipboard file-contents request with a negative size (`-1` → `u64::MAX`) passed a wrapping bounds check and reached an unbounded allocation that aborted the whole host process; the fix caps per-range reads at 16 MiB and refuses oversized/negative requests. Finding #4 |
| RustDesk | 2026-08-05 | vendor fix [PR #16333](https://github.com/rustdesk/rustdesk/pull/16333) | Low | Resolved — fixed in `master` 2026-09-24, not yet released | Incoming clipboard-file (CLIPRDR) messages bypassed the clipboard/file-transfer permission toggle; the fix checks the file-transfer permission on incoming files (unix). Finding #6 |
| RustDesk | 2026-08-05 | vendor fix [PR #16213](https://github.com/rustdesk/rustdesk/pull/16213) | Low | Resolved — fixed in `master` 2026-09-18, not yet released | A crafted cursor frame panicked the Sciter-build cursor handler; the fix corrects native cursor sizing and validates received cursor images. Finding #9. The other three findings (#5/#7/#8) remain private until fixed |
| Chromium / Skia (first-party `rust/exif`) | 2026-08-02 | [issue 541725390](https://issues.chromium.org/issues/541725390) | Low | Resolved — root cause fixed upstream in Skia (2026-08-17, `[rust exif] Avoid repeated ExifIFD traversal`), auto-rolled into Chromium 2026-08-18 | EXIF IFD parser re-parses a repeated sub-IFD pointer with no idempotence guard on one tag arm — quadratic work-amplification DoS |
| Deno | 2026-07-26 | [PR #36327](https://github.com/denoland/deno/pull/36327) | High | Resolved (2026-07-26) | WebSocket-over-HTTP/2 fallback path left HTTP/2 server push enabled, reachable to a process-crashing assertion in the `h2` crate |
| h2 | 2026-07-26 | [PR #925](https://github.com/hyperium/h2/pull/925) | Low | Resolved (2026-07-28, merged by `seanmonstar` himself) | HTTP/2 trailer emission doesn't filter connection-specific header fields the same code rejects on receive (RFC 9113 §8.2.2) |
| h2 | 2026-07-26 | [PR #936](https://github.com/hyperium/h2/pull/936) | Medium | Resolved (2026-08-17, merged by `seanmonstar` himself; released in **h2 0.4.16**) | HTTP/2 client accepting server push (the library's own default) could have its connection task panicked by a malicious server via `PUSH_PROMISE` followed by repeated 1xx informational responses on the same reserved stream — double-counted-stream assertion failure |
| h2 | 2026-07-26 | [GHSA-q83h-524g-xf6h](https://github.com/hyperium/hyper/security/advisories/GHSA-q83h-524g-xf6h) | Low | **Resolved — published as a public advisory** (2026-08-17), CWE-400; fixed in **h2 0.4.16** | `h2` accepted and queued empty `DATA` frames without limit — if a stream isn't actively drained, this allows unbounded memory growth or a panic on length overflow |
| actix-web | 2026-07-23 | #4161 (removed by repository, 410 Gone) | Low | Closed — issue deleted; report was hardening-only, not a demonstrated smuggling exploit | Chunked-transfer-encoding parser accepts non-conformant chunk-size terminators |
| ntex | 2026-07-23 | [#944](https://github.com/ntex-rs/ntex/issues/944) | Low | Resolved (2026-07-24, via maintainer's own fix) | Same chunked-encoding leniency class as actix-web #4161, independently implemented |
| ntex | 2026-07-23 | [#945](https://github.com/ntex-rs/ntex/issues/945) | Low | Resolved (2026-07-24, via maintainer's own fix) | `GET` + `Transfer-Encoding` on HTTP/1.0 framed as bodiless |
| ntex | 2026-07-23 | [#946](https://github.com/ntex-rs/ntex/issues/946) / [PR #947](https://github.com/ntex-rs/ntex/pull/947) | Low-Medium | Resolved (2026-07-24) | Per-connection byte counter never reset per message, causing spurious request-too-large errors (regression caught before any published release was ever affected) |
| rustls | 2026-07-23 | [PR #3173](https://github.com/rustls/rustls/pull/3173) | Low | Resolved (2026-07-29, PR #3173 merged) | A `CryptoProvider` mixing QUIC-capable and -incapable TLS1.3 cipher suites can panic if the peer selects the incapable one |
| rustls | 2026-07-23 | [PR #3173](https://github.com/rustls/rustls/pull/3173) | Low | Resolved (2026-07-29, PR #3173 merged) | A QUIC client would incorrectly accept a TLS1.2 ServerHello from a trusted-but-misbehaving server |
| Chromium / Skia (vendored `image` fork) | 2026-07-22 | [issue 537617325](https://issues.chromium.org/issues/537617325) | Low | **Fixed (2026-09-07)** — root cause fixed upstream ([image-rs/image#3095](https://github.com/image-rs/image/pull/3095), 2026-08-03) and Chromium's vendored roll landed ([CL 8183991](https://chromium-review.googlesource.com/8183991), commit [685d6eac](https://chromiumdash.appspot.com/commit/685d6eac6a9cd2eea74ea50589447ad809093634), 2026-08-05) | Unbounded allocation while parsing an embedded BMP color-profile size field |
| gitoxide | 2026-07-22 | [GHSA-pmm9-4h7q-24c8](https://github.com/GitoxideLabs/gitoxide/security/advisories/GHSA-pmm9-4h7q-24c8) | Medium | **Resolved (2026-08-02) — published as a public advisory**, CVSS 5.3 | `checkout()` follows an existing terminal symlink on Windows during non-exclusive (incremental) materialization, writing outside the intended worktree |
| quinn-proto | 2026-07-23 | [GHSA-hmxj-32vh-65vr](https://github.com/quinn-rs/quinn/security/advisories/GHSA-hmxj-32vh-65vr) | Medium | **Resolved — published as a public advisory** (2026-08-17); fixed in **quinn-proto 0.11.17** | Handling an already-retired `NEW_CONNECTION_ID` frame pushes into `pending.retire_cids` with no cap or de-duplication (the sibling code path that handles new CIDs is capped) — remote, post-handshake memory-exhaustion DoS |
| BoxLite | 2026-08-06 | [GHSA-c7v3-78jq-x45m](https://github.com/boxlite-ai/boxlite/security/advisories/GHSA-c7v3-78jq-x45m) | High | **Resolved — published as a public advisory** (2026-08-26). **Independent rediscovery:** original reporter @alcls01111; reported later independently by @scadastrangelove (this project) and @arpitjain099 — all three credited. Our private GHSA-fj94-x2qq-2qmq was consolidated into this and closed. | `allow_net` egress allow-list bypass by domain-fronting — the gvproxy-bridge TCP forwarder gates on the guest-supplied SNI/`Host` but dials the guest-chosen destination IP, so an allowed hostname authorizes a connection to an arbitrary IP |
| rmp-serde | 2026-07-20 | [#381](https://github.com/3Hren/msgpack-rust/issues/381) / [PR #382](https://github.com/3Hren/msgpack-rust/pull/382) | Medium | Open | Recursion-depth guard doesn't cover all deserialization entry points |
| ttf-parser | 2026-07-20 | [#218](https://github.com/harfbuzz/ttf-parser/issues/218) / [PR #222](https://github.com/harfbuzz/ttf-parser/pull/222) | Medium | Resolved (PR #222 merged 2026-08-05) | CFF2 operand-stack underflow |
| ttf-parser | 2026-07-20 | [#219](https://github.com/harfbuzz/ttf-parser/issues/219) / [PR #223](https://github.com/harfbuzz/ttf-parser/pull/223) | Low | Resolved (PR #223 merged 2026-08-05) | Variation-axis-mapping integer overflow |
| ttf-parser | 2026-07-20 | [#220](https://github.com/harfbuzz/ttf-parser/issues/220) / [PR #224](https://github.com/harfbuzz/ttf-parser/pull/224) | High | Resolved (PR #224 merged 2026-08-05) | Composite-glyph shared-subtree parsing scales exponentially |
| ttf-parser | 2026-07-20 | [#221](https://github.com/harfbuzz/ttf-parser/issues/221) / [PR #225](https://github.com/harfbuzz/ttf-parser/pull/225) | High | Resolved (PR #225 merged 2026-08-05) | COLR paint-graph shared-subtree parsing scales exponentially |
| fdeflate | 2026-07-19 | [#83](https://github.com/image-rs/fdeflate/issues/83) | Low | Closed — severity disputed by vendor; our own reassessment concurred | Huffman-table-rebuild cost scaling on crafted input |
| gimli | 2026-07-19 | [#898](https://github.com/gimli-rs/gimli/issues/898) | Low-Medium | Open | Quadratic-time attribute parsing via zero-byte DWARF forms |
| httparse | 2026-07-19 | [#222](https://github.com/seanmonstar/httparse/issues/222) / [PR #223](https://github.com/seanmonstar/httparse/pull/223) | Low-Medium | Open | A whitespace-only header line silently truncates the entire header block, under an opt-in leniency flag |
| image | 2026-07-19 | [#3076](https://github.com/image-rs/image/issues/3076) | High | Open | AVIF decode proceeds before configured memory limits are enforced |
| image | 2026-07-19 | [#3077](https://github.com/image-rs/image/issues/3077) | High | Resolved | WebP animation decode bypassed configured memory limits |
| image | 2026-07-19 | [#3078](https://github.com/image-rs/image/issues/3078) | Medium | Resolved | Memory limits not enforced on one decode path |
| image | 2026-07-19 | [#3079](https://github.com/image-rs/image/issues/3079) | High | Resolved | GIF decode limits gap, same root cause as #3077 |
| image | 2026-07-19 | [#3080](https://github.com/image-rs/image/issues/3080) | High | Resolved | APNG decode limits gap, same root cause as #3077 |
| image | 2026-07-19 | [#3081](https://github.com/image-rs/image/issues/3081) | High | Closed — disputed; independently reconfirmed present in current source | `DynamicImage::from_decoder` allocates without consulting configured memory limits |
| image | 2026-07-19 | [#3082](https://github.com/image-rs/image/issues/3082) | High | Resolved | HDR decode limits gap, same root cause as #3077 |
| image | 2026-07-19 | [#3083](https://github.com/image-rs/image/issues/3083) | Low-Medium | Open — proposed fix declined by vendor; underlying issue not disputed | `resize_to_fill` overshoots on an extreme aspect ratio |
| image | 2026-07-19 | [#3084](https://github.com/image-rs/image/issues/3084) / [PR #3085](https://github.com/image-rs/image/pull/3085) | Medium | Resolved (2026-08-05, via maintainer's own commit `76ab596`; our PR #3085 superseded, still open) | AVIF alpha-plane data corruption |
| lopdf | 2026-07-19 | [#532](https://github.com/J-F-Liu/lopdf/issues/532) / [PR #533](https://github.com/J-F-Liu/lopdf/pull/533) | Low | Resolved (2026-07-20) | Four reachable panics decoding crafted PDFs |
| lopdf | 2026-07-19 | [#530](https://github.com/J-F-Liu/lopdf/issues/530) / [PR #531](https://github.com/J-F-Liu/lopdf/pull/531) | Low | Resolved (2026-07-20) | Unbounded recursion walking the post-load document graph |
| miniz_oxide | 2026-07-19 | [#198](https://github.com/Frommi/miniz_oxide/issues/198) / [PR #199](https://github.com/Frommi/miniz_oxide/pull/199) | Medium-High | Open | Huffman-table-rebuild cost decoupled from decompressed output size |
| miniz_oxide | 2026-07-19 | [#200](https://github.com/Frommi/miniz_oxide/issues/200) / [PR #204](https://github.com/Frommi/miniz_oxide/pull/204) | Low | Resolved (PR #204 "Fix inflate match output bound check" merged 2026-10-13; issue closed as completed) | Logic error in a bounds comparison (performance-only) |
| miniz_oxide | 2026-07-19 | [#201](https://github.com/Frommi/miniz_oxide/issues/201) | Medium | Open | Non-default feature bypasses decoder state-machine invariants |
| miniz_oxide | 2026-07-19 | [#202](https://github.com/Frommi/miniz_oxide/issues/202) | Low | Open | Documentation and integer-truncation hardening notes |
| png | 2026-07-19 | [#696](https://github.com/image-rs/image-png/issues/696) / [PR #697](https://github.com/image-rs/image-png/pull/697) | Medium-High | Open | Decompression-bomb hardening for zTXt/iTXt chunks |
| png | 2026-07-19 | [#694](https://github.com/image-rs/image-png/issues/694) | Medium | Resolved | PLTE-chunk-length panic (fixed independently before this report) |
| png | 2026-07-19 | [#692](https://github.com/image-rs/image-png/issues/692) | Medium | Closed — disputed; independently reconfirmed present in current source | `output_buffer_size()` doesn't consult configured memory limits |
| png | 2026-07-19 | [#699](https://github.com/image-rs/image-png/issues/699) / [PR #703](https://github.com/image-rs/image-png/pull/703) | Low-Medium | Resolved (2026-09-04, PR #703 merged) | APNG interlaced-frame stride miscalculation |
| png | 2026-07-19 | [#700](https://github.com/image-rs/image-png/issues/700) / [PR #702](https://github.com/image-rs/image-png/pull/702) | Low-Medium | Open | Chunk-ordering validation gap |
| png | 2026-07-19 | [#698](https://github.com/image-rs/image-png/issues/698) | Low | Closed — not a vulnerability (documented, required behavior) | Adam7 interlacing buffer-reuse report |
| png | 2026-07-19 | [#701](https://github.com/image-rs/image-png/issues/701) | Low | Closed — not a vulnerability (works as documented) | ICC-profile error handling |
| quick-xml | 2026-07-19 | [#977](https://github.com/tafia/quick-xml/issues/977) / [PR #979](https://github.com/tafia/quick-xml/pull/979) | Low-Medium | Resolved (2026-07-20) | Namespace-resolver depth counter overflow (panic and scope misresolution) |
| quick-xml | 2026-07-19 | [#978](https://github.com/tafia/quick-xml/issues/978) | Low-Medium | Resolved (2026-07-30, via maintainer's own fix; our [PR #982](https://github.com/tafia/quick-xml/pull/982) superseded) | Serde deserializer has no recursion-depth cap |
| quick-xml | 2026-07-19 | [#980](https://github.com/tafia/quick-xml/issues/980) | Low-Medium | Resolved (2026-07-30, via maintainer's own fix) | Namespace-prefix resolution scales quadratically with nesting depth |
| x509-parser | 2026-07-19 | [#251](https://github.com/rusticata/x509-parser/issues/251) / [PR #252](https://github.com/rusticata/x509-parser/pull/252) | Low | Resolved (2026-07-22) | `ASN1Time` arithmetic panics instead of returning `None` on overflow |
| object | 2026-07-18 | [#950](https://github.com/gimli-rs/object/issues/950) / [PR #951](https://github.com/gimli-rs/object/pull/951) | Low-Medium | Resolved (2026-07-26, via maintainer's own fix) | Zstd-compressed section decompression bypasses its own size cap |
| object | 2026-07-18 | [#952](https://github.com/gimli-rs/object/issues/952) / [PR #953](https://github.com/gimli-rs/object/pull/953) | Low-Medium | Closed — vendor declined the proposed fix; underlying issue not otherwise addressed | Mach-O exports-trie shared-subtree parsing scales exponentially |
| zune-jpeg | 2026-07-18 | reported via private channel | Low | Resolved upstream (fix predates this report; not yet in a published crate release) | Reachable panic decoding a crafted progressive JPEG |

## Pending disclosures (private)

Reported through a private vulnerability-disclosure channel and not yet published by the vendor. Listed
here by advisory ID and status only — no technical detail is disclosed before the vendor publishes.

| Target | Reported | Advisory ID | Status |
|---|---|---|---|
| actix-web | 2026-07-23 | [GHSA-rmg3-w467-r3hg](https://github.com/actix/actix-web/security/advisories/GHSA-rmg3-w467-r3hg) | Closed by vendor — advisory not published |
| BoxLite | 2026-08-06 | [GHSA-fj94-x2qq-2qmq](https://github.com/boxlite-ai/boxlite/security/advisories/GHSA-fj94-x2qq-2qmq) | Resolved — consolidated into the published advisory [GHSA-c7v3-78jq-x45m](https://github.com/boxlite-ai/boxlite/security/advisories/GHSA-c7v3-78jq-x45m) and closed (see Public disclosures); independent rediscovery, co-credited |
| BoxLite | 2026-08-06 | [GHSA-gcpm-8w8q-gp9v](https://github.com/boxlite-ai/boxlite/security/advisories/GHSA-gcpm-8w8q-gp9v) | Under vendor triage |
| ciborium | 2026-07-19 | [GHSA-gg22-wcqw-grr3](https://github.com/enarx/ciborium/security/advisories/GHSA-gg22-wcqw-grr3) | Under vendor review |
| ciborium | 2026-07-19 | [GHSA-5857-62v3-27wr](https://github.com/enarx/ciborium/security/advisories/GHSA-5857-62v3-27wr) | Under vendor review |
| ciborium | 2026-07-19 | [GHSA-qxw2-g7wc-7h4j](https://github.com/enarx/ciborium/security/advisories/GHSA-qxw2-g7wc-7h4j) | Under vendor review |
| ciborium | 2026-07-19 | [GHSA-gpv3-7pvc-5937](https://github.com/enarx/ciborium/security/advisories/GHSA-gpv3-7pvc-5937) | Under vendor review |
| h2 | 2026-07-26 | [GHSA-8r6j-x8wp-qpm3](https://github.com/hyperium/hyper/security/advisories/GHSA-8r6j-x8wp-qpm3) | Closed by vendor — advisory not published; addressed via public [PR #936](https://github.com/hyperium/h2/pull/936), released in **h2 0.4.16** |
| rustls | 2026-07-23 | [GHSA-j99h-2h74-pcqx](https://github.com/rustls/rustls/security/advisories/GHSA-j99h-2h74-pcqx) | Closed by vendor — advisory not published; addressed via public [PR #3173](https://github.com/rustls/rustls/pull/3173) |
| rustls | 2026-07-23 | [GHSA-4xwv-fw6q-5gvr](https://github.com/rustls/rustls/security/advisories/GHSA-4xwv-fw6q-5gvr) | Closed by vendor — advisory not published; addressed via public [PR #3173](https://github.com/rustls/rustls/pull/3173) |
| RustDesk | 2026-08-05 | direct email — info@rustdesk.com (no SECURITY.md / GitHub private reporting; no advisory ID) | **Acknowledged 2026-08-10 — vendor confirmed all 9 findings.** As of **2026-10-08, six of the nine are fixed in `master`** via the vendor's own public PRs (see the public table above), each verified by us against the merged diff: #2 macOS clipboard ([#15693](https://github.com/rustdesk/rustdesk/pull/15693)), #1 transport key-exchange ([hbb_common #614](https://github.com/rustdesk/hbb_common/pull/614) + [#16326](https://github.com/rustdesk/rustdesk/pull/16326)), #3 online-status length check ([#16339](https://github.com/rustdesk/rustdesk/pull/16339)), #4 Linux clipboard range cap ([#16329](https://github.com/rustdesk/rustdesk/pull/16329), merged 2026-09-26), #6 clipboard file-transfer permission ([#16333](https://github.com/rustdesk/rustdesk/pull/16333)), #9 cursor-image validation ([#16213](https://github.com/rustdesk/rustdesk/pull/16213)). #5/#7/#8 remain, technical detail withheld per policy. None is in a released build yet (latest stable 1.4.9). |
| Linux kernel — Android Binder IPC (`drivers/android/binder`) | 2026-08-17 | direct email to maintainers (no advisory ID) | Sent — **6 findings** (Rust + C driver); awaiting acknowledgement; technical detail withheld per policy |
| Linux kernel — IP-TFS / IPsec (`net/xfrm/xfrm_iptfs.c`) | 2026-08-17 | direct email to maintainers (no advisory ID) | Sent — **4 findings**; awaiting acknowledgement; technical detail withheld per policy |
| Linux kernel — nova-core GPU driver (`drivers/gpu/nova-core`) | 2026-08-17 | direct email to maintainers (no advisory ID) | Sent — **6 findings**; awaiting acknowledgement; technical detail withheld per policy |

### AI coding-agent campaign — October 2026 wave

AI coding agents / gateways reviewed by the reproof + rust-in-peace ai-agent profile pipeline. Each was reported through a private channel (GitHub private vulnerability reporting or a vendor security email), is unfixed and unpublished, and is listed here by channel/advisory-ID and status only — no vulnerability class, mechanism, or PoC — under the same policy as above. Tracked separately from the Rust-crate counts in the Summary.

| Target | Reported | Channel / Advisory ID | Status |
|---|---|---|---|
| ZCode CLI (zai-org/ZCode) | 2026-10-08 | [GHSA-85m2-c246-958r](https://github.com/zai-org/ZCode/security/advisories/GHSA-85m2-c246-958r) (private advisory) | Filed — under vendor triage |
| Pi (earendil-works/pi) | 2026-10-08 | direct email — security@earendil.com | Sent — awaiting acknowledgement; technical detail withheld per policy |
| goose (Block / AAIF, aaif-goose/goose) | 2026-10-05 | GitHub private advisory + open-source-governance@block.xyz | Sent — awaiting acknowledgement; technical detail withheld per policy |
| OmniRoute (diegosouzapw/OmniRoute) | 2026-10-05 | private GitHub advisory + vendor email | Sent — awaiting acknowledgement; technical detail withheld per policy |
| kimi-code (MoonshotAI / Moonshot) | 2026-10-05 | direct email — security@moonshot.ai | Acknowledged 2026-10-05 (auto-reply; forwarded to a specialist team); technical detail withheld per policy |

### TR-069 / CWMP & embedded-SOAP campaign — October 2026 wave

TR-069/CWMP CPE agents and the embedded C SOAP/XML runtime (gSOAP) they build on, same pipeline and same policy (channel/advisory-ID and status only; no mechanism). Tracked separately from the Rust-crate counts in the Summary.

| Target | Reported | Channel / Advisory ID | Status |
|---|---|---|---|
| CcspTr069Pa (RDK-B, code.rdkcentral.com) | 2026-10-10 | direct email — security@rdkcentral.com + support | Acknowledged and triaged by RDK; 90-day embargo proposed; coordination ongoing; technical detail withheld per policy |
| gSOAP (Genivia) | 2026-10-09 | direct email — engelen@genivia.com + contact@genivia.com | **Fixed, according to the vendor** — update to 2.8.149, or at least 2.8.148. Technical details and CVE identifiers planned for 8 February 2027 ([update](#tr-069-disclosure-update)) |

### TR-069 ACS servers — October 2026 wave

Open-source TR-069 ACS *servers* (the ACS side, opposite the CPE-client agents above), same pipeline. Both named reports below are public. The FreeACS upstream is archived read-only, so it has no private channel or coordinated-fix path. Tracked separately from the Rust-crate counts.

| Target | Reported | Channel | Status |
|---|---|---|---|
| GenieACS (genieacs/genieacs) | 2026-10-11 | direct email — support@genieacs.com + security + CERT/CC (GitHub private reporting disabled) | **Published 2026-10-20** — six [advisories](https://github.com/scadastrangelove/genieacs/security/advisories) (1 Critical, 4 High, 1 Medium). [PR #423](https://github.com/genieacs/genieacs/pull/423) is open. Several fixes are on `master` and not yet in a stable release as of 2026-12-26 ([update](#tr-069-disclosure-update)) |
| FreeACS (freeacs/freeacs) | 2026-10-12 | **upstream archived read-only since 2024-09-04** — its SECURITY.md "open an issue" channel is dead — so disclosed as public issues on the fork [scadastrangelove/freeacs](https://github.com/scadastrangelove/freeacs/issues) | **Published** — 8 findings + index ([#1](https://github.com/scadastrangelove/freeacs/issues/1)–[#9](https://github.com/scadastrangelove/freeacs/issues/9); 1 Critical, 5 High, 2 Medium). Technical detail is public (archived upstream = no coordinated-fix path) |

_Further reports on open-source ACS servers were sent privately to their developers in December 2026. Their targets are withheld here until coordinated disclosure is complete._

### Broadband CPE device firmware — October 2026 wave

Broadband-CPE (ONT / home-gateway) device firmware reviewed from publicly obtainable images by the reproof + rust-in-peace pipeline and reported to the vendors' PSIRTs under the same policy — channel and status only; no vulnerability class, mechanism, or PoC. Tracked separately from the Rust-crate counts in the Summary.

| Target | Reported | Channel | Status |
|---|---|---|---|
| ZTE ZXHN F670L (TR-069 / web stack) | 2026-10-12 | ZTE PSIRT | Technical response received 14 October. [Four findings are public](#tr-069-disclosure-update). Remaining findings under coordination. |
| Huawei EchoLife HG8145V5 / EG8145V5 (TR-069 CWMP) | 2026-10-12 | Huawei PSIRT | Sent — 90-day embargo proposed; awaiting acknowledgement; technical detail withheld per policy |

_A few additional reviews are complete but not yet in a disclosure process; their targets are deliberately withheld here until coordinated disclosure with the vendor has begun._

## Notes

- Severity labels are qualitative (Low / Medium / High), reflecting our own assessment at time of
  report — not a formal CVSS score, and not a substitute for the vendor's own rating where one exists.
- "Resolved" means a fix has been merged or independently confirmed present in the target's current
  source; it does not always mean a new version has been published to crates.io. Where that distinction
  matters (e.g. zune-jpeg), it's noted in the Summary column.
- A closure marked "disputed" reflects our own re-verification against the target's current source, not
  a claim that the vendor acted in bad faith — vendors regularly and reasonably assess scope and
  priority differently than an external reporter.
- The openai/codex CLI findings (2026-08-05) were filed as **public GitHub issues**: Codex's `SECURITY.md` routes validated vulnerabilities to Bugcrowd, but no private GitHub advisory channel is enabled and these are mostly deferred / operator-gated, medium-and-below. One further escalation-environment finding was withdrawn before filing during accuracy re-verification and is not counted here.
- The **RustDesk** disclosure (2026-08-05) was a single coordinated **email** to info@rustdesk.com covering 9 findings, with suggested patches attached. RustDesk has no SECURITY.md and GitHub private vulnerability reporting is disabled, so there is no advisory-ID channel; it is tracked here by send-date and status only, with no vulnerability class, mechanism, or PoC disclosed until the vendor responds (per the policy above). On **2026-08-10 RustDesk replied, confirming all nine findings.** They mapped finding #2 (macOS clipboard file-copy) to an already-merged public fix, [PR #15693](https://github.com/rustdesk/rustdesk/pull/15693) (merged 2026-08-04, one day before our report — a concurrent/independent fix we re-found, not one our report prompted; not yet in a published release, the latest being 1.4.9). **Update 2026-10-08:** the vendor has since landed fixes in `master` for five more beyond #2 (#1 transport nonce/key reuse, #3 online-status length validation, #4 Linux clipboard range cap [PR #16329, merged 2026-09-26], #6 clipboard file-transfer-permission check, #9 cursor-image validation), all via their own public PRs and each verified by us against the merged diff — now described in the public table above per the "fixed or published" policy; **six of nine fixed**. #5/#7/#8 remain confirmed-but-unfixed with their class and mechanism still withheld. None of the fixes is in a released build yet.
- The **Linux kernel** findings (2026-08-17) are a **separate campaign** from the Rust open-source-crate work above and were disclosed to the respective maintainers **by email**. They are tracked here **by subsystem and finding count only** — no vulnerability class, mechanism, file, or PoC is disclosed, since these are unfixed kernel issues and the appropriate embargo applies until the maintainers respond and any fix ships. Three subsystems, 16 findings total: Android Binder IPC (`drivers/android/binder`, Rust + C driver) — 6; net/xfrm IP-TFS (`net/xfrm/xfrm_iptfs.c`, C) — 4; nova-core GPU driver (`drivers/gpu/nova-core`, Rust) — 6. All by Sergey Gordeychik / rust-in-peace, targeting `torvalds/linux` at `db2ddb87`. Awaiting maintainer acknowledgement.
- **ttf-parser** (harfbuzz/ttf-parser) — our 4 PRs ([#222](https://github.com/harfbuzz/ttf-parser/pull/222)–[#225](https://github.com/harfbuzz/ttf-parser/pull/225)) sat open under a dormant repo, so a maintained fork (`xberg-ttf-parser`, xberg-io/xberg) cherry-picked all four with attribution. That surfaced upstream on [#230](https://github.com/harfbuzz/ttf-parser/issues/230), where on **2026-08-05 the harfbuzz lead (`behdad`) granted the fork's authors commit access to the upstream repo** (re-maintained, not deprecated). By end of **2026-08-05 the new maintainers merged all seven** of our PRs — the four earlier (#222–#225) plus three further findings filed the same day (#232/#234, #235 which fixes #192, #233/#236). See LESSONS L60 on re-checking governance before routing a disclosure. Separately, we filed two skrifa VARC findings to `googlefonts/fontations` (the strategic successor) the same day — see the table above.
- **2026-08-06 live-recheck** (`gh issue/pr view`, `gh api .../security-advisories/{id}`, per-item, not search): two fontations/skrifa VARC findings ([#2010](https://github.com/googlefonts/fontations/issues/2010)/[PR #2012](https://github.com/googlefonts/fontations/pull/2012), [#2013](https://github.com/googlefonts/fontations/issues/2013)/[PR #2014](https://github.com/googlefonts/fontations/pull/2014)) merged same-day by maintainer `dfrg`; [h2 PR #925](https://github.com/hyperium/h2/pull/925) confirmed merged 2026-07-28 (a stale "Open" label from a prior pass, corrected here); h2's [GHSA-q83h](https://github.com/hyperium/hyper/security/advisories/GHSA-q83h-524g-xf6h) moved `triage` → `draft` with `submission.accepted:true`. Everything else re-checked (openai/codex ×6, image/image-png/miniz_oxide ×8, gimli, httparse, rmp-serde, ciborium ×4, h2 GHSA-8r6j, quinn-proto) was unchanged.
- Added the second Chromium/Skia finding (`rust/exif` quadratic-DoS, [issue 541725390](https://issues.chromium.org/issues/541725390), filed 2026-08-02) — present in the internal tracker since filing but missing from this public list until now.
- **2026-08-11 re-check** (per-item; reporter-scoped `gh api .../security-advisories` for draft/triage states): **RustDesk acknowledged — all 9 findings confirmed by the vendor**; finding #2 fixed via public PR #15693 (refound, not yet in a release). Everything else re-verified unchanged since 2026-08-09: ciborium ×4 still `triage`, rmp-serde #381/#382 still open/silent (their 60-day marks ≈ 2026-09-17/18 have not yet arrived), gimli #898 / httparse #222–#223 / miniz_oxide #199–#202 / image #3083 / png #697/#702/#703 still open, h2 `GHSA-q83h` `draft` and `GHSA-8r6j` `triage`, quinn-proto `draft`, BoxLite ×2 `triage`, gitoxide `GHSA-pmm9` published. harfrust #410 remained resolved.
- **2026-08-17** — h2 **[GHSA-q83h-524g-xf6h](https://github.com/hyperium/hyper/security/advisories/GHSA-q83h-524g-xf6h) PUBLISHED** (was `draft`): "h2 unbounded empty DATA frames" (our finding D — zero-length DATA bypasses HTTP/2 flow control → unbounded queued empty DATA frames), **Low**, **CWE-400**, no CVE; fixed in **h2 0.4.16**; credited to SCADA StrangeLove (@scadastrangelove / Sergey Gordeychik), remediation by @seanmonstar. The campaign's **second published advisory** (after gitoxide GHSA-pmm9). (Incremental update — other rows unchanged from the 2026-08-11 sweep.)
- **2026-08-17** — quinn-proto **[GHSA-hmxj-32vh-65vr](https://github.com/quinn-rs/quinn/security/advisories/GHSA-hmxj-32vh-65vr) PUBLISHED** (was accepted/`draft` since 2026-07-23): "unbounded `pending.retire_cids` growth via already-retired NEW_CONNECTION_ID frames" — remote memory-exhaustion DoS, **Moderate**, no CVE; fixed in **quinn-proto 0.11.17**; credited to @scadastrangelove (Sergey Gordeychik). The campaign's **third published advisory** (gitoxide, h2, quinn-proto).
- **2026-08-18** — full open/triage live-recheck via `gh`. **h2 [GHSA-8r6j-x8wp-qpm3](https://github.com/hyperium/hyper/security/advisories/GHSA-8r6j-x8wp-qpm3) resolved**: `seanmonstar` responded same-day (2026-07-26) assessing it "not security related, just a bug fix" but committed to fixing it regardless; ~3 weeks later (2026-08-18) confirmed *"A bug fix was released in v0.4.16."* Live-verified `state: closed`, `published_at: null` — same shape as the Deno/rustls rows above (closed without publishing, fix public via a merged PR — [#936](https://github.com/hyperium/h2/pull/936) — moved to the public table). While re-checking, also added public-table rows for **h2 GHSA-q83h** and **quinn-proto GHSA-hmxj** — both published 2026-08-17 but hadn't been given their own row in the Public disclosures table yet, only noted in the Pending table and this log; now consistent. **Chromium/Skia exif** (issue 541725390): root-cause fix landed directly upstream in Skia (`rust/exif`, 2026-08-17) and was auto-rolled into `chromium/src` 2026-08-18 via the `chromium-autoroll` bot — independently of our prepared (never-uploaded) Gerrit CL. **Codex**: 3 of the 6 open issues (#37077, #37079, #37080) had candidate-fix comments posted 2026-08-07 (not logged here until now, since `openai/codex` restricts PR creation to collaborators); zero maintainer response on any as of this check. Everything else re-verified unchanged: gimli #898, httparse #222/#223, miniz_oxide #199–#202, rmp-serde #381/#382, ciborium ×4 (still `triage`), all open image/image-png rows, and all `closed_unmerged` rows (object #951/#953, quick-xml #982, image-png #693, fdeflate #84, image #3086) remain closed, none reopened. **Follow-up same day — user flagged the "0 (quinn-proto published...)" line as confusing, triggered a full consistency audit:**
the "Private advisories pending vendor publication | 9" bucket didn't match the Pending disclosures table's actual row count (12, mechanically recounted). Root cause: the Pending table's own header says "not yet published by the vendor," but it still listed **h2 GHSA-q83h** and **quinn-proto GHSA-hmxj** after both published 2026-08-17 — contradicting its own scope. **Fix applied:** removed both published rows from the Pending table (fully represented in the Public table + this log instead); replaced the confusing "9 / 0 (...) / 3" lines with a breakdown that matches the table's current, literal content exactly (10 rows: 6 still under review, 3 closed-without-publishing-but-fixed-via-public-PR, 1 closed-rejected) plus a separate "published historically" tally (3) that no longer implies current Pending-table membership.
**Follow-up, same day — full recount completed** (user asked for it explicitly after the above flag).
Root causes of the "73 vs 66" gap, found and fixed in `DISCLOSURES.csv`/`.json`:
1. **RustDesk's 9 findings and BoxLite's findings had never been added to the CSV/JSON at all** —
   backfilled as distinct `finding_id` rows (RustDesk: 1 `refound` — macOS clipboard, PR #15693 — + 8
   `sent_awaiting_response`; BoxLite: 3, not 2 — `f001` egress domain-fronting has its own GHSA, `f002`
   decompression-bomb + `f005` download-tar-DoS share one bundled GHSA-gcpm filing).
2. **Linux kernel binder (6) and nova (6) were also completely absent** — only IP-TFS's 4 existed, and
   those were stale (`draft`/`draft_not_sent`, no `date_sent`) despite being emailed 2026-08-17 alongside
   binder/nova. All 16 kernel findings now present with `sent_awaiting_response` status (see the
   correction on the IP-TFS section, above the RustDesk section, in this file's internal counterpart).
3. **3 ttf-parser findings from the 2026-08-05 batch were missing** (`#232/234` c-api glyph-name
   overflow, `#235` GSUB/GPOS stack-overflow fixing `#192`, `#233/236` CFF subroutine-count
   amplification) — added.
4. **Two CSV rows were stale published-status**: `h2-zerolen-data-flow-control-bypass` (GHSA-q83h) and
   `quinn-proto-retire-cids-growth` (GHSA-hmxj) still read `draft`/`private_accepted` despite both
   publishing 2026-08-17 — corrected to `published`.
5. **One redundant row** (`rustls-fix-pr`, tracking the same PR that fixes 2 *already-counted* rustls
   findings) and **one withdrawn-PR row** (`fdeflate`'s stale-clone incident, PR #84, for an
   *already-counted* finding) were flagged as non-findings and excluded from the tally rather than
   deleted. The `http2` fork's courtesy notification (same technical bug as h2 GHSA-8r6j, sent to a
   second maintainer) was excluded from the *finding* count for the same reason, though it remains its
   own row for *project*-counting purposes.

**Result: 78 distinct Rust-crate findings across 27 projects** (37 resolved + 18 open + 8 closed + 15
still private-and-unresolved = 78, exactly — first time this has fully reconciled). Kernel stays at 16,
Chromium's 2 stay excluded from the total per existing convention. **New grand total: 94** (78 + 16, was
89). Summary table above rewritten with these reconciled numbers; see the note directly under it for how
"distinct finding" and "advisory/row" counting differ (they're intentionally not the same number).
- **2026-08-21** — **wirefilter (cloudflare/wirefilter), 7 findings, all filed as public GitHub
  issues** (#190–#196). Two findings ([#194](https://github.com/cloudflare/wirefilter/issues/194),
  [#195](https://github.com/cloudflare/wirefilter/issues/195)) additionally reproduce crossing the
  **real C ABI boundary** — a compiled C test program linked against the built `cdylib`, not just
  Rust-level `unsafe` code — confirming genuine process crashes (a SIGSEGV and a SIGABRT respectively)
  from a real C caller, not merely in-process Rust panics. Three of the seven (#194 FFI null-guard
  gaps, #195 CompoundType depth cap, #196 raw-enum invalid discriminant) were originally scoped for
  the private security channel given their severity — `security@cloudflare.com` bounced ("We are no
  longer accepting emails at this email address") when that report was sent. HackerOne
  (hackerone.com/cloudflare) remained available as Cloudflare's own stated preferred channel but was
  not tried as a fallback; the decision was made to file all seven publicly instead. Noting this
  channel history plainly since it departs from this project's usual private-channel-first policy
  above — the departure was forced by the bounced mailbox, not a policy change. Four findings (#190
  AlwaysList inverted, #191 function-arg type mismatch, #192 regex lexer desync, #193 get_last_error
  pointer lifetime) were always going to be public correctness issues regardless of channel. Full
  technical detail, dynamic PoC evidence, and reproduction logs are in each linked issue.
- **2026-08-21, same day** — Cloudflare ProdSec (`bugbounty@cloudflare.com`) responded to the FFI
  trio, #194/#195/#196: confirmed all three technically accurate as described. **No fix planned** —
  the component using this FFI layer is being retired in the near term; classified as defense-in-depth
  (requires a trusted integrating caller to pass a null pointer or invalid enum value, not externally
  controllable input) — consistent with what these three reports said themselves about reachability
  not being established end-to-end. Closed. One internal reservation not raised with the vendor: #195
  actually has two distinct paths, and the "caller passes a malformed argument" framing fits only one
  of them — its JSON-deserialization path panics on ordinary, well-formed *data* (deep nesting)
  reaching a normally-called API, a data-driven CWE-674 shape rather than a caller-misuse one. Doesn't
  change the outcome (retirement is the stated reason regardless), but worth keeping straight in our
  own tracking. #190/#191/#192/#193 — no response yet.
- **2026-09-04** — png/image-rs spot recheck (triggered by GitHub notification email on #699).
  **png #699 CLOSED as completed via merged [PR #703](https://github.com/image-rs/image-png/pull/703)**
  (APNG interlaced-frame stride miscalculation) — table row above updated from Open to Resolved. Also
  live-verified via `gh api` while at it: png #696/#700 and image #3083 all still open, unchanged. No
  new maintainer comments beyond the standing 2026-07-21 org-wide LLM-authorship-policy notice already
  recorded in full in memory (`image-rs-maintainer-pushback.md`) — confirmed that same boilerplate
  notice (`fintelia`, 2026-07-21T19:44) was posted on #696 and #700 as well as #699, consistent with it
  being an org-wide notice rather than specific to any one issue. The image-rs/image **hold from
  2026-07-20 remains in effect** — nothing was posted to that org as part of this check, read-only
  `gh api` only.
- **2026-09-07** — **Chromium BMP** (issue [537617325](https://issues.chromium.org/issues/537617325))
  marked **Fixed**: Chromium's own vendored roll of the `image-rs/image#3095` fix landed
  ([CL 8183991](https://chromium-review.googlesource.com/8183991), commit
  [685d6eac](https://chromiumdash.appspot.com/commit/685d6eac6a9cd2eea74ea50589447ad809093634),
  `chromium/src` main @`{#1674242}`, 2026-08-05, by `sergiog@microsoft.com`) — table row above updated.
  **Full open-item live-recheck via `gh api`**: no further state changes — gimli #898, httparse #222/#223,
  miniz_oxide #198–#202, rmp-serde #381/#382, image #3076/#3083/#3085, codex #37077–82 still open;
  ciborium ×4 + BoxLite ×2 GHSAs still `triage`/unpublished. Also synced the internal JSON/CSV export,
  which had lagged the narrative on already-resolved items (ttf-parser #218–225 merged 2026-08-05;
  harfrust #410 closed-completed 2026-08-09) — this public table was already correct.
- **2026-09-08** — **RustDesk fix-recheck** (read-only `gh api` over `rustdesk/rustdesk` + `rustdesk/hbb_common`,
  all merged PRs and commits since the 2026-08-05 disclosure). Of the 9 confirmed findings, **only #2**
  (macOS clipboard file-copy) has a fix — [PR #15693](https://github.com/rustdesk/rustdesk/pull/15693),
  merged to `master` 2026-08-04, and **still not in any published release** (stable 1.4.9 2026-07-06 and
  nightly 2026-07-10 both predate the merge). The **other 8 remain confirmed-but-unfixed**, including High
  #1 (transport nonce/key reuse): `hbb_common/src/tcp.rs` has had **zero commits since August**, and no
  merged PR/commit matches findings #3–#9 (keyword sweep across clipboard/cliprdr, encryption/nonce,
  online-status, OIDC token, rendezvous server-list, 2FA/trusted-device, cursor/sciter, panic/overflow).
  Consistent with the vendor's 2026-08-11 email (all 9 confirmed, remaining 8 "being worked on"). No count
  change (this only re-confirms existing statuses).
- **2026-09-24** — **RustDesk fixes landing.** Vendor email (Lon) reported #9 (cursor) fixed, #2 (clipboard)
  fixed, and #4 (Linux clipboard) coming in an open PR. A live `gh api` recheck confirmed that **and found
  more the email did not mention**: **five of the nine are now fixed in `master`** — #2 [#15693](https://github.com/rustdesk/rustdesk/pull/15693),
  #9 [#16213](https://github.com/rustdesk/rustdesk/pull/16213) (merged 2026-09-18), #1 transport
  key-exchange [hbb_common #614](https://github.com/rustdesk/hbb_common/pull/614)/[#16326](https://github.com/rustdesk/rustdesk/pull/16326)
  (2026-09-23, per-direction subkey — removes the two-time-pad), #3 [#16339](https://github.com/rustdesk/rustdesk/pull/16339)
  and #6 [#16333](https://github.com/rustdesk/rustdesk/pull/16333) (both 2026-09-24). #4 has an **open**
  fix PR [#16329](https://github.com/rustdesk/rustdesk/pull/16329); #5 (OIDC token at rest), #7 (rendezvous
  server-list) and #8 (2FA trusted-device) have no fix yet. None of the fixes is in a released build (latest
  stable 1.4.9). Counts updated: Resolved 37→41, Private-awaiting 15→11, actively-fixing 8→4. The four newly
  fixed findings are now described in the public table above (vendor's own public PRs → "fixed or published"
  policy); #5/#7/#8 stay withheld. The **full open-item recheck the same day found no other movement**:
  gimli #898, httparse #222/#223, miniz_oxide #198–#202, rmp-serde #381/#382, image #3076/#3083/#3085,
  image-png #696/#697 + #700/#702, codex #37077–82 all still open; ciborium ×4 + BoxLite ×2 GHSAs still
  `triage`/unpublished. Note: **rmp-serde #381/#382 passed their ~60-day mark (2026-09-18) with no maintainer
  response** — a candidate for follow-up.
- **2026-10-08** — **RustDesk #4 now fixed.** A vendor email (2026-10-07) re-confirmed #1 and #3 and said #4
  would be fixed in PR [#16329](https://github.com/rustdesk/rustdesk/pull/16329) "not merged yet" — but a
  live `gh` check shows **#16329 actually merged 2026-09-26**. So **six of the nine are now fixed in `master`**
  (#1/#2/#3/#4/#6/#9); each of the six was re-verified against its merged diff (no completeness gaps found;
  the #1 key-exchange split is robust, with the usual old↔old back-compat caveat). #5/#7/#8 remain, withheld.
  Counts updated: Resolved 41→42, Private-awaiting 11→10, actively-fixing 4→3. A fixed-only public advisory
  is drafted at `rustdesk-coordinated-disclosure/PUBLIC-ADVISORY.md`. Still none in a released build (1.4.9).
- **2026-10-08** — **Second disclosure wave added (AI coding-agent & protocol campaign).** Six coordinated
  disclosures from the reproof + rust-in-peace ai-agent pipeline, sent 2026-10-05 … 2026-10-08: ZCode
  ([GHSA-85m2-c246-958r](https://github.com/zai-org/ZCode/security/advisories/GHSA-85m2-c246-958r)), Pi
  (email security@earendil.com), goose (GitHub advisory + AAIF), OmniRoute (private GHSA + email),
  kimi-code/Moonshot (email, auto-ack 2026-10-05), EasyCwmp (maintainers + CERT). All private, unfixed and
  unpublished → listed by channel/ID and status only, no mechanism, in a new Pending sub-table; **excluded
  from the Rust-crate counts** (separate pipeline, mostly non-Rust). A few other reviews remained internal
  drafts (not yet sent) at that point and were not listed (targets withheld).
- **2026-10-08** — **Summary-note reconciliation.** Two carryover figures in the Summary notes still
  reflected the pre-backfill state and disagreed with the authoritative table: "across 27 projects" → **28**,
  "sum to the 94 total" → **101**, and "excluded from the 78" → **85** (the current distinct Rust-crate
  count). Table values (85 Rust / 16 kernel / 101) were already correct; only the prose lagged. The dated
  2026-08-18 audit-log figures (78/94/27) are left intact as the historical record of that recount.
- **2026-10-09** — **icwmp acknowledged; status corrected.** The icwmp (iopsys/BBF TR-069 client) report
  had been mislabeled here as "not yet sent"; it was in fact emailed to IOPSYS, and on 2026-10-09 Vivek Dutta
  (iopsys) acknowledged it — findings reviewed, fixes under way (vendor ETA ~2 weeks), embargo in effect.
  Added to the agent/protocol Pending sub-table and removed from the "not yet sent" note.
- **2026-10-09** — **gSOAP (Genivia) disclosure sent.** Coordinated report emailed to engelen@genivia.com
  + contact@genivia.com with a proposed 90-day embargo; added to the agent/protocol Pending sub-table,
  status only (no mechanism). Awaiting vendor acknowledgement.
- **2026-10-10** — **BoxLite egress resolved & published.** Our private GHSA-fj94-x2qq-2qmq (allow_net
  domain-fronting egress bypass) was consolidated by the BoxLite maintainer into the **published advisory
  [GHSA-c7v3-78jq-x45m](https://github.com/boxlite-ai/boxlite/security/advisories/GHSA-c7v3-78jq-x45m)**
  (High, published 2026-08-26). An independent rediscovery: original reporter @alcls01111, with
  @scadastrangelove (this project) and @arpitjain099 reporting later independently — all three credited.
  Moved to the Public disclosures table; counts Resolved 42→43, Private-awaiting 10→9 (awaiting-first-
  response 7→6: now 2 BoxLite, the egress finding being published). The second BoxLite advisory
  (GHSA-gcpm, resource-exhaustion DoS) remains in vendor triage.
- **2026-10-10** — **RDK-B CcspTr069Pa disclosure sent.** Coordinated report (preauth CR + STUN + ACS-side
  memory-safety; plus a "silently-fixed-2023, still-deployed" set) emailed to security@rdkcentral.com +
  support with a proposed 90-day embargo; added to the agent/protocol Pending sub-table, status only.
- **2026-10-10** — **Split the October-2026 wave into two sub-tables:** an *AI coding-agent campaign*
  (ZCode, Pi, goose, OmniRoute, kimi-code) and a *TR-069/CWMP & embedded-SOAP campaign* (EasyCwmp, icwmp,
  CcspTr069Pa, gSOAP). No status changes — regrouping only; Summary pointer updated to match.
- **2026-10-12** — **Broadband-CPE device-firmware disclosures sent (ZTE, Huawei).** Two vendor-PSIRT
  coordinated reports from the reproof + rust-in-peace pipeline: **ZTE ZXHN F670L** (TR-069 / web stack) to
  ZTE PSIRT, and **Huawei EchoLife HG8145V5 / EG8145V5** (TR-069 CWMP) to Huawei PSIRT with a proposed
  90-day embargo. Both private-channel, unfixed and unpublished → a new *Broadband CPE device firmware*
  Pending sub-table, channel/status only, no mechanism; excluded from the Rust-crate counts (separate
  pipeline, non-Rust targets). Summary pointer updated to name three October sub-campaigns.
- **2026-10-12** — **Summary clarified (user flagged the "all campaigns = 101" label as confusing).** Added
  a per-campaign orientation at the top of the Summary (1. Rust crates, 2. Linux kernel → 101 total;
  3. the October-2026 wave, tracked separately, status-only) and relabelled the total row from "all
  campaigns" to "Rust-crate + Linux-kernel campaigns" so the 101 is no longer read as including the
  October wave. No counts changed — wording only.
- **2026-10-12** — **Added the TR-069 ACS-server layer (user flagged it was missing).** **GenieACS** was
  sent 2026-10-11 (email to support@genieacs.com + security + CERT/CC; GitHub private reporting is disabled
  on that repo) — new *TR-069 ACS servers* Pending sub-table, status only. **FreeACS** (sibling ACS server,
  review complete) listed there as not-yet-sent, and both removed from the generic "not yet sent" line. The
  October wave is now framed as an AI coding-agent campaign plus a TR-069-stack campaign across three layers
  (CWMP agents, ACS servers, CPE firmware). Status/wording only.
- **2026-10-12** — **FreeACS published; ACS campaign closed.** Upstream `freeacs/freeacs` is archived
  read-only (2024-09-04) — its SECURITY.md channel ("open an issue") is physically dead — so the review
  was disclosed as public issues on the fork `scadastrangelove/freeacs` ([#1](https://github.com/scadastrangelove/freeacs/issues/1)–[#9](https://github.com/scadastrangelove/freeacs/issues/9):
  1 Critical, 5 High, 2 Medium + index). Its ACS-servers row moved from not-yet-sent to **Published** with
  links. GenieACS remains the one ACS-server report still private (awaiting acknowledgement).
- **2026-10-14** — **miniz_oxide #200 resolved** (gh-verified). Maintainer `oyvindln` closed #200 as completed via merged **[PR #204](https://github.com/Frommi/miniz_oxide/pull/204)** "Fix inflate match output bound check" (2026-10-13). Moved Open→Resolved (Resolved 43→44, Open 22→21). Siblings #198/#199/#201/#202 re-verified still open.
- **2026-12-26** — **TR-069 entries updated.** GenieACS moved to Published (six advisories, 20 October). gSOAP
  is fixed according to Genivia, with details and CVE identifiers planned for 8 February 2027. The EasyCwmp technical
  details are public. The icwmp fixes were still missing from the 7.6 release branches. RDK acknowledged the
  CcspTr069Pa report. Entries of the other campaigns are unchanged in this update,
  except wirefilter #193 below.
- **2026-12-26** — **wirefilter #193 resolved.** Cloudflare removed the FFI layer in
  [`9d65a0f`](https://github.com/cloudflare/wirefilter/commit/9d65a0f) and closed the issue on 2026-12-09. Moved
  Open→Resolved (Resolved 44→45, Open 21→20). #194 and #196 concerned the same layer; they stay counted as Closed.
- This list is updated as reports change status. Last updated: 2026-12-26 (TR-069 entries and wirefilter #193).
