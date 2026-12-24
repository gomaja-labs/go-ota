# Wire profiles and standards

The scope is remote management by SMS-PP, generic secured packet framing,
and the direct HTTP/1.1 Administration Protocol. The package references
below identify the clauses used for encoding and execution. Interoperability
options are explicit so that decoding a particular trace cannot change a
card's provisioned policy.

## Secured packets

[ETSI TS 102 225 V19.0.0](https://www.etsi.org/deliver/etsi_ts/102200_102299/102225/19.00.00_60/ts_102225v190000p.pdf)
§§4.1, 5.1–5.2, 6–7 and annexes A–B define the packet, counter and
bearer rules. [3GPP TS 31.115 V19.0.0](https://www.etsi.org/deliver/etsi_ts/131100_131199/131115/19.00.00_60/ts_131115v190000p.pdf)
§§4.1–4.5 and 7 define the SMS-PP binding. Its §2 reference [9] is
specific to **TS 102 225 V17.0.0**. This implementation combines that
binding with the V19.0.0 packet profile. TS 102 225 change request 050
introduced the 3DES deprecation in Release 18 (V18.1.0).

| Check input | Bytes in order, before encryption |
| --- | --- |
| SMS-PP command | `CPL CHL SPI KIc KID TAR CNTR PCNTR data padding` |
| SMS-PP response | `02 71 00 RPL RHL TAR CNTR PCNTR status data padding` |
| Generic command | `01 CPL CHL SPI KIc KID TAR CNTR PCNTR data padding` |
| Generic response | `02 RPL RHL TAR CNTR PCNTR status data padding` |

The actual check field is omitted from its own input. Packet lengths
include it. Generic lengths use definite BER coding and empty header
identifiers. The SMS binding uses big-endian two-octet packet lengths and
single-octet header lengths. For a concatenated response the virtual UDH
is still `02 71 00`. Physical concatenation fields never enter the check.
See [binding.go](../scp80/binding.go) and [packet.go](../scp80/packet.go).

- Ciphering starts at the five-octet counter and includes the check.
  CBC starts with a zero IV. PCNTR is zero when the input is already
  aligned. Outbound padding is zero-filled. Incoming padding is counted
  and covered by the check before removal.
- §§5.1.0–1 require zero reserved SPI bits and unused fields when sending.
  `NoPoR` excludes response integrity, ciphering and SMS-SUBMIT options.
  The receiver ignores unused KIc, KID, PCNTR and PoR settings but checks
  integrity over the original bytes. Annex A.2 binds active nonzero key
  versions to one set. `AlgorithmCrypter` can identify a provisioned
  algorithm when an identifier is implicit (§§5.1.2–3).
- §§5.1.2–5.1.4 require the higher or exactly-next counter modes with AES.
  A valid counter advances before execution and blocks at `FFFFFFFFFF`.
  [The card](../vcard/download.go) tracks it per Security Domain and key
  version across resets, key replacement and version retirement. It requires
  a cryptographic checksum and can additionally require ciphering.
- AES-CMAC uses [NIST SP 800-38B, October 2016 update](https://csrc.nist.gov/pubs/sp/800/38/b/upd1/final)
  §§6.1–6.3. TS 102 225 §5.1.3.1 assigns **one** length per key, four
  or eight bytes. The default is eight. The low-level codec also permits
  an explicitly selected 16-byte full CMAC for non-ETSI peers. The card
  and AES PUT KEY profile permit only four or eight. CRC-16 and CRC-32
  are redundancy checks. Two- and three-key triple DES are deprecated
  compatibility modes gated by `LegacyOptIn`. Single DES and signatures
  are outside this profile.
- §4.1 items 3–4 and §5.2 table 5 distinguish a protected negative
  receipt from an error reported without authenticating the sender.
  The only bare exceptions are check failed (`01`), ciphering error
  (`05`), unidentified security error (`06`), unknown TAR (`09`) and
  insufficient security (`0A`). Each requires the expected TAR, RHL 10,
  zero CNTR and PCNTR, no check and no data. `OpenResponse` reports
  `Authenticated == false`. These receipts cannot confirm delivery or
  advance sender state. `SealResponse` always sends `06` bare. For the other
  four codes, pass a nil crypter only for this exception. Supplying the
  crypter preserves the requested protection.

## SMS transport and terminal

[TS 23.040 V20.1.0](https://www.3gpp.org/ftp/Specs/archive/23_series/23.040/23040-k10.zip)
§§9.2.2.1–9.2.2.2, 9.2.3.9–10, 9.2.3.22–24 and
[TS 23.038 V20.0.0](https://www.3gpp.org/ftp/Specs/archive/23_series/23.038/23038-k00.zip)
§4 cover PID, DCS, TP-FCS and TP-UD. DELIVER uses PID `7F` and DCS `F6`.
The receiver checks for uncompressed 8-bit class 2 data, including
`16`, `56` and `F6`. Concatenation uses the declared count and sequence
numbers (§§9.2.3.24.1 and 9.2.3.24.8). Within one assembly, a byte-identical
TPDU occupies its original slot once. A conflicting duplicate fails.
The first segment carries the security IE with length zero, `70` for a
command and `71` for a response. Either IE may come first (TS 31.115
§§4.3, 4.5). Match the address carried on the wire, TP-OA in DELIVER
and TP-DA in SUBMIT (TS 23.040 §§9.2.2.1–2).
Reassembly accepts the missing TP-UDHI
case on the UICC response path under TS 31.115 §4.1 and TS 31.116 §4.2.1.

| Reference | Unsegmented | First part | Each remaining part |
| --- | ---: | ---: | ---: |
| 8 bit | 137 | 132 | 134 |
| 16 bit | 137 | 131 | 133 |

Sizes are in secured-packet octets. [The planner](../smspp/capacity.go)
also accounts for block alignment and the provisioned check size.

[TS 31.111 V19.4.0](https://www.etsi.org/deliver/etsi_ts/131100_131199/131111/19.04.00_60/ts_131111v190400p.pdf)
§§6.6.9, 6.6.13 and 7.1.1 were compared with
[V19.5.0](https://www.3gpp.org/ftp/Specs/archive/31_series/31.111/31111-j50.zip)
and [V20.0.0](https://www.3gpp.org/ftp/Specs/archive/31_series/31.111/31111-k00.zip).
Their normalized clause text agrees. ENVELOPE uses `D1`. The acknowledgement
limit is **128 octets including the UDH**. If it would overflow, TS 31.115
§4.1 calls for a separate short `0B` receipt followed by the complete
response in SMS-SUBMIT. Failed authentication suppresses PoR processing
under TS 31.111 §7.1.1.1. That clause specifies the terminal's response.

| ENVELOPE status | Terminal action |
| --- | --- |
| `9000`, `6Fxx`, `62xx`, `63xx` | RP-ACK with the response bytes as TP-UD and the original PID and DCS |
| `9300` | Retry or send RP-ERROR with TP-FCS `D4` (toolkit busy) |

TP-FCS `D5` means a data download error (TS 23.040 §9.2.3.22).
[Report extraction](../smspp/reassemble.go) also tolerates user data
in legacy terminals' RP-ERROR `D5` reports. This compatibility path
does not change the routing above. Verify the enclosed PoR separately.

## Scripts, file management and application management

[ETSI TS 101 220 V19.1.0](https://www.etsi.org/deliver/etsi_ts/101200_101299/101220/19.01.00_60/ts_101220v190100p.pdf)
§7.1.2, tables 7.18–7.20 and annex D define lengths, tags and TARs.
For example, `B00120` selects an expanded shared filesystem route, `B00140`
an expanded ADF route and `B20100` the expanded ISD. Issuer mappings
are explicit in `vcard.Domain`.

[ETSI TS 102 226 V19.0.0](https://www.etsi.org/deliver/etsi_ts/102200_102299/102226/19.00.00_60/ts_102226v190000p.pdf)
§§4–5 and [TS 31.116 V19.0.0](https://www.etsi.org/deliver/etsi_ts/131100_131199/131116/19.00.00_60/ts_131116v190000p.pdf)
§§4–5, 7 govern the application bytes. [The script codec](../script)
separates the three response projections.

| Commands | Responses | What survives on the wire |
| --- | --- | --- |
| Compact | Compact | Count, last SW and data. A single Case 2 or 4 must be last. |
| `AA`, definite | `AB` | `80` counts command objects. Include replies for Case 2 and 4 and the last APDU once. |
| `AE 80 … 00 00` | `AF 80 … 00 00` | Every executed APDU has a reply. The count is absent. |

- §5.1.1 uses T=0 TPDUs. For GET DATA (table 8.1) and `80 F2`
  (STATUS in TS 102 221 V18.4.0 §11.1.2 or GET STATUS in TS 102 226
  §8.2.1.6), P3 is Le in a final five-octet TPDU. When data follows,
  P3 is Lc. Case 4 adds an explicit GET RESPONSE.
- §§5.2.1.1–5.2.2 assign `22`/`23` to the APDUs. A zero short Le
  means all available data. `62F1` stops the script on truncation.
  `81` covers immediate actions, `82` the last applicable error action
  and `83` chaining. `01` starts a chain cleared on reset. `11` preserves
  RFM context across reset and is invalid for RAM. A bad object stops
  execution there. The `90` result counts that object in definite mode.
  A premature end-of-contents marker in an indefinite template invalidates
  the whole script (table 5.2a). No prefix executes. On an authorized
  HTTP route, an unknown outer tag produces script status `ok` and
  `90 01 01` (unknown tag, table 5.12). The card uses a definite response
  by default and an indefinite one for SGP.02. In SGP.02 mode,
  `Profile.ReportUnknownTemplate` allows the receiver to handle the
  unknown tag this way. Recognized templates still undergo validation.
  For expanded scripts over SMS, table 5.12 assigns `01` to an unknown
  tag, `02` to a wrong length and `03` to a missing length. These are
  application results inside the secured packet.
- §7 limits remote selection to the targeted file tree. [RFM](../rfm)
  uses FCP geometry and the application-specific EF codec, with explicit
  record numbers for linear fixed files. Early Response (§5.2.1.2) includes
  its own command in the count. During ENVELOPE, all SEND SHORT MESSAGE
  commands carrying the PoR precede later proactive actions, including
  REFRESH. TS 31.111 §§6.6.13, 8.6
  and [ETSI TS 102 223 V19.0.0](https://www.etsi.org/deliver/etsi_ts/102200_102299/102223/19.00.00_60/ts_102223v190000p.pdf)
  §§6.6.13, 8.6 distinguish steering of roaming (`07`) from file change
  notification (`01`). The EF identifiers come from
  [TS 31.102 V19.6.0](https://www.etsi.org/deliver/etsi_ts/131100_131199/131102/19.06.00_60/ts_131102v190600p.pdf)
  and [V20.1.0](https://www.3gpp.org/ftp/Specs/archive/31_series/31.102/31102-k10.zip)
  §§4.2.6, 4.2.16, 4.2.53 and 4.2.94.
- [The simulator](../vcard/file.go) keeps a separate logical channel for
  remote file access. Under §4 item 4, internal commands preserve the
  terminal's pending response. At the ADF root, §7.3's access boundary
  also applies to the parent and sibling search in
  [TS 102 221 V18.4.0](https://www.etsi.org/deliver/etsi_ts/102200_102299/102221/18.04.00_60/ts_102221v180400p.pdf)
  §§8.4.1 and 11.1.1.2. GET RESPONSE uses §12.1.1.
  The RFM executor covers SELECT, binary and record reads and writes,
  and compact GET RESPONSE. TS 102 226 table 7.1 also requires SEARCH
  RECORD, INCREASE, ACTIVATE FILE, DEACTIVATE FILE, CREATE FILE, DELETE
  FILE and RESIZE FILE. The [framing tests](../script/script_test.go)
  cover those APDUs and the optional PIN commands. The simulator does
  not execute them. SET DATA and RETRIEVE DATA depend on platform support.
- §8.2.1 and the [GlobalPlatform Card Specification v2.4](https://globalplatform.org/specs-library/card-specification/)
  cover the [RAM compilers](../ram). LOAD blocks span a single `C4`
  object. The SHA-256 digest covers the load file data block inside it.
  The simulator publishes the load file after the final block passes
  validation. Installing and making the instance selectable is a separate
  APDU. In compact format, the unfinished LOAD survives successive
  command sessions and is cleared by reset (§§8.2.1.0, 8.2.1.3.0 and
  8.2.1.4). STORE DATA uses DGI block order.
- TS 102 226 §2 reference [4] names [GlobalPlatform Card Specification v2.3.1](https://globalplatform.org/wp-content/uploads/2018/05/GPC_CardSpecification_v2.3.1_PublicRelease_CC.pdf).
  For GET STATUS, §11.4.2.3 table 11-35 requires an initial AID qualifier
  and permits optional criteria followed by a tag list. The simulator
  ignores unsupported criteria and filters before applying the tag list.
- §§8.2.1.5.0–1 require the appropriate DEK for creation or replacement,
  a wrapping key at least as long as each new AES key, and the original
  transport keys for the receipt. Each KCV is checked before modifying
  the key set. In the tested three-key SPI `1619` profile, AES-128 fits
  one SM. AES-192 and AES-256 require two because each wrapped value
  occupies two blocks.
- §9.2 defines the PUSH APDU `80 EC 01 xx`. The HTTPS trigger is a
  separate application payload. [Amendment B v1.1.3](https://globalplatform.org/wp-content/uploads/2018/06/GPC_2.2_B_Remote_Application_Mgmt_over_HTTP_v1.1.3.pdf)
  §3.7 table 3-3 defines the `81` trigger, `83` parameters, `84–86`
  fields and `89` HTTP parameters with `8A–8C`. A malformed trigger
  creates no session request. Its parsing result does not change the
  security layer's acceptance of an authenticated packet.
- [Amendment B v1.2](https://globalplatform.org/specs-library/remote-application-management-over-http-amendment-b/)
  (GPC_SPE_011, March 2022) adds DNS resolution and TLS 1.3. Its §3.7
  table 3-3 and §§3.8, 3.11.4, 3.11.7 cover the trigger and DNS parameters.
  `push.AmendBv12` enables the `B3` container with `D6` and `FA` only
  for peers provisioned for that profile. The FQDN uses uncompressed
  ASCII host labels ending in zero. The library encodes parameters and
  leaves name resolution to the embedding application.

## SCP81

TS 102 225 V19.0.0 and TS 102 226 V19.0.0 both cite Amendment B
v1.2 at reference [19]. The implemented HTTP exchange uses the common
POST, status, next URI and resumption rules in §§3.3–3.5 of v1.1.3
(May 2015) and v1.2. The built-in transport implements the TLS 1.2 PSK
profile below. It provides no TLS 1.3 handshake or full v1.2 conformance.

`X-Admin-Protocol` carries `globalplatform-remote-admin/1.0` (§3.4.1).
A response without a next URI ends the session even if its script
executes. A 204 with a next URI requests another empty POST.
The handler may reject a POST with an `*HTTPError` carrying 400 or 403.
The server returns the original error locally and sends only the HTTP
status and framing headers. Other handler errors produce 500.
See Amendment B v1.1.3 §3.4.2 and RFC 9110 §§15.5.1, 15.5.4 and 15.6.1.

| Application | Server sends a command | Card posts a result |
| --- | --- | --- |
| RAM | `application/vnd.globalplatform.card-content-mgt;version=1.0` | `application/vnd.globalplatform.card-content-mgt-response;version=1.0` |
| RFM | `application/vnd.etsi.scp.command-data;version=1.0` | `application/vnd.etsi.scp.response-data;version=1.0` |

TS 102 225 §8 requires the RFM target AID and the result type above.
The card matches `X-Admin-Targeted-Application` to `RFMRoute.App`.
`RFMRoute.ADF` selects the file scope (TS 102 226 §§7.2–3). An empty
ADF denotes shared MF access and still requires an RFM application AID.
`Profile.LegacyRFMResponse` selects the alternate
`application/vnd.etsi.scp.command-data-response;version=1.0` spelling for
a peer configured to use it. It is never auto-detected.

[GSMA SGP.02 v4.3](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/02/SGP.02-v4.3.pdf)
§§2.4.3.1, 2.4.4.1–5 cover the SMS trigger, TLS 1.2 PSK, HTTP
identities, chunked bodies and indefinite scripts. `ISDRIdentity` uses
table 4 for the random-key case. `ISDRFrom` uses the full 16-octet ISD-R
AID in §2.2.3 and annex H, including the two `FF` octets missing from the
§2.4.4.2 example. The identity is visible to the transport. Provision
independent PSKs with at least 128 bits of entropy. Bind a single agent
to its peer and serialize sessions for that identity. Retrying HTTP on a
fresh connection does not resume a TLS session.

## IETF publication and errata review

Checked 2026-12-24. The RFC Editor metadata and the IETF Datatracker
document and filtered update/obsolescence relations agree for the RFCs
below. Reviewed the [HTTP](https://datatracker.ietf.org/wg/httpbis/documents/),
[TLS](https://datatracker.ietf.org/wg/tls/documents/) and
[DNS operations](https://datatracker.ietf.org/wg/dnsop/documents/) work
lists. The individual drafts on [HTTP/1.1 request binding](https://datatracker.ietf.org/doc/draft-nygren-httpbis-http11-request-binding/)
and [TLS 1.2 deprecation](https://datatracker.ietf.org/doc/draft-usama-tls-1-2-deprecated/)
do not change the published profile.

- [RFC 9110](https://datatracker.ietf.org/doc/rfc9110/) §§5.5, 8.3, 8.6,
  10.1.1, 15.2 and 15.3.5 govern the HTTP semantics. [RFC 9112](https://datatracker.ietf.org/doc/rfc9112/)
  §§2–3, 5–7 and 9 govern the [codec](../scp81). Treat obs-text as opaque
  in field values (9112 EID 7744). EIDs 8268 and 8284 relocate the
  absolute-form clarification. This direct profile only accepts origin-form.
  It rejects duplicate control fields, combined Transfer-Encoding and
  Content-Length, folded fields, unsupported codings and ambiguous bodies.
  The decoder treats all `1xx` responses as header-only (RFC 9110 §15.2).
  It rejects entity framing on `1xx` and `204`. The agent rejects an
  unsolicited `101` (RFC 9110 §§7.8, 15.2.2) and skips up to eight other
  interim responses per POST. With `Expect: 100-continue`
  it sends the entity upon `100` or timeout (§10.1.1). The one-second
  default is configurable, and other interim responses never extend it.
  [RFC 9931](https://datatracker.ietf.org/doc/rfc9931/)
  §8 updates 9112 for CONNECT. Neither CONNECT nor Upgrade is supported.
- [RFC 3986](https://datatracker.ietf.org/doc/rfc3986/) §§2.1, 3.3–4
  cover path and query syntax. RFC 8820 covers URI ownership. The codec
  preserves the origin-form bytes without URI resolution. [RFC 1035](https://datatracker.ietf.org/doc/rfc1035/)
  §§2.3.4 and 4.1.2 bound the DNS name and labels. RFCs 2181 §11
  and 4343 clarify names and case. This use only transports a QNAME.
  It neither constructs DNS messages nor performs IDNA conversion.
- [RFC 4279](https://datatracker.ietf.org/doc/rfc4279/) §2 and
  [RFC 5487](https://datatracker.ietf.org/doc/rfc5487/) §§2, 3.1 give
  plain PSK suites `00A8` and `00AE`. RFC 6066 §4 defines maximum
  fragment length, including 512. RFC 8449 defines a separate record
  size extension. TLS is provided by `go-tls-psk`. This is the existing
  SGP.02 profile. [RFC 9846](https://datatracker.ietf.org/doc/rfc9846/)
  §1.4 and appendices D–E cover version compatibility. RFCs 8996, 9325,
  9852 and [10015](https://datatracker.ietf.org/doc/rfc10015/) constrain
  version and key exchange selection. The two suites use neither RSA
  key transport nor finite-field DH.

The following records are grouped by disposition. Only verified corrections
apply, within the scope of each clause. Held and rejected proposals have
no effect on this implementation. Reported items remain unresolved.

| RFC and records | Verified | Held for document update | Rejected | Reported |
| --- | --- | --- | --- | --- |
| [9110](https://errata.rfc-editor.org/search/?rfc_number=9110&presentation=records) | 7105, 7109, 7138, 7306, 7419, 8268 | — | 7107, 7530, 7599, 7870, 8138, 8459, 9162, 9164 | — |
| [9112](https://errata.rfc-editor.org/search/?rfc_number=9112&presentation=records) | 7744, 8284 | — | 7214, 7633, 9284 | — |
| [3986](https://errata.rfc-editor.org/search/?rfc_number=3986&presentation=records) | 2525, 7590 | 2033, 2624, 2933, 4547, 4789, 4942, 5428 | 1783, 2717, 3330, 4293, 4393, 4394, 7019, 8442 | 9147 |
| [1035](https://errata.rfc-editor.org/search/?rfc_number=1035&presentation=records) | 562, 563, 2130, 5728, 6264, 6463, 6464, 6465, 6466, 6601, 7424, 7587 | 1813, 2646, 2691, 3230, 3421, 3691, 4227, 5463, 5626, 5915, 5974, 5975, 6260, 6261, 6262, 8101 | 4226 | — |
| [2181](https://errata.rfc-editor.org/search/?rfc_number=2181&presentation=records) | — | — | 6446 | — |
| [4343](https://errata.rfc-editor.org/search/?rfc_number=4343&presentation=records) | 2647 | 5112, 6361, 7290 | 119 | — |
| [5890](https://errata.rfc-editor.org/search/?rfc_number=5890&presentation=records) | 4695, 4696, 7291 | 4823, 4824, 5484 | — | 9026 |
| [9619](https://errata.rfc-editor.org/search/?rfc_number=9619&presentation=records) | 8426 | — | — | — |
| [6066](https://errata.rfc-editor.org/search/?rfc_number=6066&presentation=records) | 3283, 4817 | — | — | 5658 |
| [8447](https://errata.rfc-editor.org/search/?rfc_number=8447&presentation=records) | — | 6009 | — | — |
| [8996](https://errata.rfc-editor.org/search/?rfc_number=8996&presentation=records) | 7103, 7796 | 7769 | — | — |
| [9846](https://errata.rfc-editor.org/search/?rfc_number=9846&presentation=records) | 9040 | — | — | 9042, 9043, 9157, 9161, 9404 |
