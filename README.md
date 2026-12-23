# go-ota

Go libraries for remote file and application management on a UICC. Compile
a script once, send it in an SCP80 secured packet or an SCP81 HTTP session,
and inspect the card's receipt and APDU results separately. The in-memory
card uses the same scripts, packets, and TLS connections as the caller.

## Build and try it

Use Go 1.26 or newer. Go resolves `go-uicc`, `go-gp-card`, `go-tls-psk`,
and `go-sms` at pinned published revisions. These four modules and the
standard library are the complete Go dependency set.

```sh
CGO_ENABLED=0 go build ./...
go test -run '^Example$' -v .
```

[The executable example](example_test.go) provisions a synthetic USIM,
changes EF_HPPLMN from `06` to `07`, verifies the secured receipt, and
compares the new EF against the requested value. The receipt contains both
the original and the new image.

| Package | Start here |
| --- | --- |
| [scp80](scp80) | `SealCommand`, `OpenCommand`, `SealResponse`, `OpenResponse` and the `Crypter` interface |
| [script](script) | `New`, `Parse`, `ParseResponse` and `Results` for compact and expanded scripts |
| [rfm](rfm) | `ReadEF`, `UpdateEF`, `SafeUpdateEF`, `AuditReadBatch` and `SteeringOfRoamingUpdate` |
| [ram](ram) | `LoadAndInstall`, `Delete`, status queries, `StoreData` and wrapped key set changes |
| [smspp](smspp) | `CapacityFor`, `Deliver`, `EnvelopeSMSPP`, `DeliverReport`, `Submit` and reassembly |
| [push](push) | `PushCommand` and profile-specific `Trigger.Encode` and `Parse` |
| [scp81](scp81) | HTTP `Message`, `Profile`, incremental `Decoder`, `Server` and `Agent` |
| [vcard](vcard) | `New`, `Transmit`, `Download`, `Resume`, `Requests` and `Agent` on a `go-uicc/sim` filesystem |
| [cmd/ota](cmd/ota) | Offline hex trace and packet tool |

## SMS-PP delivery and recovery

1. Choose the application's TAR, a provisioned key version and the next
   counter for that domain and version. Reserve the counter durably before
   sending. All TARs using that pair share the counter. A lost receipt or
   failed APDU can still consume it.
2. Marshal the script and call `smspp.CapacityFor` with its byte length and
   the intended header. The returned `ScriptBudget` includes the entire
   script template. For SPI `1619`, AES and an eight-byte CC, the one-SM
   script budget is **98 bytes**. Use that budget in `ram.LoadAndInstall`
   to split a CAP into independently protected scripts. The default is
   expanded definite length. Set `InstallParams.Compact` for one command
   and GET RESPONSE per packet, or `Indefinite` for an SGP.02 session.
3. Seal with `scp80.SMSPP` and pass the packet directly to `smspp.Deliver`.
   The bearer adds the user data header (UDH). `EnvelopeSMSPP` wraps each
   TPDU for a terminal link. Use `card.NewSession` with `AutoGetResponse`
   and service `91xx` with FETCH and TERMINAL RESPONSE. See the
   [terminal exchange](vcard/card_test.go). DELIVER sends DCS `F6`.
   The receiver accepts uncompressed 8-bit class 2 data (`16`, `56`, `F6`).
   It ignores byte-identical retransmissions during reassembly and rejects
   conflicting copies of the same segment.
4. Decode the RP result using `ParseReport` with the actual error indicator.
   TS 31.111 V19.4.0 §7.1.1.1 maps `9000`, `6Fxx`, `62xx` and `63xx`
   to RP-ACK. For `9300`, the terminal retries or sends RP-ERROR with
   toolkit busy (`D4`). `ExtractPoRFromDeliverReport` also tolerates
   legacy RP-ERROR `D5` reports carrying user data. For PoR status `0B`,
   collect the separate MO SMS-SUBMITs and use `ExtractPoRFromSubmit`.
   Verify **each** receipt against the original header and keys.
   Bare errors `01`, `05`, `06`, `09` and `0A` have `Authenticated == false`.
   An unauthenticated error or missing receipt leaves execution uncertain.
5. For a successful authenticated receipt, inspect the application result.
   Check the executed count when present, `Failure`, all status words and
   returned data. `rfm.ParseEvidence` does this for a safe update. Compare
   `After.Drift` with the intended value. `Rollback` builds a separate write
   of the original bytes. Re-read before restoring so a concurrent update
   is not overwritten.

For an A/B key rotation, add B under A, probe B using its own counter, then
replace A. When a PUT KEY receipt goes missing, probe the expected new set
before deciding how to recover. Verify a replacement receipt using the
transport keys from **before** the change. The
[rotation tests](vcard/management_test.go) cover a dropped receipt and
reuse of a retired version.

## HTTP administration

`Profile.Marshal` and `Profile.Parse` operate on a single HTTP/1.1 message
without a socket. `Decode` also returns the consumed length. `Decoder.Feed`
accepts fragments. On `ErrNeedMore`, provide more bytes. On `ErrContinue`,
validate the pending request for the session, send `100 Continue` if
accepted, then continue reading the body. Use `Feed(nil)` to drain buffered
messages. The session adapters handle this exchange automatically.

The agent accepts up to eight interim `1xx` responses per POST, including
unsolicited `100` and `103`. With `ExpectContinue` enabled, it sends the
body on `100 Continue` or when `ContinueTimeout` expires (one second by
default). Other interim responses leave the timer running. An earlier
final response cancels the pending send.

| Card POST | Server reply | Next action |
| --- | --- | --- |
| Initial POST, possibly resuming | `200` with a script and next URI | Execute and POST the result to that URI |
| Result or initial POST | `204` with a next URI | Send a fresh empty POST there |
| Any valid POST | `200` with a script and no next URI | Execute once and finish without another POST |
| Any valid POST | `204` with no next URI | Finish |

Use `Server.ServePSK` and `Agent.RunPSK` with raw connections and
`go-tls-psk` configurations. Both own and close the connection. For an
external TLS terminator, pass an authenticated stream and its transport
`Principal` to `Serve`. `Serve` and `Agent.Run` borrow their connections.
Set deadlines or a cancellable context. The handler must bind `From`,
`Host`, URI and target to the authenticated principal and authorize every
request, including resumed requests. Keep the same agent and peer when
retrying an interrupted POST. The server must recognize a repeated result.
The [reconnection test](scp81/recovery_test.go) drops the acknowledgement,
establishes a new TLS connection and checks that the agent resends the
result with `X-Admin-Resume` without executing the script twice. The caller
chooses the retry schedule. A closing connection cannot carry a next URI.

The HTTP exchange follows GlobalPlatform Amendment B v1.1.3. The built-in
transport uses TLS 1.2 PSK. Amendment B v1.2 adds DNS resolution and TLS 1.3.
This library supports the optional v1.2 DNS trigger fields. Resolution and
TLS 1.3 require an external implementation.

The zero profile sends Content-Length for bodies and accepts either
framing. `Profile{Chunked: true}` sends chunks. `Profile{SGP02: true}`
requires chunked bodies, an ISD-R agent ID and indefinite scripts. Use
`ISDRFrom`, `ISDRIdentity` and `script.Indefinite`. The virtual card enables
`Profile.ReportUnknownTemplate` to report an unknown command tag without
executing the payload. This receive option leaves outbound validation
unchanged. RFM commands require a target AID. See
[the TCP/TLS sessions](scp81/session_test.go) and
[the SMS-triggered card session](vcard/agent_test.go).

## Simulator and trust boundaries

- Give `vcard.New` a populated `sim.Card` and use the returned card for
  terminal traffic. Each domain owns its routes, AES key sets, counters,
  DGI values and registry. A private CAT front end avoids re-entering the
  filesystem during ENVELOPE. `Download` bypasses the TPDU and CAT steps
  and returns a raw report and any MO TPDUs directly.
- Early Response interrupts the script. After delivering the receipt from
  `Download`, call `Card.Resume(ctx)` to run the remaining commands once.
  A subsequent command also resumes them automatically. `Reset` discards
  suspended work. In an ENVELOPE flow, the terminal must complete GET
  RESPONSE and fetch every SEND SHORT MESSAGE carrying the receipt first.
  When SCP81 requests a result POST, the route stays reserved until the
  server acknowledges it. Reuse the same agent after a transport failure
  to retry the POST, or reset the card to abandon suspended work.
- `Reset` preserves installed state and counters. State is in memory only.
  CAP loading checks components, block ordering and the load digest. The
  simulator models the registry and management commands. It does not run
  applet bytecode, dial a modem or provide an SMS gateway.
- RFM uses the simulator's SELECT, READ BINARY, UPDATE BINARY, READ RECORD
  and UPDATE RECORD commands. Provision `Domain.RFM` as a
  `map[aid.TAR]vcard.RFMRoute`. Each route's `App` is the HTTP target
  AID. Set `ADF` to the file application's AID for an isolated application
  tree, or leave it empty for the shared MF. The terminal keeps its own
  selection and pending GET RESPONSE. The RFM executor does not implement
  INCREASE, ACTIVATE FILE, DEACTIVATE FILE or SEARCH RECORD. File creation,
  resizing, deletion and PIN management are outside the script compilers.
- A valid authenticated HTTPS trigger appears in `Card.Requests()`. A
  malformed trigger consumes its authenticated counter and queues nothing.
  The security layer still reports success when a receipt is requested.
  For an unknown script template on an authorized HTTP route, inspect the
  Bad Format TLV even if the script status is `ok`. Apply local
  destination and credential policy, create `Card.Agent`, and supply the
  connection. DNS parameters require `push.AmendBv12` on both ends. The
  agent checks the trigger's key reference against a provisioned TLS DEK
  and pins any supplied PSK identity for `RunPSK`. Only one session may
  run per domain. Create a new agent after a reset.
- `Inspect` and CLI `dissect` expose untrusted framing. Check the security
  policy, expected algorithms, tag length, authenticated flag and counters
  separately from decoding. CRC provides error detection only. Use separate
  KIc and KID keys, or implement `scp80.Crypter` for protected key storage.
  Implement `scp80.AlgorithmCrypter` to supply implicit algorithm IDs.
  TS 31.115 V19.0.0 §2 reference [9] specifically cites TS 102 225 V17.0.0.
  This library follows the Release 19 packet profile. Release 18 deprecated
  triple DES, which requires `LegacyOptIn`. See
  [profile choices and limits](docs/standards.md).

## Offline trace tool

Build `ota` and run the following synthetic round trip. Packet fields and
traces are hexadecimal. Each SMS segment occupies one line. Keys are read
from the environment. Keep real key material and decoded subscriber data
out of command histories and logs.

```sh
CGO_ENABLED=0 go build -o ota ./cmd/ota
export OTA_KIC_KEY=000102030405060708090a0b0c0d0e0f
export OTA_KID_KEY=101112131415161718191a1b1c1d1e1f

packet=$(./ota seal command -tar b00140 -cntr 1 aa07220500b0000001)
./ota seal deliver -address +12025550123 "$packet" |
  ./ota dissect deliver -raw | ./ota open command -raw | ./ota dissect rfm

por=$(./ota seal por -sent "$packet" ab088001012303069000)
./ota seal ack "$por" | ./ota dissect ack -raw |
  ./ota open por -sent "$packet" -raw | ./ota dissect rfm-response
unset OTA_KIC_KEY OTA_KID_KEY
```

The first pipeline decodes READ BINARY with Le 1. The second returns `06`
and SW `9000`. `open -raw` requires authentication and, for receipts, status
`00`. `dissect deliver -raw` only extracts the packet. Run `./ota -h` for
the full list, including `ram`, `push`, `envelope` and plaintext `scp81`.

## Verification

```sh
gofmt -l .
go build ./...
go test ./... -count=1
go test -race -count=1 ./...
CGO_ENABLED=0 go test -count=1 ./...
go vet ./...
GOOS=linux GOARCH=386 go vet ./...
$HOME/go/bin/staticcheck ./...
$HOME/go/bin/golangci-lint run ./...
go test -tags=mutation -v -run TestMutations .
FUZZTIME=2s scripts/fuzz.sh
```

The [CI workflow](.github/workflows/ci.yml) runs a two-second smoke test
for each native fuzz target. Increase `FUZZTIME` for longer local runs.
Until the `go-gp-card` pin is published, a standalone checkout lacks the
sibling directory needed to run the Go steps.

With a sibling `pycrate` checkout, `go test` also runs the structural
oracle automatically. Set `PYCRATE_DIR` to a different checkout root or
set `OTA_REQUIRE_PYCRATE=1` to fail when the oracle is missing.
Python 3 loads `pycrate_mobile/TS31115.py`
with bytecode writes disabled. The test reassembles one- and three-segment
commands and responses, checks all five bare error receipts, compares the
decoded fields and regenerates the lengths.
Independent packet vectors cover the cryptography. The mutation test uses
temporary Go build overlays and requires each changed behavior to fail its
selected test. No source file is rewritten.

[MIT license](LICENSE)
