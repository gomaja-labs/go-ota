//go:build mutation

package ota_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestMutations applies one reversible Go build overlay at a time. A
// compile error, timeout, missing test or unrelated failure never counts
// as detection. The working sources stay unchanged.
func TestMutations(t *testing.T) {
	for _, m := range []struct{ name, file, from, to, test string }{
		{"response-udh", "scp80/binding.go", "0x71, 0", "0x70, 0", "TestSMSVectors"},
		{"whole-block", "scp80/packet.go", "%p.block) % p.block", "%p.block)", "TestSMSVectors"},
		{"header-length", "scp80/packet.go", "13, 6", "12, 6", "TestSMSVectors"},
		{"counter-maximum", "scp80/header.go", "1<<40 - 1", "1<<39 - 1", "TestUnauthenticated"},
		{"status-reserved", "scp80/header.go", "s <= ViaUSSD", "s <= ViaUSSD+1", "TestPolicy"},
		{"reserved-input", "scp80/packet.go", "h.SPI[0] &= 0x1f", "h.SPI[0] &= 0x3f", "TestReservedInput"},
		{"provider-length", "scp80/crypto.go", "len(tag) != n", "len(tag) > n", "TestProviderContract"},
		{"bare-counter", "scp80/packet.go", "case CheckFailed, CipherError,", "case CounterLow, CheckFailed, CipherError,", "TestBareErrorStatusSet"},
		{"bare-pcntr", "scp80/packet.go", "[6]byte(body) == [6]byte{}", "[5]byte(body) == [5]byte{}", "TestBareErrorStatusSet"},
		{"bare-with-keys", "scp80/packet.go", "c == nil && bareError(status)", "bareError(status)", "TestBareErrorStatusSet"},
		{"unused-kic", "scp80/header.go", "a = 0\n", "a = 1\n", "TestUnusedFields"},
		{"unused-kid", "scp80/header.go", "b = 0\n", "b = 2\n", "TestUnusedFields"},
		{"unused-padding", "scp80/packet.go", "if p.block == 0 {", "if p.block < 0 {", "TestUnusedFields"},
		{"unused-por", "scp80/header.go", " || h.SPI.Submit()", "", "TestNoPoROptions"},
		{"no-por-receive", "scp80/packet.go", "h.SPI[1] = 0", "h.SPI[1] = 4", "TestNoPoROptions"},
		{"decrypted-copy", "scp80/packet.go", "defer clear(plain)", "defer clear(plain[:len(plain)-1])", "TestDecryptScratchLifetime"},
		{"compact-order", "script/response.go", "a.SW.SW1(), a.SW.SW2()}, a.Data", "a.SW.SW2(), a.SW.SW1()}, a.Data", "TestFormats"},
		{"action-order", "script/script.go", "i != 1 || !v.chain", "i != 0 || !v.chain", "TestActions"},
		{"mask", "script/script.go", "(got^want)&mask", "(got^want)|mask", "TestMalformed"},
		{"premature-end", "script/script.go", "len(rest) > 2", "len(rest) > 3", "TestPrematureEOC"},
		{"compact-get-data", "script/compact.go", "return len(b) == 5", "return true", "TestCompactDualCase"},
		{"compact-status", "script/compact.go", "b[0] != 0x80 || len(b) == 5", "b[0] != 0x80", "TestCompactDualCase"},
		{"compact-case-four", "script/compact.go", "len(a.Data) == 0 && a.Le > 0", "a.Le > 0", "TestCompactDualCase"},
		{"early-response", "rfm/rfm.go", "opts = refresh[0]\n\t}\n\treturn b.EarlyResponse().Refresh(opts)", "opts = refresh[0]\n\t}\n\treturn b.Refresh(opts)", "TestSafe"},
		{"rollback-source", "rfm/audit.go", "n, e.Before.Raw)", "n, e.After.Raw)", "TestSafe"},
		{"audit-path", "rfm/audit.go", "f.Path = slices.Clone(f.Path)", "f.Path = f.Path[:]", "TestAuditPathOwnership"},
		{"load-limit", "ram/load.go", "3+objectSize(size)", "2+objectSize(size)", "TestBlockLimit"},
		{"load-number", "ram/load.go", "cmd.Load(b.Number,", "cmd.Load(b.Number+1,", "TestLoadAndInstall"},
		{"put-key-length", "ram/ram.go", "r.MACLength = 8", "r.MACLength = 7", "TestKeyPolicy"},
		{"chained-key", "ram/ram.go", " || r.AllowChaining", "", "TestKeyPolicy"},
		{"budget", "smspp/capacity.go", "capacity-10", "capacity-9", "TestPlanner"},
		{"command-udh", "smspp/smspp.go", "byte = 0x70", "byte = 0x72", "TestBoundaries"},
		{"originator", "smspp/reassemble.go", "address != c.address || ", "", "TestCollectorOwnership"},
		{"destination", "smspp/reassemble.go", "address = p.DA", "address = p.OA", "TestSubmitAddress"},
		{"sms-class", "smspp/reassemble.go", "p.DCS.Class() != tpdu.MClass2", "p.DCS != tpdu.DcsUSIMDataDownload", "TestDownloadDCS"},
		{"sms-compressed", "smspp/reassemble.go", "p.DCS.Compressed() || p.DCS.Class()", "p.DCS.Class()", "TestDownloadDCS"},
		{"sms-retry", "smspp/reassemble.go", "!bytes.Equal(c.wire[i], wire)", "bytes.Equal(c.wire[i], wire)", "TestDuplicateSegments"},
		{"sms-conflict", "smspp/reassemble.go", "!bytes.Equal(c.wire[i], wire)", "!bytes.Equal(c.parts[i], data)", "TestDuplicateSegments"},
		{"dns-profile", "push/push.go", "p.Version != AmendBv12", "p.Version == AmendBv12", "TestTrigger"},
		{"trigger-key-order", "push/push.go", "2, s.KeyVersion, s.KeyID", "2, s.KeyID, s.KeyVersion", "TestTrigger"},
		{"protocol-name", "scp81/message.go", "X-Admin-Protocol", "X-Admin-Protcol", "TestHeaders"},
		{"ambiguous-frame", "scp81/decoder.go", `cl != "" && te != "" || `, "", "TestFraming"},
		{"no-content", "scp81/message.go", `b.WriteString("HTTP/1.1 204 No Content\r\n")`, `b.WriteString("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n")`, "TestHeaders"},
		{"resume", "scp81/agent.go", "req.Resume = true", "req.Resume = false", "TestResumeAfterInterruption"},
		{"http-ascii", "scp81/decoder.go", "len(got) == len(ascii) && ", "", "TestControlFieldGrammar"},
		{"interim-class", "scp81/message.go", "code >= 100 && code < 200", "code == 100", "TestInterimFraming"},
		{"interim-limit", "scp81/agent.go", "maxInterim = 8", "maxInterim = 9", "TestAgentInterim"},
		{"switch-reply", "scp81/agent.go", "if m.Code == 101 {", "if m.Code == 999 {", "TestAgentInterim"},
		{"handler-bad-request", "scp81/session.go", "case 400:", "case 401:", "TestHandlerRejection"},
		{"handler-forbidden", "scp81/session.go", "case 403:", "case 402:", "TestHandlerRejection"},
		{"chunk-ending", "scp81/chunk.go", "maxOverhead {\n\t\t\t\t\treturn ErrLimit", "maxOverhead+2 {\n\t\t\t\t\treturn ErrLimit", "TestChunkFramingBudget"},
		{"continue-timeout", "scp81/agent.go", "timeout = time.Second", "timeout = 2 * time.Second", "TestContinueTimeout"},
		{"continue-on-hints", "scp81/agent.go", "awaitContinue && m.Code == 100", "awaitContinue && m.Code == 103", "TestContinueInterim"},
		{"early-final-headers", "scp81/session.go", "stopAtFinalHeaders && x.state.m.Code >= 200", "stopAtFinalHeaders && x.state.m.Code > 200", "TestContinueInterim"},
		{"interim-reset", "scp81/agent.go", "return x.readReply(false, &remaining)", "remaining = maxInterim\n\treturn x.readReply(false, &remaining)", "TestContinueFailures"},
		{"counter-gap", "vcard/download.go", "h.CNTR != r.sd.counters[v]+1", "h.CNTR != r.sd.counters[v]+2", "TestCounterScopeAndPoR"},
		{"overflow-status", "vcard/download.go", "scp80.ViaSubmit, nil", "scp80.MoreTime, nil", "TestReportOverflow"},
		{"chain-reset", "vcard/execute.go", "persistent: step == script.FirstPersistent", "persistent: step == script.First", "TestChainAndReset"},
		{"compact-load", "vcard/execute.go", "r.chain.compact && r.chain.loading != nil", "false", "TestCompactLoadContext"},
		{"terminal-continuation", "vcard/file.go", "c.pending = p\n", "c.pending = nil\n", "TestTerminalContinuationSurvivesRFM"},
		{"truncated-fcp", "vcard/file.go", "out.SW = 0x62f1", "out.SW = 0x6200", "TestExpandedTruncatedFCP"},
		{"selection-scope", "vcard/file.go", "a.P1 = 9", "a.P1 = 0", "TestApplicationSelectionScope"},
		{"cap-state", "vcard/load.go", "State: registry.Selectable", "State: registry.Installed", "TestLoadInstallAndDelete"},
		{"key-inventory", "vcard/key.go", "0xc0, []byte{k.ID(), v", "0xc0, []byte{v, k.ID()", "TestABRotationDroppedReceipt"},
		{"agent-target", "vcard/agent.go", "m.Target != r.app", "m.Target == r.app", "TestTriggerToTLS"},
		{"trigger-version", "vcard/agent.go", "sec.KeyVersion != byte(dek.Version) || ", "", "TestTriggerKeyAssociation"},
		{"rfm-adf", "vcard/file.go", "apdu.SelectAID(r.adf)", "apdu.SelectAID(r.app)", "TestRFMApplicationScope"},
		{"rfm-app", "vcard/agent.go", "m.Target != r.app", "m.Target != r.adf", "TestRFMApplicationScope"},
		{"rfm-scope", "vcard/card.go", "adf != target.ADF", "adf == target.ADF", "TestRFMProvisioning"},
		{"trigger-format", "vcard/download.go", "push.Parse(cmd.Data, r.sd.profile); e == nil", "push.Parse(cmd.Data, r.sd.profile); e != nil", "TestMalformedPushReceipt"},
		{"admin-format", "vcard/agent.go", "failure(format, 1, script.BadFormat, 1)", "failure(format, 1, script.BadFormat, 2)", "TestAdminBadFormat"},
		{"sms-unknown", "vcard/execute.go", "failure(f, 1, script.BadFormat, 1)", "failure(f, 1, script.BadFormat, 2)", "TestSMSTemplateErrorCodes"},
		{"sms-no-length", "vcard/execute.go", "failure(f, 1, script.BadFormat, 3)", "failure(f, 1, script.BadFormat, 2)", "TestSMSTemplateErrorCodes"},
		{"status-criteria", "vcard/status.go", "case 0x4f, 0x5c,", "case 0x53, 0x4f, 0x5c,", "TestStatusOptionalCriteria"},
		{"isd-r-format", "vcard/agent.go", "a.Profile.ReportUnknownTemplate = true", "a.Profile.ReportUnknownTemplate = false", "TestISDRUnknownTemplate"},
		{"response-before-refresh", "vcard/execute.go", "busy, onError = tail.busy, tail.onError", "busy, onError = c.busy, tail.onError", "TestEarlyResponseSubmission"},
		{"early-error-action", "vcard/execute.go", "if !busy && len(onError.Value) > 0", "if !c.busy && len(onError.Value) > 0", "TestEarlyResponseErrorAction"},
		{"unused-cipher-route", "vcard/download.go", "SPI: f.SPI, KIc: f.KIc", "SPI: scp80.SPI{0x16, 9}, KIc: f.KIc", "TestUnusedCipherKeyRoute"},
		{"cli-status", "cmd/ota/main.go", `"status": fmt.Sprintf("%02X", r.Status)`, `"status": fmt.Sprintf("%02X", r.Status+1)`, "TestCommandAndReceipt"},
	} {
		t.Run(m.name, func(t *testing.T) {
			file, err := filepath.Abs(m.file)
			if err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(string(b), m.from); n != 1 {
				t.Fatalf("expected one edit site in %s, got %d", m.file, n)
			}
			temp, err := os.MkdirTemp(".", ".mutation-*")
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := os.RemoveAll(temp); err != nil {
					t.Error(err)
				}
			}()
			change, err := filepath.Abs(filepath.Join(temp, "replacement.go"))
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(change, bytes.Replace(b, []byte(m.from), []byte(m.to), 1), 0600); err != nil {
				t.Fatal(err)
			}
			config, err := json.Marshal(map[string]any{"Replace": map[string]string{file: change}})
			if err != nil {
				t.Fatal(err)
			}
			overlay := filepath.Join(temp, "overlay.json")
			if err = os.WriteFile(overlay, config, 0600); err != nil {
				t.Fatal(err)
			}
			run := exec.CommandContext(t.Context(), "go", "test", "-count=1", "-timeout=15s", "-overlay="+overlay, "-run=^"+m.test+"$", "./"+filepath.Dir(m.file))
			output, err := run.CombinedOutput()
			if err == nil {
				t.Fatalf("mutation survived %s: %s", m.test, output)
			}
			if !bytes.Contains(output, []byte("--- FAIL: "+m.test+" (")) || bytes.Contains(output, []byte("panic:")) {
				t.Fatalf("expected assertion failure in %s: %v\n%s", m.test, err, output)
			}
		})
	}
}
