package filebrowser

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// These tests describe the proposed rename extension. They use today's DTOs and
// production validators, so unsupported rename is an assertion failure, not a
// reference to a not-yet-declared Mutation field or operation constant.
func TestFileRenameClosedContract(t *testing.T) {
	const request = `{"operation":"rename","version":1,"fileId":"f-11111111111111111111111111111111","revision":1,"name":"report.txt"}`
	var base map[string]json.RawMessage
	if err := json.Unmarshal([]byte(request), &base); err != nil {
		t.Fatal(err)
	}
	t.Run("exact-five-fields", func(t *testing.T) {
		var got Mutation
		if err := DecodeExact([]byte(request), &got); err != nil {
			t.Fatalf("valid rename request rejected: %v", err)
		}
		var roundtrip map[string]json.RawMessage
		if err := json.Unmarshal(marshal(t, got), &roundtrip); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(base, roundtrip) {
			t.Fatalf("rename fields lost or invented: %s", marshal(t, got))
		}
	})
	reject := func(t *testing.T, raw []byte) {
		t.Helper()
		out := Mutation{Operation: "trash", Version: 9, FileID: "f-" + strings.Repeat("9", 32), Revision: 3}
		prior := out
		if err := DecodeExact(raw, &out); err == nil {
			t.Fatalf("invalid rename accepted: %q", raw)
		}
		if !reflect.DeepEqual(prior, out) {
			t.Fatalf("invalid decode assigned receiver: %#v", out)
		}
	}
	for field := range base {
		for _, change := range []string{"missing", "null", "case-alias"} {
			t.Run(change+"/"+field, func(t *testing.T) {
				var changed map[string]json.RawMessage
				if err := json.Unmarshal([]byte(request), &changed); err != nil {
					t.Fatal(err)
				}
				value := changed[field]
				delete(changed, field)
				switch change {
				case "null":
					changed[field] = json.RawMessage("null")
				case "case-alias":
					changed[strings.ToUpper(field)] = value
				}
				reject(t, marshal(t, changed))
			})
		}
	}
	for _, c := range []struct{ name, raw string }{
		{"mixed-stage", strings.TrimSuffix(request, "}") + `,"stageId":"s-22222222222222222222222222222222"}`},
		{"unknown-path", strings.TrimSuffix(request, "}") + `,"path":"target"}`},
		{"duplicate", strings.TrimSuffix(request, "}") + `,"name":"other.txt"}`},
		{"escaped-duplicate", strings.TrimSuffix(request, "}") + `,"\u006eame":"other.txt"}`},
		{"trailing-json", request + " {}"},
		{"unsafe-version", strings.Replace(request, `"version":1`, `"version":9007199254740992`, 1)},
		{"unsafe-revision", strings.Replace(request, `"revision":1`, `"revision":9007199254740992`, 1)},
		{"zero-revision", strings.Replace(request, `"revision":1`, `"revision":0`, 1)},
		{"exponent", strings.Replace(request, `"version":1`, `"version":1e0`, 1)},
		{"negative-zero", strings.Replace(request, `"version":1`, `"version":-0`, 1)},
		{"name-number", strings.Replace(request, `"report.txt"`, "3", 1)},
		{"name-surrogate", strings.Replace(request, `"report.txt"`, `"\ud800"`, 1)},
		{"name-malformed-utf8", strings.Replace(request, "report.txt", string([]byte{255}), 1)},
	} {
		t.Run(c.name, func(t *testing.T) { reject(t, []byte(c.raw)) })
	}
	for _, name := range []string{"", "e\u0301.txt", "../target", `x\y`, "NUL.txt", " leading", "trailing ", "dot.", "x\x00y", "x\u2028y", "x\ufffey", strings.Repeat("a", 121), strings.Repeat("界", 81)} {
		t.Run("invalid-name/"+name, func(t *testing.T) {
			var changed map[string]json.RawMessage
			if err := json.Unmarshal([]byte(request), &changed); err != nil {
				t.Fatal(err)
			}
			changed["name"] = marshal(t, name)
			reject(t, marshal(t, changed))
		})
	}
	for _, operation := range []string{"publish", "trash", "restore"} {
		for _, name := range []string{"", "target.txt"} {
			t.Run("other-branch/"+operation+"/"+name, func(t *testing.T) {
				raw := map[string]any{"operation": operation, "version": 1, "name": name}
				if operation == "publish" {
					raw["stageId"] = "s-" + strings.Repeat("2", 32)
				} else {
					raw["fileId"] = "f-" + strings.Repeat("1", 32)
					raw["revision"] = 1
				}
				reject(t, marshal(t, raw))
			})
		}
	}
	t.Run("direct-go-union", func(t *testing.T) {
		var decoded Mutation
		if err := DecodeExact([]byte(request), &decoded); err != nil {
			t.Fatalf("valid rename request rejected: %v", err)
		}
		if !validRecord(decoded) {
			t.Fatal("direct Go validator rejected decoded valid rename")
		}
		for _, operation := range []string{"publish", "trash", "restore"} {
			t.Run(operation+"/retained-name", func(t *testing.T) {
				// Keep the decoded name without referring to a future DTO field.
				// All other fields form an otherwise-valid operation branch.
				mixed := decoded
				mixed.Operation = operation
				control := Mutation{Operation: operation, Version: decoded.Version, FileID: decoded.FileID, Revision: decoded.Revision}
				if operation == "publish" {
					mixed.StageID = "s-" + strings.Repeat("2", 32)
					mixed.FileID = ""
					mixed.Revision = 0
					control = Mutation{Operation: operation, Version: decoded.Version, StageID: mixed.StageID}
				}
				if !validRecord(control) {
					t.Fatal("valid direct Go operation control rejected")
				}
				if validRecord(mixed) {
					t.Fatal("direct Go operation accepted retained rename name")
				}
			})
		}
		t.Run("rename/mixed-stage", func(t *testing.T) {
			mixed := decoded
			mixed.StageID = "s-" + strings.Repeat("2", 32)
			if validRecord(mixed) {
				t.Fatal("direct Go rename accepted stage branch field")
			}
		})
	})
}

// Build complete, digest-bound histories without using the disk validator under
// test. Each step has a distinct original receipt, plan and execute-key hash.
func renameHistoryFixture(t *testing.T) (*diskImage, func(string, string, string, Item, *Item)) {
	t.Helper()
	legacy, _, _ := renameDiskFixture(t, "rename-case-only")
	d := cloneDisk(legacy)
	d.CatalogVersion = 0
	d.Records = []diskRecord{}
	d.Receipts = []diskReceipt{}
	appendCommit := func(owner, epoch, operation string, after Item, before *Item) {
		t.Helper()
		n := d.CatalogVersion + 1
		p := Plan{Operation: operation, StoreID: d.StoreID, IdentityVersion: 7, Version: d.CatalogVersion, Before: before, After: after}
		if operation == "publish" {
			p.StageID = ptr(fmt.Sprintf("s-%032x", n))
		}
		// Canonical tuple order is independent of PlanDigest, which is tested by
		// the shared vectors. Here it only supplies authenticated fixture data.
		canonical := `{"operation":` + string(marshal(t, p.Operation)) + `,"storeId":` + string(marshal(t, p.StoreID)) + `,"identityVersion":7,"version":` + fmt.Sprint(p.Version) + `,"before":` + string(marshal(t, p.Before)) + `,"after":` + string(marshal(t, p.After)) + `,"stageId":` + string(marshal(t, p.StageID)) + `}`
		sum := sha256.Sum256([]byte(canonical))
		r := Receipt{ID: fmt.Sprintf("r-%032x", n), PlanID: fmt.Sprintf("p-%032x", n), Operation: operation, StoreID: d.StoreID, IdentityVersion: 7, StageID: p.StageID, PlanDigest: hex.EncodeToString(sum[:]), FileID: after.ID, BaseVersion: p.Version, ResultVersion: ptr(n), Before: before, After: after, Status: "committed", RecordedAt: legacy.Receipts[0].Receipt.RecordedAt}
		d.Receipts = append(d.Receipts, diskReceipt{Owner: owner, Epoch: epoch, KeyHash: fmt.Sprintf("%064x", n), Receipt: r})
		if operation == "publish" {
			d.Records = append(d.Records, diskRecord{Owner: owner, Epoch: epoch, Blob: BlobID(fmt.Sprintf("b-%032x", n)), Item: after})
		} else {
			for i := range d.Records {
				if d.Records[i].Item.ID == after.ID {
					d.Records[i].Item = after
				}
			}
		}
		if operation == "rename" {
			d.Schema = 2
		}
		d.CatalogVersion = n
		d.Generation = n + 2
	}
	return &d, appendCommit
}

func TestFileRenameHistoricalNames(t *testing.T) {
	legacy, _, _ := renameDiskFixture(t, "rename-case-only")
	owner, epoch := legacy.Records[0].Owner, legacy.Records[0].Epoch
	a := legacy.Records[0].Item
	a.Name = "occupied.txt"
	b := a
	b.ID = "f-" + strings.Repeat("a", 32)
	b.Name = "spare.txt"
	check := func(t *testing.T, d *diskImage, valid bool) {
		t.Helper()
		for _, r := range d.Receipts {
			if !validReceipt(r.Receipt) {
				t.Fatal("historical name fixture contains an invalid receipt")
			}
		}
		if _, err := ValidateImage(marshal(t, d), d.StoreID); (err == nil) != valid {
			t.Fatalf("history valid=%v: %v", valid, err)
		}
	}
	for _, operation := range []string{"publish", "rename"} {
		t.Run("intermediate-"+operation+"-collision-hidden-by-later-rename", func(t *testing.T) {
			a, b := a, b
			d, commit := renameHistoryFixture(t)
			commit(owner, epoch, "publish", a, nil)
			before := b
			if operation == "rename" {
				commit(owner, epoch, "publish", b, nil)
				b.Revision++
			}
			b.Name = "OCCUPIED.TXT"
			if operation == "rename" {
				commit(owner, epoch, operation, b, ptr(before))
			} else {
				commit(owner, epoch, operation, b, nil)
			}
			before = b
			b.Name = "available.txt"
			b.Revision++
			commit(owner, epoch, "rename", b, ptr(before))
			check(t, d, false)
		})
	}
	t.Run("released-name-reuse-after-complete-revision-chain", func(t *testing.T) {
		a, b := a, b
		d, commit := renameHistoryFixture(t)
		commit(owner, epoch, "publish", a, nil)
		for _, step := range []struct{ operation, name string }{{"rename", "intermediate.txt"}, {"trash", "intermediate.txt"}, {"restore", "intermediate.txt"}, {"rename", "final.txt"}} {
			before := a
			a.Name = step.name
			a.Revision++
			a.Trashed = step.operation == "trash"
			commit(owner, epoch, step.operation, a, ptr(before))
		}
		b.Name = "OCCUPIED.TXT"
		commit(owner, epoch, "publish", b, nil)
		check(t, d, true)
	})
	for _, scopeChange := range []string{"owner", "epoch"} {
		t.Run("history-name-isolation/"+scopeChange, func(t *testing.T) {
			a, b := a, b
			d, commit := renameHistoryFixture(t)
			commit(owner, epoch, "publish", a, nil)
			otherOwner, otherEpoch := owner, epoch
			if scopeChange == "owner" {
				otherOwner = strings.Repeat("c", 64)
			} else {
				otherEpoch = strings.Repeat("c", 64)
			}
			b.Name = a.Name
			commit(otherOwner, otherEpoch, "publish", b, nil)
			check(t, d, true)
		})
	}
}

func TestFileRenameCurrentNames(t *testing.T) {
	legacy, _, _ := renameDiskFixture(t, "rename-case-only")
	source := legacy.Records[0]
	target := source
	target.Item.ID = "f-" + strings.Repeat("a", 32)
	target.Item.Name = "Straße.txt"
	for _, trashed := range []bool{false, true} {
		target.Item.Trashed = trashed
		d := cloneDisk(legacy)
		d.Records = append(d.Records, target)
		if nameAvailable(&d, source.Owner, source.Epoch, source.Item.ID, "STRASSE.TXT") {
			t.Fatalf("current record collision ignored, trashed=%v", trashed)
		}
		for _, scopeChange := range []string{"owner", "epoch"} {
			isolated := cloneDisk(d)
			if scopeChange == "owner" {
				isolated.Records[1].Owner = strings.Repeat("c", 64)
			} else {
				isolated.Records[1].Epoch = strings.Repeat("c", 64)
			}
			if !nameAvailable(&isolated, source.Owner, source.Epoch, source.Item.ID, "STRASSE.TXT") {
				t.Fatalf("record collision crossed %s scope", scopeChange)
			}
		}
	}
	if !nameAvailable(&legacy, source.Owner, source.Epoch, source.Item.ID, "report.txt") {
		t.Fatal("source record blocked its own case-only rename")
	}
	// The retained publish name is available once its current record is gone.
	legacy.Records = []diskRecord{}
	if !nameAvailable(&legacy, source.Owner, source.Epoch, source.Item.ID, source.Item.Name) {
		t.Fatal("historical receipt reserved a released name")
	}
}

func TestFileRenameDigest(t *testing.T) {
	count := 0
	for _, fixture := range readContracts(t).Digests {
		if fixture.Plan.Operation != "rename" {
			continue
		}
		count++
		t.Run(fixture.Name, func(t *testing.T) {
			sum := sha256.Sum256([]byte(fixture.Canonical))
			if hex.EncodeToString(sum[:]) != fixture.Digest || fixture.Plan.Digest != fixture.Digest {
				t.Fatal("proposed canonical vector is internally inconsistent")
			}
			p := copyPlan(fixture.Plan)
			if got, err := PlanDigest(p); err != nil || got != fixture.Digest {
				t.Fatalf("rename digest: %q, %v", got, err)
			}
			if err := DecodeExact(marshal(t, p), &Plan{}); err != nil {
				t.Fatalf("valid rename plan rejected: %v", err)
			}
			for _, side := range []string{"before", "after"} {
				t.Run("authenticate-"+side+"-name", func(t *testing.T) {
					q := copyPlan(p)
					if side == "before" {
						q.Before.Name += "x"
					} else {
						q.After.Name += "x"
					}
					got, err := PlanDigest(q)
					if err != nil || got == p.Digest {
						t.Fatalf("valid name change was not authenticated: %q %v", got, err)
					}
					if DecodeExact(marshal(t, q), &Plan{}) == nil {
						t.Fatal("name tampering retained old digest")
					}
					q.Digest = got
					if err = DecodeExact(marshal(t, q), &Plan{}); err != nil {
						t.Fatalf("rehashed valid name change rejected: %v", err)
					}
				})
			}
			for _, c := range []struct {
				name string
				edit func(*Plan)
			}{
				{"same-name", func(q *Plan) { q.After.Name = q.Before.Name }},
				{"file-id", func(q *Plan) { q.After.ID = "f-" + strings.Repeat("9", 32) }},
				{"bytes", func(q *Plan) { q.After.Bytes++ }},
				{"sha256", func(q *Plan) { q.After.SHA256 = strings.Repeat("0", 64) }},
				{"same-revision", func(q *Plan) { q.After.Revision = q.Before.Revision }},
				{"skipped-revision", func(q *Plan) { q.After.Revision++ }},
				{"before-trashed", func(q *Plan) { q.Before.Trashed = true }},
				{"after-trashed", func(q *Plan) { q.After.Trashed = true }},
				{"both-trashed", func(q *Plan) { q.Before.Trashed = true; q.After.Trashed = true }},
				{"missing-before", func(q *Plan) { q.Before = nil }},
				{"mixed-stage", func(q *Plan) { q.StageID = ptr("s-" + strings.Repeat("2", 32)) }},
				{"revision-overflow", func(q *Plan) { q.Before.Revision = MaxSafeInteger; q.After.Revision = MaxSafeInteger }},
			} {
				t.Run("reject/"+c.name, func(t *testing.T) {
					q := copyPlan(p)
					c.edit(&q)
					if _, err := PlanDigest(q); err == nil {
						t.Fatal("invalid rename relationship hashed")
					}
					if DecodeExact(marshal(t, q), &Plan{}) == nil {
						t.Fatal("invalid rename relationship decoded")
					}
				})
			}
		})
	}
	if count != 2 {
		t.Fatalf("want both proposed rename vectors, got %d", count)
	}
}

// Construct complete publish -> rename history, rather than a final record with
// an invented catalog version. The only digest computed during fixture setup is
// a currently supported publish; rename's proposed digest comes from the corpus.
func renameDiskFixture(t *testing.T, name string) (diskImage, diskImage, diskReceipt) {
	t.Helper()
	var p Plan
	for _, f := range readContracts(t).Digests {
		if f.Name == name {
			p = copyPlan(f.Plan)
		}
	}
	if p.Before == nil {
		t.Fatal("missing rename vector")
	}
	publish := Plan{ID: "p-" + strings.Repeat("6", 32), Operation: "publish", StoreID: p.StoreID, IdentityVersion: p.IdentityVersion, Version: 0, After: *p.Before, StageID: ptr("s-" + strings.Repeat("7", 32)), ExpiresAt: p.ExpiresAt}
	digest, err := PlanDigest(publish)
	if err != nil {
		t.Fatal(err)
	}
	owner, epoch := strings.Repeat("1", 64), strings.Repeat("2", 64)
	published := diskReceipt{Owner: owner, Epoch: epoch, KeyHash: strings.Repeat("3", 64), Receipt: Receipt{ID: "r-" + strings.Repeat("8", 32), PlanID: publish.ID, Operation: "publish", StoreID: p.StoreID, IdentityVersion: p.IdentityVersion, StageID: publish.StageID, PlanDigest: digest, FileID: p.After.ID, BaseVersion: 0, ResultVersion: ptr(uint64(1)), After: publish.After, Status: "committed", RecordedAt: p.ExpiresAt}}
	renamed := diskReceipt{Owner: owner, Epoch: epoch, KeyHash: strings.Repeat("4", 64), Receipt: Receipt{ID: "r-" + strings.Repeat("4", 32), PlanID: p.ID, Operation: "rename", StoreID: p.StoreID, IdentityVersion: p.IdentityVersion, PlanDigest: p.Digest, FileID: p.After.ID, BaseVersion: 1, ResultVersion: ptr(uint64(2)), Before: p.Before, After: p.After, Status: "committed", RecordedAt: p.ExpiresAt}}
	legacy := diskImage{Schema: 1, StoreID: p.StoreID, Generation: 3, CatalogVersion: 1, Records: []diskRecord{{Owner: owner, Epoch: epoch, Blob: BlobID("b-" + strings.Repeat("9", 32)), Item: *p.Before}}, Stages: []diskStage{}, Intents: []diskIntent{}, Receipts: []diskReceipt{published}}
	current := cloneDisk(legacy)
	current.Schema = 2
	current.Generation++
	current.CatalogVersion++
	current.Records[0].Item = p.After
	current.Receipts = append(current.Receipts, renamed)
	return legacy, current, renamed
}

func TestFileRenameDiskSchema(t *testing.T) {
	legacy, current, renamed := renameDiskFixture(t, "rename-case-only")
	check := func(t *testing.T, d diskImage, valid bool) {
		t.Helper()
		raw := marshal(t, d)
		prior := append([]byte(nil), raw...)
		_, err := ValidateImage(raw, d.StoreID)
		if (err == nil) != valid {
			t.Fatalf("schema=%d catalog=%d valid=%v: %v", d.Schema, d.CatalogVersion, valid, err)
		}
		if !reflect.DeepEqual(prior, raw) {
			t.Fatal("disk validation changed input")
		}
	}
	t.Run("legacy-one-unchanged", func(t *testing.T) {
		check(t, legacy, true)
		raw, err := InitialImage(legacy.StoreID)
		if err != nil || !strings.HasPrefix(string(raw), `{"schema":1,`) {
			t.Fatalf("initial image migrated: %s %v", raw, err)
		}
		if _, err = ValidateImage(raw, legacy.StoreID); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("two-complete-history", func(t *testing.T) { check(t, current, true) })
	t.Run("two-not-applied-first-evidence", func(t *testing.T) {
		d := cloneDisk(legacy)
		d.Schema = 2
		r := renamed
		r.Receipt.Status = "not_applied"
		r.Receipt.ResultVersion = ptr(uint64(1))
		d.Receipts = append(d.Receipts, r)
		check(t, d, true)
	})
	t.Run("two-accepted-intent-first-evidence", func(t *testing.T) {
		d := cloneDisk(legacy)
		d.Schema = 2
		r := renamed
		r.Receipt.Status = "unknown"
		r.Receipt.ResultVersion = nil
		d.Intents = append(d.Intents, diskIntent{Evidence: r, Blob: d.Records[0].Blob, Successor: 2})
		check(t, d, true)
		d.Schema = 1
		check(t, d, false)
	})
	for _, schema := range []int{0, 1, 3} {
		t.Run("rename-evidence-schema/"+string(rune('0'+schema)), func(t *testing.T) {
			d := cloneDisk(current)
			d.Schema = schema
			check(t, d, false)
		})
	}
	t.Run("two-requires-rename-evidence", func(t *testing.T) {
		d := cloneDisk(legacy)
		d.Schema = 2
		check(t, d, false)
		raw, err := InitialImage(legacy.StoreID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = ValidateImage([]byte(strings.Replace(string(raw), `"schema":1`, `"schema":2`, 1)), legacy.StoreID); err == nil {
			t.Fatal("invented empty schema upgrade accepted")
		}
	})
	for _, c := range []struct {
		name string
		edit func(*diskImage)
	}{
		{"missing-publish-history", func(d *diskImage) { d.Receipts = d.Receipts[1:] }},
		{"catalog-gap", func(d *diskImage) { d.CatalogVersion++ }},
		{"record-name", func(d *diskImage) { d.Records[0].Item.Name = "forged.txt" }},
		{"record-revision", func(d *diskImage) { d.Records[0].Item.Revision++ }},
		{"record-owner", func(d *diskImage) { d.Records[0].Owner = strings.Repeat("5", 64) }},
		{"record-epoch", func(d *diskImage) { d.Records[0].Epoch = strings.Repeat("5", 64) }},
		{"receipt-digest", func(d *diskImage) { d.Receipts[1].Receipt.PlanDigest = strings.Repeat("0", 64) }},
		{"receipt-before", func(d *diskImage) { d.Receipts[1].Receipt.Before.Name = "forged.txt" }},
		{"receipt-size", func(d *diskImage) { d.Receipts[1].Receipt.After.Bytes++ }},
		{"receipt-sha", func(d *diskImage) { d.Receipts[1].Receipt.After.SHA256 = strings.Repeat("0", 64) }},
		{"receipt-trash", func(d *diskImage) { d.Receipts[1].Receipt.After.Trashed = true }},
	} {
		t.Run("malformed/"+c.name, func(t *testing.T) {
			d := cloneDisk(current)
			c.edit(&d)
			check(t, d, false)
		})
	}
	// A discarding stage can hold the writer token while unlinking. Test the
	// persisted target reservation here, without an impossible concurrent
	// Preview assertion while that transaction owns the token.
	for _, status := range []string{"reserved", "uploading", "ready", "discarding"} {
		t.Run("intent-target-reservation/"+status, func(t *testing.T) {
			d, _, r := renameDiskFixture(t, "rename-nfc-ampersand")
			d.Schema = 2
			r.Receipt.Status = "unknown"
			r.Receipt.ResultVersion = nil
			d.Intents = []diskIntent{{Evidence: r, Blob: d.Records[0].Blob, Successor: 2}}
			check(t, d, true)
			stage := Stage{ID: "s-" + strings.Repeat("a", 32), Name: "unrelated.txt", Bytes: r.Receipt.After.Bytes, Status: status, ExpiresAt: r.Receipt.RecordedAt}
			if status == "ready" || status == "discarding" {
				stage.SHA256 = ptr(r.Receipt.After.SHA256)
			}
			d.Stages = []diskStage{{Owner: r.Owner, Epoch: r.Epoch, Blob: BlobID("b-" + strings.Repeat("a", 32)), SessionHash: strings.Repeat("6", 64), Stage: stage}}
			check(t, d, true)
			d.Stages[0].Stage.Name = r.Receipt.After.Name
			check(t, d, false)
			const foldedTarget = "RÉSUMÉ & NOTES.TXT"
			if foldedTarget == r.Receipt.After.Name || ValidateName(foldedTarget) != nil || NameKey(foldedTarget) != NameKey(r.Receipt.After.Name) {
				t.Fatal("folded target fixture does not represent a distinct canonical collision")
			}
			d.Stages[0].Stage.Name = foldedTarget
			check(t, d, false)
			for _, scopeChange := range []string{"owner", "epoch"} {
				isolated := cloneDisk(d)
				if scopeChange == "owner" {
					isolated.Stages[0].Owner = strings.Repeat("c", 64)
				} else {
					isolated.Stages[0].Epoch = strings.Repeat("c", 64)
				}
				check(t, isolated, true)
			}
			// A terminal refusal remains valid even though the target is now
			// reserved. Only accepted, current intents require availability.
			d.Intents = []diskIntent{}
			r.Receipt.Status = "not_applied"
			r.Receipt.ResultVersion = ptr(uint64(1))
			d.Receipts = append(d.Receipts, r)
			check(t, d, true)
		})
	}
	t.Run("public-snapshot-version", func(t *testing.T) {
		p := fixturePlan(t)
		s := Snapshot{Schema: 1, StoreID: p.StoreID, Version: 0, Observation: "current", Items: []Item{}, Stages: []Stage{}, Receipts: []Receipt{}, Limits: Limits{FileBytes: MaxFileBytes, OwnerFiles: MaxFilesPerOwner, PayloadBytes: MaxPayloadBytes, OwnerReceipts: MaxReceiptsPerOwner}}
		for _, schema := range []int{1, 2, 3} {
			s.Schema = schema
			if err := DecodeExact(marshal(t, s), &Snapshot{}); (err == nil) != (schema < 3) {
				t.Errorf("public schema %d: %v", schema, err)
			}
		}
		s.StoreID = current.StoreID
		s.Version = current.CatalogVersion
		s.Items = []Item{current.Records[0].Item}
		s.Receipts = []Receipt{current.Receipts[0].Receipt, current.Receipts[1].Receipt}
		for _, schema := range []int{1, 2} {
			s.Schema = schema
			if err := DecodeExact(marshal(t, s), &Snapshot{}); (err == nil) != (schema == 2) {
				t.Errorf("public rename evidence schema %d: %v", schema, err)
			}
		}
	})
}
