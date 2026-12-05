package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestScheduleRemovalStrictPrivateInstanceEncoding(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	approveSchedule(t, g, p, spec)
	r := removalReview(t, g, p, spec.Name)
	if _, e := g.ExecuteScheduleRemoval(p, r.ID, "promote-format"); e != nil {
		t.Fatal(e)
	}
	approveSchedule(t, g, p, spec)
	raw, e := json.Marshal(g.scheduler.store.data)
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"null", "empty", "uppercase", "schema2-field", "null-removal", "duplicate-instance", "cross-name-receipt", "removed-live"} {
		t.Run(mode, func(t *testing.T) {
			var d map[string]any
			json.Unmarshal(raw, &d)
			items := d["items"].(map[string]any)
			item := items[spec.Name].(map[string]any)
			switch mode {
			case "null":
				item["instanceId"] = nil
			case "empty":
				item["instanceId"] = ""
			case "uppercase":
				item["instanceId"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
			case "schema2-field":
				d["schema"] = float64(2)
				item["instanceId"] = ""
				for _, r := range d["receipts"].([]any) {
					delete(r.(map[string]any), "removal")
				}
			case "null-removal":
				d["receipts"].([]any)[0].(map[string]any)["removal"] = nil
			case "cross-name-receipt":
				r := d["receipts"].([]any)[len(d["receipts"].([]any))-1].(map[string]any)
				r["Spec"].(map[string]any)["name"] = "different"
			case "removed-live":
				r := d["receipts"].([]any)[len(d["receipts"].([]any))-1].(map[string]any)
				r["removal"] = map[string]any{"revision": float64(1)}
			case "duplicate-instance":
				b, _ := json.Marshal(item)
				var copy map[string]any
				json.Unmarshal(b, &copy)
				copy["spec"].(map[string]any)["name"] = "different"
				items["different"] = copy
			}
			b, _ := json.Marshal(d)
			dir := t.TempDir()
			os.Chmod(dir, 0700)
			path := filepath.Join(dir, "schedules.json")
			if e := os.WriteFile(path, b, 0600); e != nil {
				t.Fatal(e)
			}
			store := openSchedulerStore(path)
			defer store.close()
			if !store.blocked {
				t.Fatalf("malformed %s accepted", mode)
			}
			got, _ := os.ReadFile(path)
			if string(got) != string(b) {
				t.Fatal("damaged evidence rewritten")
			}
		})
	}
}
