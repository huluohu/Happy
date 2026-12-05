package core

import (
	"encoding/json"
	"strings"
)

// Instance absence is legacy, not the same wire value as explicit null/empty.
// Inspect presence before Go's optional fields can erase that distinction.
func validScheduleInstanceWire(raw []byte, schema int) bool {
	root, ok := strictScheduleObject(raw)
	if !ok {
		return false
	}
	folded := map[string]json.RawMessage{}
	for k, v := range root {
		key := strings.ToLower(k)
		if _, exists := folded[key]; exists {
			return false
		}
		folded[key] = v
	}
	check := func(raw json.RawMessage, receipt bool) bool {
		obj, ok := strictScheduleObject(raw)
		if !ok {
			return false
		}
		for key, value := range obj {
			if strings.EqualFold(key, "instanceId") {
				var id string
				if key != "instanceId" || schema != 3 || json.Unmarshal(value, &id) != nil || id == "" || !validScheduleInstance(id, 3) {
					return false
				}
			}
			if strings.EqualFold(key, "removal") {
				if !receipt || key != "removal" || schema != 3 {
					return false
				}
				fields, ok := strictScheduleObject(value)
				if !ok || len(fields) != 1 {
					return false
				}
				revision, ok := fields["revision"]
				if !ok {
					return false
				}
				var n uint64
				if json.Unmarshal(revision, &n) != nil || n == 0 {
					return false
				}
			}
		}
		return true
	}
	var items map[string]json.RawMessage
	if json.Unmarshal(folded["items"], &items) != nil {
		return false
	}
	for _, item := range items {
		if !check(item, false) {
			return false
		}
	}
	for _, name := range []string{"runs", "receipts"} {
		var records []json.RawMessage
		if json.Unmarshal(folded[name], &records) != nil {
			return false
		}
		for _, record := range records {
			if !check(record, name == "receipts") {
				return false
			}
		}
	}
	return true
}

// Nonlegacy identities identify one named incarnation. Retained removal
// evidence cannot coexist with that same live incarnation. Missing historical
// evidence is not reconstructed; legacy histories stay explicitly unassigned.
func validScheduleInstanceReferences(d schedulerDisk) bool {
	names := map[string]string{}
	bind := func(id, name string) bool {
		if id == "" {
			return true
		}
		if old, ok := names[id]; ok && old != name {
			return false
		}
		names[id] = name
		return true
	}
	for name, item := range d.Items {
		if !bind(item.InstanceID, name) {
			return false
		}
	}
	for _, run := range d.Runs {
		if !bind(run.InstanceID, run.Name) {
			return false
		}
	}
	removed := map[string]uint64{}
	key := func(id, name string) string {
		if id == "" {
			return "legacy:" + name
		}
		return "instance:" + id
	}
	for _, r := range d.Receipts {
		if !bind(r.InstanceID, r.Spec.Name) {
			return false
		}
		if r.Removal != nil {
			identity := key(r.InstanceID, r.Spec.Name)
			if _, exists := removed[identity]; exists {
				return false
			}
			removed[identity] = r.Version
		}
	}
	for name, item := range d.Items {
		if _, exists := removed[key(item.InstanceID, name)]; exists {
			return false
		}
	}
	// Removal requires settled work. A retained legacy removal also rules out
	// same-name legacy unsettled work: removal checked it, and later creations
	// receive fresh IDs. This does not assign legacy history to a new instance.
	for _, run := range d.Runs {
		if run.Status == "running" || run.Status == "unknown" {
			if _, exists := removed[key(run.InstanceID, run.Name)]; exists {
				return false
			}
		}
	}
	for _, r := range d.Receipts {
		if version, ok := removed[key(r.InstanceID, r.Spec.Name)]; ok && r.Removal == nil && r.Version >= version {
			return false
		}
	}
	return true
}
