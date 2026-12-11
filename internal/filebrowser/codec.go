package filebrowser

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"happy.local/happy/internal/jsonbound"
)

var instantPattern = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)
var timeType = reflect.TypeOf(time.Time{})
var mutationType = reflect.TypeOf(Mutation{})

func invalid() error { return errors.New("invalid file contract") }

// DecodeExact accepts only this protocol's DTO pointers. It validates raw scalar
// Unicode, exact recursive keys/presence/nullability, safe integer tokens and
// cross-field relationships before assigning a detached value to the receiver.
// It is intentionally not a decoder for legacy core records or private disk data.
func DecodeExact(raw []byte, out any) error {
	limit := MaxIndexBytes
	switch out.(type) {
	case *Item, *Stage, *Snapshot, *Plan, *Receipt, *InitPlan, *Limits, *CancelResult:
	case *ErrorResponse:
		limit = MaxErrorBytes
	case *Mutation, *ReserveRequest, *StageRequest, *PlanRequest, *ExecuteRequest, *DownloadRequest, *InitializeRequest, *InitPlanRequest, *InitExecuteRequest, *FolderCreateRequest, *FolderMoveRequest, *FolderRenameRequest, *FolderUploadRequest, *MountedMediaProposal, *FolderResumeMeta, *FolderDownloadRequest, *FolderFileMoveRequest, *FolderFileRenameRequest, *FolderFileTrashRequest:
		limit = MaxRequestBytes
	default:
		return invalid()
	}
	value := reflect.ValueOf(out)
	if value.IsNil() || len(raw) > limit || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return invalid()
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	node, err := readNode(decoder, 0)
	if err != nil {
		return invalid()
	}
	if _, err = decoder.Token(); err != io.EOF {
		return invalid()
	}
	typ := value.Elem().Type()
	if !matches(node, typ) {
		return invalid()
	}
	detached := reflect.New(typ)
	if json.Unmarshal(raw, detached.Interface()) != nil {
		return invalid()
	}
	if !validRecord(detached.Elem().Interface()) {
		return invalid()
	}
	value.Elem().Set(detached.Elem())
	return nil
}

// readNode detects duplicate keys before encoding/json can discard evidence.
func readNode(d *json.Decoder, depth int) (any, error) {
	if depth > 16 {
		return nil, invalid()
	}
	token, err := d.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return token, nil
	}
	switch delim {
	case '{':
		object := map[string]any{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return nil, err
			}
			name, ok := key.(string)
			if !ok {
				return nil, invalid()
			}
			if _, seen := object[name]; seen {
				return nil, invalid()
			}
			v, err := readNode(d, depth+1)
			if err != nil {
				return nil, err
			}
			object[name] = v
		}
		end, err := d.Token()
		if err != nil || end != json.Delim('}') {
			return nil, invalid()
		}
		return object, nil
	case '[':
		list := []any{}
		for d.More() {
			v, err := readNode(d, depth+1)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		end, err := d.Token()
		if err != nil || end != json.Delim(']') {
			return nil, invalid()
		}
		return list, nil
	default:
		return nil, invalid()
	}
}
func matches(node any, typ reflect.Type) bool {
	if typ.Kind() == reflect.Pointer {
		return node == nil || matches(node, typ.Elem())
	}
	if node == nil {
		return false
	}
	if typ == timeType {
		s, ok := node.(string)
		if !ok || !instantPattern.MatchString(s) {
			return false
		}
		_, e := time.Parse(time.RFC3339Nano, s)
		return e == nil
	}
	switch typ.Kind() {
	case reflect.Struct:
		object, ok := node.(map[string]any)
		if !ok {
			return false
		}
		fields := map[string]reflect.Type{}
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			name := strings.Split(field.Tag.Get("json"), ",")[0]
			fields[name] = field.Type
		}
		if typ == mutationType {
			op, ok := object["operation"].(string)
			if !ok {
				return false
			}
			switch op {
			case "publish":
				delete(fields, "fileId")
				delete(fields, "revision")
				delete(fields, "name")
			case "trash", "restore":
				delete(fields, "stageId")
				delete(fields, "name")
			case "rename":
				delete(fields, "stageId")
			default:
				return false
			}
		}
		if len(object) != len(fields) {
			return false
		}
		for name, t := range fields {
			v, present := object[name]
			if !present || !matches(v, t) {
				return false
			}
		}
		return true
	case reflect.Slice:
		list, ok := node.([]any)
		if !ok {
			return false
		}
		for _, v := range list {
			if !matches(v, typ.Elem()) {
				return false
			}
		}
		return true
	case reflect.String:
		_, ok := node.(string)
		return ok
	case reflect.Bool:
		_, ok := node.(bool)
		return ok
	case reflect.Int, reflect.Int64, reflect.Uint64:
		n, ok := node.(json.Number)
		if !ok {
			return false
		}
		s := string(n)
		if s == "" || len(s) > 16 || len(s) > 1 && s[0] == '0' {
			return false
		}
		for _, c := range s {
			if c < '0' || c > '9' {
				return false
			}
		}
		v, e := strconv.ParseUint(s, 10, 64)
		return e == nil && v <= MaxSafeInteger
	default:
		return false
	}
}
func validID(id, prefix string) bool {
	return strings.HasPrefix(id, prefix) && len(id) == len(prefix)+32 && lowerHex(id[len(prefix):], 32)
}
func lowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func validSize(n int64) bool { return n >= 0 && n <= MaxFileBytes }
func validItem(i Item) bool  { return validSizedItem(i, MaxFileBytes) }
func validSizedItem(i Item, ceiling int64) bool {
	return validID(i.ID, "f-") && ValidateName(i.Name) == nil && i.Bytes >= 0 && i.Bytes <= ceiling && lowerHex(i.SHA256, 64) && i.Revision > 0 && i.Revision <= MaxSafeInteger
}
func validStage(s Stage) bool { return validSizedStage(s, MaxFileBytes) }
func validSizedStage(s Stage, ceiling int64) bool {
	if !validID(s.ID, "s-") || ValidateName(s.Name) != nil || s.Bytes < 0 || s.Bytes > ceiling || s.SHA256 != nil && !lowerHex(*s.SHA256, 64) {
		return false
	}
	switch s.Status {
	case "reserved", "uploading":
		return s.SHA256 == nil
	case "ready":
		return s.SHA256 != nil
	case "discarding":
		return true
	default:
		return false
	}
}
func validLimits(l Limits) bool {
	return l.FileBytes == MaxFileBytes && l.OwnerFiles == MaxFilesPerOwner && l.PayloadBytes == MaxPayloadBytes && l.OwnerReceipts == MaxReceiptsPerOwner
}
func validBound(p Plan) bool {
	if !validID(p.StoreID, "fs-") || p.IdentityVersion > MaxSafeInteger || p.Version > MaxSafeInteger || !validItem(p.After) {
		return false
	}
	if p.Operation == "publish" {
		return p.Before == nil && p.StageID != nil && validID(*p.StageID, "s-") && p.After.Revision == 1 && !p.After.Trashed
	}
	if p.Before == nil || p.StageID != nil || !validItem(*p.Before) {
		return false
	}
	b, a := *p.Before, p.After
	if b.Revision == MaxSafeInteger || a.Revision != b.Revision+1 || b.ID != a.ID || b.Bytes != a.Bytes || b.SHA256 != a.SHA256 {
		return false
	}
	switch p.Operation {
	case "trash", "restore":
		return b.Name == a.Name && b.Trashed != a.Trashed && a.Trashed == (p.Operation == "trash")
	case "rename":
		return b.Name != a.Name && !b.Trashed && !a.Trashed
	default:
		return false
	}
}
func validPlan(p Plan) bool {
	digest, e := PlanDigest(p)
	return e == nil && validID(p.ID, "p-") && lowerHex(p.Digest, 64) && digest == p.Digest
}
func validReceipt(r Receipt) bool {
	if !validID(r.ID, "r-") || !validID(r.PlanID, "p-") || r.FileID != r.After.ID || !lowerHex(r.PlanDigest, 64) {
		return false
	}
	digest, e := PlanDigest(Plan{Operation: r.Operation, StoreID: r.StoreID, IdentityVersion: r.IdentityVersion, Version: r.BaseVersion, Before: r.Before, After: r.After, StageID: r.StageID})
	if e != nil || digest != r.PlanDigest {
		return false
	}
	switch r.Status {
	case "committed":
		return r.BaseVersion < MaxSafeInteger && r.ResultVersion != nil && *r.ResultVersion == r.BaseVersion+1
	case "not_applied":
		return r.ResultVersion != nil && *r.ResultVersion == r.BaseVersion
	case "unknown":
		return r.ResultVersion == nil
	default:
		return false
	}
}
func validSnapshot(s Snapshot) bool {
	if s.Observation == "last_verified" && !s.Blocked {
		return false
	}
	if s.Schema != 1 && s.Schema != 2 || !validID(s.StoreID, "fs-") || s.Version > MaxSafeInteger || s.Observation != "current" && s.Observation != "last_verified" || !validLimits(s.Limits) || s.Items == nil || s.Stages == nil || s.Receipts == nil || len(s.Items)+len(s.Stages) > MaxFilesPerOwner || len(s.Stages) > MaxStages || len(s.Receipts) > MaxReceiptsPerOwner {
		return false
	}
	names, ids := map[string]bool{}, map[string]bool{}
	add := func(id, name string) bool {
		key := NameKey(name)
		if names[key] || ids[id] {
			return false
		}
		names[key] = true
		ids[id] = true
		return true
	}
	for _, i := range s.Items {
		if !validItem(i) || !add(i.ID, i.Name) {
			return false
		}
	}
	for _, stage := range s.Stages {
		if !validStage(stage) || !add(stage.ID, stage.Name) {
			return false
		}
	}
	plans := map[string]bool{}
	for _, r := range s.Receipts {
		if !validReceipt(r) || s.Schema == 1 && r.Operation == "rename" || r.StoreID != s.StoreID || ids[r.ID] || plans[r.PlanID] {
			return false
		}
		ids[r.ID] = true
		plans[r.PlanID] = true
	}
	return true
}
func validRecord(record any) bool {
	switch v := record.(type) {
	case Item:
		return validItem(v)
	case Stage:
		return validStage(v)
	case Snapshot:
		return validSnapshot(v)
	case Limits:
		return validLimits(v)
	case Plan:
		return validPlan(v)
	case Receipt:
		return validReceipt(v)
	case InitPlan:
		return lowerHex(v.ID, 48) && v.Operation == "files.initialize" && v.Version <= MaxSafeInteger && v.IdentityVersion <= MaxSafeInteger && validID(v.StoreID, "fs-") && v.SchemaFloor == 19 && lowerHex(v.Digest, 64)
	case Mutation:
		if v.Version > MaxSafeInteger {
			return false
		}
		if v.Operation == "publish" {
			return validID(v.StageID, "s-") && v.FileID == "" && v.Revision == 0 && v.Name == ""
		}
		if v.StageID != "" || !validID(v.FileID, "f-") || v.Revision == 0 || v.Revision > MaxSafeInteger {
			return false
		}
		if v.Operation == "rename" {
			return ValidateName(v.Name) == nil
		}
		return (v.Operation == "trash" || v.Operation == "restore") && v.Name == ""
	case FolderCreateRequest:
		return (v.Parent == dirRoot || validID(v.Parent, "d-")) && ValidateName(v.Name) == nil &&
			v.ParentRevision > 0 && v.ParentRevision <= MaxSafeInteger &&
			v.Version > 0 && v.Version <= MaxSafeInteger && v.Generation > 0 && v.Generation <= MaxSafeInteger
	case FolderMoveRequest:
		validFolder := func(id string) bool { return id == dirRoot || validID(id, "d-") }
		validRevision := func(v uint64) bool { return v > 0 && v <= MaxSafeInteger }
		return validFolder(v.From) && validFolder(v.To) && validID(v.Folder, "d-") &&
			v.From != v.To && v.Folder != v.From && v.Folder != v.To &&
			validRevision(v.FromRevision) && validRevision(v.ToRevision) && validRevision(v.FolderRevision) &&
			validRevision(v.Version) && validRevision(v.Generation)
	case FolderRenameRequest:
		return validFolderRename(v)
	case FolderResumeMeta:
		return v.Upload == nil || validRecord(*v.Upload)
	case MountedMediaProposal:
		return validRecord(v.Upload) && ValidateMountedMediaProposal(v.Upload, v.Bytes, v.SHA256) == nil
	case FolderUploadRequest:
		return (v.Parent == dirRoot || validID(v.Parent, "d-")) && ValidateName(v.Name) == nil &&
			v.ParentRevision > 0 && v.ParentRevision <= v.Version && v.Version > 0 &&
			v.Version <= v.Generation && v.Generation <= MaxSafeInteger
	case FolderDownloadRequest:
		return (v.Parent == dirRoot || validID(v.Parent, "d-")) && validRecord(v.ItemRequest())
	case FolderFileMoveRequest:
		return validFolderFileMove(v)
	case FolderFileRenameRequest:
		return validFolderFileRename(v)
	case FolderFileTrashRequest:
		return validFolderFileTrash(v)
	case ReserveRequest:
		return ValidateName(v.Name) == nil && validSize(v.Bytes)
	case StageRequest:
		return validID(v.StageID, "s-")
	case PlanRequest:
		return validID(v.PlanID, "p-")
	case ExecuteRequest:
		return validID(v.PlanID, "p-") && validID(v.Key, "k-")
	case DownloadRequest:
		return validID(v.FileID, "f-") && v.Revision > 0 && v.Revision <= MaxSafeInteger && lowerHex(v.SHA256, 64)
	case InitializeRequest:
		return v.Version <= MaxSafeInteger
	case InitPlanRequest:
		return lowerHex(v.PlanID, 48)
	case InitExecuteRequest:
		return lowerHex(v.PlanID, 48) && validID(v.Key, "k-")
	case CancelResult:
		return v.Cancelled
	case ErrorResponse:
		switch v.Code {
		case "unauthorized", "origin_denied", "host_denied", "files_invalid", "files_forbidden", "files_not_found", "files_method", "files_conflict", "files_name_conflict", "files_expired", "files_size", "files_media", "files_range", "files_capacity", "files_busy", "files_storage_unavailable", "files_storage_read_only", "files_storage_uncertain":
			return true
		}
		return false
	default:
		return false
	}
}

// PlanDigest validates and hashes only the frozen bound tuple, in declaration
// order using encoding/json's default compact UTF-8 and HTML string escaping.
// ID, expiry and existing Digest are excluded, permitting receipt reconstruction.
func PlanDigest(p Plan) (string, error) {
	if !validBound(p) {
		return "", invalid()
	}
	bound := struct {
		Operation       string  `json:"operation"`
		StoreID         string  `json:"storeId"`
		IdentityVersion uint64  `json:"identityVersion"`
		Version         uint64  `json:"version"`
		Before          *Item   `json:"before"`
		After           Item    `json:"after"`
		StageID         *string `json:"stageId"`
	}{p.Operation, p.StoreID, p.IdentityVersion, p.Version, p.Before, p.After, p.StageID}
	raw, e := json.Marshal(bound)
	if e != nil {
		return "", invalid()
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
