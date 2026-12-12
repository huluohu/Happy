package dlnaservice

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

const soapNS = "http://schemas.xmlsoap.org/soap/envelope/"

func readAction(r io.Reader, urn, action string) (map[string]string, error) {
	d := xml.NewDecoder(r)
	depth := 0
	bodySeen := false
	rootSeen := false
	actionSeen := false
	args := map[string]string{}
	var current string
	var text strings.Builder
	for {
		tok, e := d.Token()
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, e
		}
		switch t := tok.(type) {
		case xml.Directive:
			return nil, errors.New("directive")
		case xml.ProcInst:
			if depth != 0 || t.Target != "xml" {
				return nil, errors.New("instruction")
			}
		case xml.StartElement:
			depth++
			switch depth {
			case 1:
				if rootSeen || t.Name.Local != "Envelope" || t.Name.Space != soapNS {
					return nil, errors.New("envelope")
				}
				rootSeen = true
			case 2:
				if t.Name.Local != "Body" || t.Name.Space != soapNS || bodySeen {
					return nil, errors.New("body")
				}
				bodySeen = true
			case 3:
				if t.Name.Local != action || t.Name.Space != urn || actionSeen {
					return nil, errors.New("action")
				}
				actionSeen = true
			case 4:
				if t.Name.Space != "" && t.Name.Space != urn {
					return nil, errors.New("argument namespace")
				}
				current = t.Name.Local
				if _, ok := args[current]; ok {
					return nil, errors.New("duplicate")
				}
				text.Reset()
			default:
				return nil, errors.New("nested argument")
			}
		case xml.CharData:
			if depth == 4 {
				text.Write(t)
			} else if strings.TrimSpace(string(t)) != "" {
				return nil, errors.New("unexpected text")
			}
		case xml.EndElement:
			if depth == 4 {
				args[current] = text.String()
			}
			depth--
		}
	}
	if depth != 0 || !bodySeen || !actionSeen {
		return nil, errors.New("incomplete")
	}
	return args, nil
}
func fault(w http.ResponseWriter, code int) {
	descs := map[int]string{401: "Invalid Action", 402: "Invalid Args", 501: "Action Failed", 701: "No Such Object", 706: "Invalid Connection Reference", 708: "Unsupported or Invalid Search Criteria", 709: "Unsupported or Invalid Sort Criteria", 710: "No Such Container", 720: "Cannot Process the Request"}
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(500)
	_, _ = fmt.Fprintf(w, `<?xml version="1.0"?><s:Envelope xmlns:s="%s" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>%d</errorCode><errorDescription>%s</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>`, soapNS, code, descs[code])
}
func (s *Service) control(w http.ResponseWriter, r *http.Request, connection bool) {
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method", 405)
		return
	}
	urn := contentDirectory
	if connection {
		urn = connectionManager
	}
	mediaType, params, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || mediaType != "text/xml" || (params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) || len(r.Header.Values("SOAPAction")) != 1 || len(r.Header.Values("Content-Type")) != 1 {
		fault(w, 402)
		return
	}
	header := r.Header.Get("SOAPAction")
	if len(header) < 2 || header[0] != '"' || header[len(header)-1] != '"' {
		fault(w, 402)
		return
	}
	parts := strings.Split(header[1:len(header)-1], "#")
	if len(parts) != 2 || parts[0] != urn {
		fault(w, 401)
		return
	}
	action := parts[1]
	var def *actionDef
	for _, a := range actions(connection) {
		if a.name == action {
			x := a
			def = &x
			break
		}
	}
	if def == nil {
		fault(w, 401)
		return
	}
	args, e := readAction(http.MaxBytesReader(w, r.Body, s.cfg.Limits.MaxSOAPBytes), urn, action)
	if e != nil {
		fault(w, 402)
		return
	}
	count := 0
	for _, a := range def.args {
		if !a.out {
			count++
			if _, ok := args[a.name]; !ok {
				fault(w, 402)
				return
			}
		}
	}
	if len(args) != count {
		fault(w, 402)
		return
	}
	vals, code := s.perform(action, args)
	if code != 0 {
		fault(w, code)
		return
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><s:Envelope xmlns:s="` + soapNS + `" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:` + action + `Response xmlns:u="` + urn + `">`)
	for _, a := range def.args {
		if a.out {
			b.WriteString("<" + a.name + ">" + esc(vals[a.name]) + "</" + a.name + ">")
		}
	}
	b.WriteString(`</u:` + action + `Response></s:Body></s:Envelope>`)
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	_, _ = io.WriteString(w, b.String())
}

const catalogCapabilities = "dc:title,upnp:class,res@size"

func (s *Service) perform(action string, a map[string]string) (map[string]string, int) {
	switch action {
	case "GetSearchCapabilities":
		return map[string]string{"SearchCaps": catalogCapabilities}, 0
	case "GetSortCapabilities":
		return map[string]string{"SortCaps": catalogCapabilities}, 0
	case "GetSystemUpdateID":
		return map[string]string{"Id": fmt.Sprint(s.idx.updateID)}, 0
	case "GetProtocolInfo":
		m := map[string]bool{}
		list := []string{}
		for _, r := range s.idx.resources {
			p := "http-get:*:" + r.MIME + ":*"
			if !m[p] {
				list = append(list, p)
				m[p] = true
			}
		}
		sort.Strings(list)
		return map[string]string{"Source": strings.Join(list, ","), "Sink": ""}, 0
	case "GetCurrentConnectionIDs":
		return map[string]string{"ConnectionIDs": "0"}, 0
	case "GetCurrentConnectionInfo":
		id, e := strconv.ParseInt(a["ConnectionID"], 10, 32)
		if e != nil {
			return nil, 402
		}
		if id != 0 {
			return nil, 706
		}
		return map[string]string{"RcsID": "-1", "AVTransportID": "-1", "ProtocolInfo": "", "PeerConnectionManager": "", "PeerConnectionID": "-1", "Direction": "Output", "Status": "Unknown"}, 0
	case "Browse", "Search":
		return s.query(action, a)
	}
	return nil, 401
}
func ui4(s string) (uint64, error) {
	if s == "" || strings.Trim(s, "0123456789") != "" {
		return 0, errors.New("ui4")
	}
	return strconv.ParseUint(s, 10, 32)
}
func (s *Service) query(action string, a map[string]string) (map[string]string, int) {
	start, e := ui4(a["StartingIndex"])
	if e != nil {
		return nil, 402
	}
	count, e := ui4(a["RequestedCount"])
	if e != nil {
		return nil, 402
	}
	less, e := sorter(a["SortCriteria"])
	if e != nil {
		return nil, 709
	}
	var list []catalogEntry
	if action == "Search" {
		rows, ok := s.catalogItems(a["ContainerID"])
		if !ok {
			return nil, 710
		}
		predicate, e := searchPredicate(a["SearchCriteria"])
		if e != nil {
			return nil, 708
		}
		// Search visits descendants of the selected container. Our root
		// includes the nonempty media groups as well as their media items.
		if a["ContainerID"] == "0" && s.idx.groups != nil {
			for _, spec := range mediaGroups {
				if row, ok := s.catalogGroup(spec.id); ok && predicate(row) {
					list = append(list, row)
				}
			}
		}
		for _, r := range rows {
			row := s.catalogItem(r)
			if predicate(row) {
				list = append(list, row)
			}
		}
	} else {
		id := a["ObjectID"]
		group, isGroup := s.catalogGroup(id)
		item, isItem := s.idx.byID[id]
		if !isGroup && !isItem {
			return nil, 701
		}
		switch a["BrowseFlag"] {
		case "BrowseMetadata":
			if start != 0 {
				return nil, 402
			}
			if isGroup {
				list = append(list, group)
			} else {
				list = append(list, s.catalogItem(item))
			}
		case "BrowseDirectChildren":
			if id == "0" && s.idx.groups != nil {
				for _, spec := range mediaGroups {
					if row, ok := s.catalogGroup(spec.id); ok {
						list = append(list, row)
					}
				}
			} else if isGroup {
				rows, _ := s.catalogItems(id)
				for _, r := range rows {
					list = append(list, s.catalogItem(r))
				}
			}
		default:
			return nil, 402
		}
	}
	if less != nil {
		sort.SliceStable(list, func(i, j int) bool { return less(list[i], list[j]) })
	}
	total := uint64(len(list))
	var selected []catalogEntry
	if start < total {
		end := total
		if count != 0 && start+count < end {
			end = start + count
		}
		selected = list[int(start):int(end)]
	}
	return map[string]string{"Result": s.didl(selected, a["Filter"]), "NumberReturned": fmt.Sprint(len(selected)), "TotalMatches": fmt.Sprint(total), "UpdateID": fmt.Sprint(s.idx.updateID)}, 0
}

type mediaGroup struct {
	id, title, class string
}

// ':' is outside the approved Resource.ID grammar: containers cannot shadow
// real stream IDs, including IDs imported from independent providers.
var mediaGroups = [...]mediaGroup{
	{"group:audio", "Audio", "object.container"},
	{"group:video", "Video", "object.container"},
	{"group:image", "Photos", "object.container"},
}

func mediaGroupID(mime string) string {
	category, _, _ := strings.Cut(mime, "/")
	return "group:" + category
}

type catalogEntry struct {
	id, parent, title, class string
	resource                 Resource
	container                bool
	children                 int
}

func (s *Service) catalogItems(id string) ([]Resource, bool) {
	if id == "0" {
		return s.idx.resources, true
	}
	rows, ok := s.idx.groups[id]
	return rows, ok
}

func (s *Service) catalogGroup(id string) (catalogEntry, bool) {
	if id == "0" {
		count := len(s.idx.resources)
		if s.idx.groups != nil {
			count = len(s.idx.groups)
		}
		return catalogEntry{id: id, parent: "-1", title: s.cfg.FriendlyName, class: "object.container", container: true, children: count}, true
	}
	if len(s.idx.groups[id]) > 0 {
		for _, group := range mediaGroups {
			if group.id == id {
				return catalogEntry{id: id, parent: "0", title: group.title, class: group.class, container: true, children: len(s.idx.groups[id])}, true
			}
		}
	}
	return catalogEntry{}, false
}

func (s *Service) catalogItem(r Resource) catalogEntry {
	parent := "0"
	if s.idx.groups != nil {
		parent = mediaGroupID(r.MIME)
	}
	return catalogEntry{id: r.ID, parent: parent, title: r.Title, class: mediaMIMEs[r.MIME], resource: r}
}

func sorter(criteria string) (func(catalogEntry, catalogEntry) bool, error) {
	if criteria == "" {
		return nil, nil
	}
	keys := strings.Split(criteria, ",")
	if len(keys) > 3 {
		return nil, errors.New("sort")
	}
	seen := map[string]bool{}
	for _, k := range keys {
		if len(k) < 2 || (k[0] != '+' && k[0] != '-') || (k[1:] != "dc:title" && k[1:] != "upnp:class" && k[1:] != "res@size") || seen[k[1:]] {
			return nil, errors.New("sort")
		}
		seen[k[1:]] = true
	}
	return func(a, b catalogEntry) bool {
		for _, k := range keys {
			if k[1:] == "res@size" {
				// Containers do not have a resource. Keep missing values
				// after actual items, distinct from a zero-byte item.
				if a.container != b.container {
					return !a.container
				}
				if a.container || a.resource.Size == b.resource.Size {
					continue
				}
				if k[0] == '-' {
					return a.resource.Size > b.resource.Size
				}
				return a.resource.Size < b.resource.Size
			}
			av, bv := a.title, b.title
			if k[1:] == "upnp:class" {
				av, bv = a.class, b.class
			}
			av, bv = strings.ToLower(av), strings.ToLower(bv)
			if av != bv {
				if k[0] == '-' {
					return av > bv
				}
				return av < bv
			}
		}
		return a.id < b.id
	}, nil
}
func (s *Service) didl(list []catalogEntry, filter string) string {
	var b strings.Builder
	b.WriteString(`<DIDL-Lite xmlns="urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:upnp="urn:schemas-upnp-org:metadata-1-0/upnp/">`)
	includeRes := filter == "*"
	includeSize := filter == "*"
	for _, field := range strings.Split(filter, ",") {
		if field == "res" || strings.HasPrefix(field, "res@") {
			includeRes = true
		}
		if field == "res@size" {
			includeSize = true
		}
	}
	for _, row := range list {
		if row.container {
			fmt.Fprintf(&b, `<container id="%s" parentID="%s" restricted="1" searchable="1" childCount="%d"><dc:title>%s</dc:title><upnp:class>%s</upnp:class></container>`, esc(row.id), esc(row.parent), row.children, esc(row.title), row.class)
			continue
		}
		r := row.resource
		fmt.Fprintf(&b, `<item id="%s" parentID="%s" restricted="1"><dc:title>%s</dc:title><upnp:class>%s</upnp:class>`, esc(row.id), esc(row.parent), esc(row.title), row.class)
		if includeRes {
			fmt.Fprintf(&b, `<res protocolInfo="http-get:*:%s:*"`, r.MIME)
			if includeSize {
				fmt.Fprintf(&b, ` size="%d"`, r.Size)
			}
			fmt.Fprintf(&b, `>%s/media/%s</res>`, esc(s.address), esc(r.ID))
		}
		b.WriteString(`</item>`)
	}
	b.WriteString(`</DIDL-Lite>`)
	return b.String()
}
