package dlnaservice

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"strings"
)

func esc(s string) string { var b bytes.Buffer; _ = xml.EscapeText(&b, []byte(s)); return b.String() }
func (s *Service) description() string {
	return `<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major><minor>0</minor></specVersion><device><deviceType>` + mediaServer + `</deviceType><friendlyName>` + esc(s.cfg.FriendlyName) + `</friendlyName><manufacturer>Happy</manufacturer><modelName>Happy read-only media service</modelName><modelNumber>1</modelNumber><UDN>uuid:` + strings.ToLower(s.cfg.DeviceID) + `</UDN><serviceList>` + serviceDescription("content", contentDirectory, "ContentDirectory") + serviceDescription("connection", connectionManager, "ConnectionManager") + `</serviceList></device></root>`
}
func serviceDescription(path, urn, id string) string {
	return `<service><serviceType>` + urn + `</serviceType><serviceId>urn:upnp-org:serviceId:` + id + `</serviceId><SCPDURL>/upnp/` + path + `.xml</SCPDURL><controlURL>/upnp/control/` + path + `</controlURL><eventSubURL>/upnp/event/` + path + `</eventSubURL></service>`
}

type argument struct {
	name, variable string
	out            bool
}
type actionDef struct {
	name string
	args []argument
}

func in(name, variable string) argument  { return argument{name, variable, false} }
func out(name, variable string) argument { return argument{name, variable, true} }
func actions(connection bool) []actionDef {
	if connection {
		return []actionDef{{"GetProtocolInfo", []argument{out("Source", "SourceProtocolInfo"), out("Sink", "SinkProtocolInfo")}}, {"GetCurrentConnectionIDs", []argument{out("ConnectionIDs", "CurrentConnectionIDs")}}, {"GetCurrentConnectionInfo", []argument{in("ConnectionID", "A_ARG_TYPE_ConnectionID"), out("RcsID", "A_ARG_TYPE_RcsID"), out("AVTransportID", "A_ARG_TYPE_AVTransportID"), out("ProtocolInfo", "A_ARG_TYPE_ProtocolInfo"), out("PeerConnectionManager", "A_ARG_TYPE_ConnectionManager"), out("PeerConnectionID", "A_ARG_TYPE_ConnectionID"), out("Direction", "A_ARG_TYPE_Direction"), out("Status", "A_ARG_TYPE_ConnectionStatus")}}}
	}
	browse := []argument{in("ObjectID", "A_ARG_TYPE_ObjectID"), in("BrowseFlag", "A_ARG_TYPE_BrowseFlag"), in("Filter", "A_ARG_TYPE_Filter"), in("StartingIndex", "A_ARG_TYPE_Index"), in("RequestedCount", "A_ARG_TYPE_Count"), in("SortCriteria", "A_ARG_TYPE_SortCriteria"), out("Result", "A_ARG_TYPE_Result"), out("NumberReturned", "A_ARG_TYPE_Count"), out("TotalMatches", "A_ARG_TYPE_Count"), out("UpdateID", "A_ARG_TYPE_UpdateID")}
	search := append([]argument(nil), browse...)
	search[0] = in("ContainerID", "A_ARG_TYPE_ObjectID")
	search[1] = in("SearchCriteria", "A_ARG_TYPE_SearchCriteria")
	return []actionDef{{"GetSearchCapabilities", []argument{out("SearchCaps", "SearchCapabilities")}}, {"GetSortCapabilities", []argument{out("SortCaps", "SortCapabilities")}}, {"GetSystemUpdateID", []argument{out("Id", "SystemUpdateID")}}, {"Browse", browse}, {"Search", search}}
}
func scpd(connection bool) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><scpd xmlns="urn:schemas-upnp-org:service-1-0"><specVersion><major>1</major><minor>0</minor></specVersion><actionList>`)
	vars := []string{}
	seen := map[string]bool{}
	for _, a := range actions(connection) {
		b.WriteString(`<action><name>` + a.name + `</name><argumentList>`)
		for _, arg := range a.args {
			direction := "in"
			if arg.out {
				direction = "out"
			}
			b.WriteString(`<argument><name>` + arg.name + `</name><direction>` + direction + `</direction><relatedStateVariable>` + arg.variable + `</relatedStateVariable></argument>`)
			if !seen[arg.variable] {
				vars = append(vars, arg.variable)
				seen[arg.variable] = true
			}
		}
		b.WriteString(`</argumentList></action>`)
	}
	b.WriteString(`</actionList><serviceStateTable>`)
	for _, v := range vars {
		dt := "string"
		switch v {
		case "A_ARG_TYPE_Count", "A_ARG_TYPE_Index", "A_ARG_TYPE_UpdateID", "SystemUpdateID":
			dt = "ui4"
		case "A_ARG_TYPE_ConnectionID", "A_ARG_TYPE_RcsID", "A_ARG_TYPE_AVTransportID":
			dt = "i4"
		}
		event := "no"
		switch v {
		case "SystemUpdateID", "SourceProtocolInfo", "SinkProtocolInfo", "CurrentConnectionIDs":
			event = "yes"
		}
		fmt.Fprintf(&b, `<stateVariable sendEvents="%s"><name>%s</name><dataType>%s</dataType>`, event, v, dt)
		if v == "A_ARG_TYPE_BrowseFlag" {
			b.WriteString(`<allowedValueList><allowedValue>BrowseMetadata</allowedValue><allowedValue>BrowseDirectChildren</allowedValue></allowedValueList>`)
		}
		if v == "A_ARG_TYPE_Direction" {
			b.WriteString(`<allowedValueList><allowedValue>Input</allowedValue><allowedValue>Output</allowedValue></allowedValueList>`)
		}
		if v == "A_ARG_TYPE_ConnectionStatus" {
			b.WriteString(`<allowedValueList><allowedValue>OK</allowedValue><allowedValue>ContentFormatMismatch</allowedValue><allowedValue>InsufficientBandwidth</allowedValue><allowedValue>UnreliableChannel</allowedValue><allowedValue>Unknown</allowedValue></allowedValueList>`)
		}
		b.WriteString(`</stateVariable>`)
	}
	b.WriteString(`</serviceStateTable></scpd>`)
	return b.String()
}
