package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/dlnaservice"
)

// A stock player must decode the bytes advertised by the authenticated
// product's Search result, not a manually assembled /media URL or a direct
// filesystem fixture. Only three generated media files are published on loopback.
func TestDLNAStockPlayerDecodesOnlyApprovedReachableMedia(t *testing.T) {
	if os.Getenv("HAPPY_DLNA_STOCK_PLAYER") != "1" {
		t.Skip("set HAPPY_DLNA_STOCK_PLAYER=1 for the separate FFmpeg playback witness")
	}
	player, err := exec.LookPath("ffmpeg")
	if err != nil {
		t.Fatal("requested independent playback witness needs FFmpeg")
	}
	folderMode := os.Getenv("HAPPY_DLNA_STOCK_FOLDER") == "1"
	samples := 16000
	if folderMode {
		samples = 4 << 20
	} // longer than the bounded receive/send windows
	var pcm bytes.Buffer
	for i := 0; i < samples; i++ {
		binary.Write(&pcm, binary.LittleEndian, int16((i*907)%65521-32760))
	}
	var wav bytes.Buffer
	wav.WriteString("RIFF")
	binary.Write(&wav, binary.LittleEndian, uint32(36+pcm.Len()))
	wav.WriteString("WAVEfmt ")
	for _, n := range []any{uint32(16), uint16(1), uint16(1), uint32(8000), uint32(16000), uint16(2), uint16(16)} {
		binary.Write(&wav, binary.LittleEndian, n)
	}
	wav.WriteString("data")
	binary.Write(&wav, binary.LittleEndian, uint32(pcm.Len()))
	wav.Write(pcm.Bytes())

	const width, height = 32, 24
	photo := image.NewRGBA(image.Rect(0, 0, width, height))
	var expectedPhoto, expectedVideo []byte
	for frame := range 2 {
		for y := range height {
			for x := range width {
				r, g, b := byte(x*7+frame*43), byte(y*9+frame*37), byte(x*3+y*5)
				expectedVideo = append(expectedVideo, r, g, b)
				if frame == 0 {
					expectedPhoto = append(expectedPhoto, r, g, b)
					photo.SetRGBA(x, y, color.RGBA{R: r, G: g, B: b, A: 255})
				}
			}
		}
	}
	var pngBytes bytes.Buffer
	if err := png.Encode(&pngBytes, photo); err != nil {
		t.Fatal(err)
	}
	encodeCtx, cancelEncode := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancelEncode()
	encoder := exec.CommandContext(encodeCtx, player, "-nostdin", "-v", "error", "-protocol_whitelist", "pipe",
		"-f", "rawvideo", "-pixel_format", "rgb24", "-video_size", "32x24", "-framerate", "2", "-i", "pipe:0",
		"-frames:v", "2", "-c:v", "libx264rgb", "-crf", "0", "-threads", "1",
		"-movflags", "+frag_keyframe+empty_moov", "-f", "mp4", "pipe:1")
	encoder.Stdin = bytes.NewReader(expectedVideo)
	var diagnostics bytes.Buffer
	encoder.Stderr = &diagnostics
	mp4, err := encoder.Output()
	if err != nil || len(mp4) == 0 {
		t.Fatalf("generate lossless MP4 fixture: %v %s", err, diagnostics.String())
	}

	var f *fileServerFixture
	var restart func()
	if binary := os.Getenv("HAPPY_DLNA_WITNESS_BINARY"); binary != "" {
		f, restart = nativeDLNAPlayerFixtureMode(t, binary, folderMode)
	} else {
		if folderMode {
			t.Fatal("folder witness requires native HTTPS")
		}
		f = fileManagementServer(t, nil)
	}
	if !folderMode {
		f.initialize(t)
	}
	var selections []core.DLNASelection
	var excluded []string
	var addLate func() core.DLNASelection
	if folderMode {
		selections, excluded, addLate = stockDLNAFolderInputs(t, f, wav.Bytes(), mp4, pngBytes.Bytes())
	} else {
		audio := f.publish(t, "selected PCM.wav", wav.Bytes(), "k-"+strings.Repeat("a", 32))
		video := f.publish(t, "selected lossless.mp4", mp4, "k-"+strings.Repeat("b", 32))
		image := f.publish(t, "selected still.png", pngBytes.Bytes(), "k-"+strings.Repeat("c", 32))
		unselected := f.publish(t, "unselected PCM.wav", wav.Bytes(), "k-"+strings.Repeat("d", 32))
		excluded = []string{unselected.ID}
		selections = []core.DLNASelection{
			{FileID: audio.ID, Revision: audio.Revision, SHA256: audio.SHA256, Title: "Owned sample WAV", MIME: "audio/wav"},
			{FileID: video.ID, Revision: video.Revision, SHA256: video.SHA256, Title: "Owned sample MP4", MIME: "video/mp4"},
			{FileID: image.ID, Revision: image.Revision, SHA256: image.SHA256, Title: "Owned sample PNG", MIME: "image/png"},
		}
	}

	socket, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := socket.Addr().String()
	socket.Close()
	ssdpReservation, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ssdpAddress := ssdpReservation.LocalAddr().(*net.UDPAddr)
	ssdpReservation.Close()
	draft := core.DLNADraft{
		Name:       "decode-stock-player",
		Selections: selections,
		Config: dlnaservice.Config{DeviceID: "23456789-1234-1234-1234-123456789abc", FriendlyName: "Owned sample", HTTPListen: address, GroupByMediaType: true,
			SSDP: &dlnaservice.SSDPConfig{Listen: ssdpAddress.String()}},
	}
	approved := func(path string, body any) core.DLNAReview {
		t.Helper()
		var p core.DLNAReview
		if r := f.json(t, path, body); r.status != 200 || json.Unmarshal(r.body, &p) != nil {
			t.Fatalf("%s: %d %s", path, r.status, r.body)
		}
		return p
	}
	execute := func(p core.DLNAReview, key string) {
		t.Helper()
		if r := f.json(t, "/api/dlna/execute", map[string]any{"planId": p.ID, "digest": p.Digest, "key": key, "confirm": true}); r.status != 200 {
			t.Fatalf("execute: %d %s", r.status, r.body)
		}
	}
	p := approved("/api/dlna/preview", draft)
	if addLate != nil {
		late := addLate()
		var stale, stored core.Job
		if r := f.json(t, "/api/dlna/execute", map[string]any{"planId": p.ID, "digest": p.Digest, "key": "stale-folder-roster", "confirm": true}); r.status != 200 || json.Unmarshal(r.body, &stale) != nil || stale.Status != "failed" || stale.Code != "dlna_folder_changed" ||
			stale.PlanID != p.ID || stale.Digest != p.Digest {
			t.Fatal("stale folder review failed without the exact terminal receipt", r.status, string(r.body))
		}
		if restart != nil {
			restart()
		}
		if r := f.json(t, "/api/dlna/receipt", map[string]string{"planId": p.ID, "digest": p.Digest}); r.status != 200 || json.Unmarshal(r.body, &stored) != nil || stored.ID != stale.ID || stored.Digest != stale.Digest ||
			stored.Status != "failed" || stored.Code != "dlna_folder_changed" {
			t.Fatal("owner could not recover the original stale-roster refusal", r.status, string(r.body))
		}
		selections = append(selections, late)
		draft.Selections = selections
		p = approved("/api/dlna/preview", draft)
		t.Log("folder roster drift required a fresh approval")
	}
	if !p.Config.GroupByMediaType {
		t.Fatal("preview omitted approved media catalog layout")
	}
	if conn, e := net.DialTimeout("tcp", address, 250*time.Millisecond); e == nil {
		conn.Close()
		t.Fatal("preview published media before the owner confirmed")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	client := &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	base := "http://" + address
	stockControl := os.Getenv("HAPPY_DLNA_STOCK_CONTROL")
	if stockControl != "" && !filepath.IsAbs(stockControl) {
		t.Fatal("stock control point requires an explicit absolute executable path")
	}
	runControl := func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, stockControl, args...)
		cmd.Env = append(cmd.Environ(), "NO_PROXY=127.0.0.1", "no_proxy=127.0.0.1")
		return cmd.CombinedOutput()
	}
	discover := func(wait time.Duration) (string, error) {
		const mediaServer = "urn:schemas-upnp-org:device:MediaServer:1"
		if stockControl != "" {
			raw, err := runControl("--timeout", "1", "search", "--bind", "127.0.0.1",
				"--target", "127.0.0.1", "--target_port", fmt.Sprint(ssdpAddress.Port), "--search_target", mediaServer)
			if err != nil {
				return "", fmt.Errorf("stock SSDP search: %w: %s", err, raw)
			}
			var location string
			for line := range strings.Lines(string(raw)) {
				var fields struct {
					Location string `json:"location"`
					ST       string `json:"st"`
					USN      string `json:"usn"`
				}
				if err := json.Unmarshal([]byte(line), &fields); err != nil {
					return "", fmt.Errorf("stock SSDP output is not JSON: %w", err)
				}
				if location != "" || fields.Location != base+"/description.xml" || fields.ST != mediaServer ||
					!strings.HasPrefix(fields.USN, "uuid:"+draft.Config.DeviceID+"::") {
					return "", fmt.Errorf("stock SSDP returned a non-owned identity or location: %v", fields)
				}
				location = fields.Location
			}
			return location, nil
		}

		probe, err := net.DialUDP("udp4", nil, ssdpAddress)
		if err != nil {
			return "", err
		}
		defer probe.Close()
		if err := probe.SetDeadline(time.Now().Add(wait)); err != nil {
			return "", err
		}
		if _, err := fmt.Fprintf(probe, "M-SEARCH * HTTP/1.1\r\nHOST: %s\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: %s\r\n\r\n", ssdpAddress, mediaServer); err != nil {
			return "", err
		}
		packet := make([]byte, 8192)
		n, err := probe.Read(packet)
		if err != nil {
			return "", err
		}
		reader := textproto.NewReader(bufio.NewReader(bytes.NewReader(packet[:n])))
		line, err := reader.ReadLine()
		if err != nil || line != "HTTP/1.1 200 OK" {
			return "", fmt.Errorf("invalid SSDP response line: %q, %v", line, err)
		}
		headers, err := reader.ReadMIMEHeader()
		if err != nil || headers.Get("ST") != mediaServer || !strings.HasPrefix(headers.Get("USN"), "uuid:"+draft.Config.DeviceID+"::") {
			return "", fmt.Errorf("invalid SSDP identity: %v, %v", headers, err)
		}
		locations := headers.Values("Location")
		if len(locations) != 1 || locations[0] != base+"/description.xml" {
			return "", fmt.Errorf("unexpected SSDP location: %q", locations)
		}
		return locations[0], nil
	}
	if stockControl != "" {
		if location, err := discover(time.Second); location != "" || err != nil {
			t.Fatalf("stock discovery before approval was not empty: %s, %v", location, err)
		}
	}
	execute(p, "approved-stock-playback")
	started := dlnaHTTPStatus(t, f, draft.Name, "listening")
	descriptionURL, err := discover(2 * time.Second)
	if err != nil || descriptionURL == "" {
		t.Fatal("media control point did not discover the approved share", err)
	}
	read := func(method, destination, urn, action string, body io.Reader) []byte {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, destination, body)
		if err != nil {
			t.Fatal(err)
		}
		if urn != "" {
			r.Header.Set("Content-Type", "text/xml; charset=utf-8")
			r.Header.Set("SOAPAction", "\""+urn+"#"+action+"\"")
		}
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("media metadata: %d %q %v", resp.StatusCode, data, err)
		}
		return data
	}
	const urn = "urn:schemas-upnp-org:service:ContentDirectory:1"
	var description struct {
		Services []struct {
			Type    string `xml:"serviceType"`
			Control string `xml:"controlURL"`
		} `xml:"device>serviceList>service"`
	}
	if err := xml.Unmarshal(read("GET", descriptionURL, "", "", nil), &description); err != nil {
		t.Fatal(err)
	}
	var control string
	for _, service := range description.Services {
		if service.Type == urn {
			control = service.Control
		}
	}
	if control != "/upnp/control/content" {
		t.Fatal("ContentDirectory is not advertised", control)
	}
	withheld := func(raw string) bool {
		for _, id := range excluded {
			if strings.Contains(raw, id) {
				return true
			}
		}
		return false
	}
	type object struct {
		ID     string `xml:"id,attr"`
		Parent string `xml:"parentID,attr"`
		Title  string `xml:"title"`
		Media  struct {
			URL      string `xml:",chardata"`
			Protocol string `xml:"protocolInfo,attr"`
		} `xml:"res"`
	}
	browse := func(id string) ([]object, []object) {
		t.Helper()
		body := fmt.Sprintf(`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:Browse xmlns:u="%s"><ObjectID>%s</ObjectID><BrowseFlag>BrowseDirectChildren</BrowseFlag><Filter>*</Filter><StartingIndex>0</StartingIndex><RequestedCount>8</RequestedCount><SortCriteria></SortCriteria></u:Browse></s:Body></s:Envelope>`, urn, id)
		var response struct {
			Result string `xml:"Body>BrowseResponse>Result"`
			Count  int    `xml:"Body>BrowseResponse>TotalMatches"`
		}
		if stockControl == "" {
			if err := xml.Unmarshal(read("POST", base+control, urn, "Browse", strings.NewReader(body)), &response); err != nil {
				t.Fatal(err)
			}
		} else {
			raw, err := runControl("--strict", "--timeout", "2", "call-action", descriptionURL,
				"ContentDirectory/Browse", "ObjectID="+id, "BrowseFlag=BrowseDirectChildren",
				"Filter=*", "StartingIndex=0", "RequestedCount=8", "SortCriteria=")
			var reply struct {
				Service string `json:"service_type"`
				Action  string `json:"action"`
				Out     struct {
					Result         string
					TotalMatches   int
					NumberReturned int
				} `json:"out_parameters"`
			}
			if err != nil || json.Unmarshal(raw, &reply) != nil || reply.Service != urn || reply.Action != "Browse" ||
				reply.Out.TotalMatches != reply.Out.NumberReturned {
				t.Fatalf("stock ContentDirectory browse failed: %v %s", err, raw)
			}
			response.Result, response.Count = reply.Out.Result, reply.Out.TotalMatches
		}
		var catalog struct {
			Groups []object `xml:"container"`
			Items  []object `xml:"item"`
		}
		if err := xml.Unmarshal([]byte(response.Result), &catalog); err != nil || response.Count != len(catalog.Groups)+len(catalog.Items) ||
			withheld(response.Result) {
			t.Fatalf("invalid or overbroad media catalog for %s: %+v, %v", id, catalog, err)
		}
		return catalog.Groups, catalog.Items
	}
	groups, items := browse("0")
	if len(groups) != 3 || len(items) != 0 {
		t.Fatal("root must contain exactly the three approved media types", groups, items)
	}
	search := func(id, criteria string, start, count, wantTotal, wantReturned int) ([]object, []object) {
		t.Helper()
		body := fmt.Sprintf(`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:Search xmlns:u="%s"><ContainerID>%s</ContainerID><SearchCriteria>%s</SearchCriteria><Filter>*</Filter><StartingIndex>%d</StartingIndex><RequestedCount>%d</RequestedCount><SortCriteria>+dc:title</SortCriteria></u:Search></s:Body></s:Envelope>`, urn, id, criteria, start, count)
		var response struct {
			Result   string `xml:"Body>SearchResponse>Result"`
			Total    int    `xml:"Body>SearchResponse>TotalMatches"`
			Returned int    `xml:"Body>SearchResponse>NumberReturned"`
		}
		if err := xml.Unmarshal(read("POST", base+control, urn, "Search", strings.NewReader(body)), &response); err != nil {
			t.Fatal(err)
		}
		var catalog struct {
			Groups []object `xml:"container"`
			Items  []object `xml:"item"`
		}
		if err := xml.Unmarshal([]byte(response.Result), &catalog); err != nil ||
			response.Total != wantTotal || response.Returned != wantReturned ||
			response.Returned != len(catalog.Groups)+len(catalog.Items) ||
			withheld(response.Result) {
			t.Fatalf("wrong Search page %s/%d: total=%d returned=%d catalog=%+v err=%v", id, start, response.Total, response.Returned, catalog, err)
		}
		return catalog.Groups, catalog.Items
	}
	for i, want := range []string{"group:audio", "group:image", "group:video"} {
		page, media := search("0", `upnp:class = &quot;object.container&quot;`, i, 1, 3, 1)
		if len(page) != 1 || len(media) != 0 || page[0].ID != want || page[0].Parent != "0" || page[0].Media.URL != "" {
			t.Fatalf("wrong sorted folder %d: %+v %+v", i, page, media)
		}
	}
	if containers, media := search("group:audio", `upnp:class derivedfrom &quot;object.item.videoItem&quot;`, 0, 1, 0, 0); len(containers)+len(media) != 0 {
		t.Fatal("Search escaped the selected media group")
	}
	decodeWith := func(args ...string) ([]byte, error) {
		c := exec.CommandContext(ctx, player, args...)
		c.Env = append(c.Environ(), "NO_PROXY=127.0.0.1", "no_proxy=127.0.0.1")
		var messages bytes.Buffer
		c.Stderr = &messages
		out, e := c.Output()
		if e != nil {
			return out, fmt.Errorf("%w: %s", e, messages.String())
		}
		return out, nil
	}
	decode := func(stream string, video bool) ([]byte, error) {
		// A stock player follows the published local HTTP URI; it never opens the source.
		args := []string{"-nostdin", "-v", "error", "-protocol_whitelist", "http,tcp,pipe",
			"-rw_timeout", "2000000", "-threads", "1", "-i", stream}
		if video {
			args = append(args, "-map", "0:v:0", "-threads", "1", "-pix_fmt", "rgb24", "-f", "rawvideo", "pipe:1")
		} else {
			args = append(args, "-map", "0:a:0", "-c:a", "pcm_s16le", "-f", "s16le", "pipe:1")
		}
		return decodeWith(args...)
	}
	expected := [][]byte{pcm.Bytes(), expectedVideo, expectedPhoto}
	groupIDs := []string{"group:audio", "group:video", "group:image"}
	var streams []string
	for i, group := range groups {
		if group.ID != groupIDs[i] || group.Parent != "0" {
			t.Fatal("unexpected media folder", group)
		}
		g, rows := browse(group.ID)
		if len(g) != 0 || len(rows) != 1 {
			t.Fatal("folder must contain precisely its one approved media item", group.ID, rows)
		}
		foundGroups, foundRows := search(group.ID, `upnp:class derivedfrom &quot;object.item&quot;`, 0, 1, 1, 1)
		if len(foundGroups) != 0 || len(foundRows) != 1 || foundRows[0] != rows[0] {
			t.Fatal("Browse and Search disagree on playable media", group.ID, rows, foundRows)
		}
		got, want := rows[0], selections[i]
		if got.ID != want.FileID || got.Parent != group.ID || got.Title != want.Title || got.Media.Protocol != "http-get:*:"+want.MIME+":*" {
			t.Fatal("incorrect DIDL resource", got)
		}
		stream, err := url.Parse(got.Media.URL)
		if err != nil || stream.Scheme != "http" || stream.Host != address || stream.User != nil ||
			stream.Path != "/media/"+got.ID || stream.RawQuery != "" || stream.Fragment != "" {
			t.Fatal("unrecognized local advertised media URL", got.Media.URL)
		}
		streams = append(streams, stream.String())
		decoded, err := decode(stream.String(), i != 0)
		if err != nil || !bytes.Equal(decoded, expected[i]) {
			t.Fatalf("stock client did not decode exact %s content: got %d bytes, want %d; %v", want.MIME, len(decoded), len(expected[i]), err)
		}
	}

	// The supported HTTP seek contract starts inside synthesized PCM (past
	// the 44-byte WAV header) and stops at a different sample boundary.
	const first, end = 44 + 2*123, 44 + 2*523
	rangeHeader := fmt.Sprintf("bytes=%d-%d", first, end-1)
	readRange := func(value, validator string) (int, http.Header, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "GET", streams[0], nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Range", value)
		if validator != "" {
			req.Header.Set("If-Range", validator)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, err := io.ReadAll(io.LimitReader(res.Body, int64(wav.Len())+1))
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, res.Header, b
	}
	tag := `"` + selections[0].SHA256 + `"`
	status, header, ranged := readRange(rangeHeader, tag)
	if status != http.StatusPartialContent || header.Get("ETag") != tag ||
		header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", first, end-1, wav.Len()) ||
		!bytes.Equal(ranged, wav.Bytes()[first:end]) {
		t.Fatalf("incorrect HTTP seek response: status=%d etag=%q range=%q bytes=%d", status, header.Get("ETag"), header.Get("Content-Range"), len(ranged))
	}
	status, header, full := readRange(rangeHeader, `"stale-owned-media-validator"`)
	if status != http.StatusOK || header.Get("ETag") != tag || header.Get("Content-Range") != "" || !bytes.Equal(full, wav.Bytes()) {
		t.Fatal("stale If-Range did not restart from the approved full rendition", status, len(full))
	}
	status, header, _ = readRange(fmt.Sprintf("bytes=%d-", wav.Len()), "")
	if status != http.StatusRequestedRangeNotSatisfiable || header.Get("Content-Range") != fmt.Sprintf("bytes */%d", wav.Len()) {
		t.Fatal("invalid EOF offset did not return bounded 416", status, header.Get("Content-Range"))
	}
	playWindow := func() ([]byte, error) {
		return decodeWith("-nostdin", "-v", "error", "-protocol_whitelist", "http,tcp,pipe", "-rw_timeout", "2000000",
			"-seekable", "1", "-offset", fmt.Sprint(first), "-end_offset", fmt.Sprint(end),
			"-f", "s16le", "-sample_rate", "8000", "-i", streams[0], "-map", "0:a:0",
			"-c:a", "pcm_s16le", "-f", "s16le", "pipe:1")
	}
	if decoded, err := playWindow(); err != nil || !bytes.Equal(decoded, pcm.Bytes()[first-44:end-44]) {
		t.Fatalf("stock FFmpeg did not decode the approved seek window: %d bytes, %v", len(decoded), err)
	}

	var held *http.Response
	var heldConn *net.TCPConn
	if folderMode {
		tcp, err := net.DialTCP("tcp4", nil, net.TCPAddrFromAddrPort(netip.MustParseAddrPort(address)))
		if err != nil {
			t.Fatal(err)
		}
		heldConn = tcp
		defer tcp.Close()
		// A stable receive window bounds queued data but can still drain the
		// prefix already in the TCP send queue after the sender closes.
		// Shrinking to 1 KiB and resizing after FIN makes that drain depend
		// on Linux's receive-window recovery rather than service lifetime.
		if err = tcp.SetReadBuffer(64 << 10); err != nil {
			t.Fatal(err)
		}
		if err = tcp.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		stream, err := url.Parse(streams[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err = fmt.Fprintf(tcp, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", stream.Path, stream.Host); err != nil {
			t.Fatal(err)
		}
		held, err = http.ReadResponse(bufio.NewReader(tcp), &http.Request{Method: "GET"})
		if err != nil || held.StatusCode != http.StatusOK || held.ContentLength != int64(wav.Len()) {
			t.Fatal("could not hold a live approved stream", err)
		}
		defer held.Body.Close()
		var prefix [4]byte
		if _, err := io.ReadFull(held.Body, prefix[:]); err != nil || string(prefix[:]) != "RIFF" {
			t.Fatal("the held stream did not start sending the expected WAV", err)
		}
	}
	stop := approved("/api/dlna/stop-preview", map[string]any{"name": draft.Name, "version": started.Version})
	execute(stop, "retire-stock-playback")
	stopped := dlnaHTTPStatus(t, f, draft.Name, "stopped")
	if held != nil {
		// Wait for the exact owner's terminal stop receipt, not only
		// the display transition, before draining bytes sent before close.
		deadline := time.Now().Add(2 * time.Second)
		for {
			reply := f.json(t, "/api/dlna/receipt", map[string]string{"planId": stop.ID, "digest": stop.Digest})
			var receipt core.Job
			if reply.status != 200 || json.Unmarshal(reply.body, &receipt) != nil ||
				receipt.PlanID != stop.ID || receipt.Digest != stop.Digest || receipt.Operation != "dlna.stop" {
				t.Fatalf("could not identify the exact stop receipt: %d %s", reply.status, reply.body)
			}
			if receipt.Status == "succeeded" {
				break
			}
			if receipt.Status != "running" || time.Now().After(deadline) {
				t.Fatalf("stop did not settle successfully and promptly: %+v", receipt)
			}
			time.Sleep(5 * time.Millisecond)
		}
		if err := heldConn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		n, err := io.Copy(io.Discard, held.Body)
		if (!errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, syscall.ECONNRESET)) || n+4 >= held.ContentLength {
			t.Fatalf("approved stop did not cut an already-open read promptly: %d/%d, %v", n+4, held.ContentLength, err)
		}
		t.Log("approved stop cut an already-open folder stream before sending its remaining bytes")
	}
	if location, err := discover(350 * time.Millisecond); location != "" || (stockControl != "" && err != nil) || (stockControl == "" && err == nil) {
		t.Fatalf("a fresh control point did not confirm SSDP withdrawal: %s, %v", location, err)
	}
	if stockControl != "" {
		t.Log("independent UPnP control point discovered and listed the approved catalog; fresh discovery returned no device after stop")
	}
	for i, stream := range streams {
		if decoded, err := decode(stream, i != 0); err == nil || len(decoded) != 0 {
			t.Fatalf("an independent decoder opened retired stream %d: %d bytes, %v", i, len(decoded), err)
		}
	}
	if decoded, err := playWindow(); err == nil || len(decoded) != 0 {
		t.Fatalf("independent decoder reopened a retired range: %d bytes, %v", len(decoded), err)
	}

	if folderMode && restart != nil {
		draft.Version = stopped.Version
		last := approved("/api/dlna/preview", draft)
		execute(last, "restart-locked-folder")
		dlnaHTTPStatus(t, f, draft.Name, "listening")
		restart()
		dlnaHTTPStatus(t, f, draft.Name, "restart_locked")
		var persisted core.Job
		if r := f.json(t, "/api/dlna/receipt", map[string]string{"planId": last.ID, "digest": last.Digest}); r.status != 200 || json.Unmarshal(r.body, &persisted) != nil || persisted.Status != "succeeded" || persisted.PlanID != last.ID || persisted.Digest != last.Digest {
			t.Fatalf("reopened native process did not retain the exact folder start receipt: %d %s", r.status, r.body)
		}
		if conn, err := net.DialTimeout("tcp", address, 250*time.Millisecond); err == nil {
			conn.Close()
			t.Fatal("reopened native process re-exposed the share")
		}
		t.Log("folder-only native process reopened both first stale receipt and approved share without auto-publishing")
	}

}
