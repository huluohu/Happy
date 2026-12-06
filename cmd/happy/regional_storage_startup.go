package main

import (
	"errors"
	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/server"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
)

const googleComposeJournalPath = "/run/happy-google-journal"

func googleComposeUploadAdmission(listen, containerBind, network, origin, tlsInput string, tlsReady bool) bool {
	_, port, e := net.SplitHostPort(listen)
	return tlsReady && e == nil && containerBind != "" && network != "" &&
		origin == "https://localhost:"+port && tlsInput == "/run/happy-cloud/management-tls.json" &&
		dockerDeploymentAdmission(listen, containerBind, network, origin, tlsInput, true) == nil
}

func configureRegionalStorageStartup(h *server.Server, allowSameDevice, googleCompose bool, dataPath, baiduProfile, baiduRelay, baiduManualPin string, baiduComposeSync bool) error {
	if baiduComposeSync && (baiduManualPin == "" || baiduProfile == "") {
		return errors.New("baidu Compose sync requires the original-volume pin and a bound profile")
	}
	if baiduManualPin != "" && (baiduRelay == "" || !cloudstorage.ValidBaiduUploadJournalIdentity(baiduManualPin)) {
		return errors.New("baidu manual Compose requires a valid original-volume pin and relay")
	}
	if baiduRelay != "" && (!googleCompose || allowSameDevice || baiduRelay != "/run/happy-baidu-callback" || baiduProfile != "/run/happy-cloud/baidu.json") {
		return errors.New("baidu relay requires the qualified local HTTPS Compose profile")
	}
	if baiduProfile != "" {
		if !allowSameDevice && baiduRelay == "" {
			return errors.New("baidu profile requires native same-device HTTPS")
		}
		for _, key := range []string{"CLIENT_ID", "CLIENT_SECRET_FILE", "FOLDER", "DIRECTORY_CALLBACK", "UPLOAD_JOURNAL_DIR", "UPLOAD_JOURNAL_IDENTITY", "UPLOAD_JOURNAL_FINGERPRINT"} {
			if _, set := os.LookupEnv("HAPPY_BAIDU_NETDISK_" + key); set {
				return errors.New("baidu profile cannot be combined with legacy Baidu environment settings")
			}
		}
		profile, e := core.LoadBaiduNativeProfile(baiduProfile, dataPath)
		if e != nil {
			return e
		}
		if baiduRelay != "" {
			relay, re := os.Stat(baiduRelay)
			data, de := os.Stat(dataPath)
			inputs, ie := os.Stat(filepath.Dir(baiduProfile))
			if re != nil || de != nil || ie != nil || os.SameFile(relay, data) || os.SameFile(relay, inputs) || os.SameFile(data, inputs) {
				return errors.New("baidu local Compose relay, inputs and data must be separate directories")
			}
			if baiduManualPin == "" {
				if profile.UploadJournal != "" {
					return errors.New("baidu local Compose relay is read-only")
				}
				e = h.ConfigureRegionalBaiduRelayedDirectory(profile.ClientID, profile.Secret, profile.Folder, profile.Callback, baiduRelay)
			} else {
				journal, je := os.Stat(profile.UploadJournal)
				if profile.UploadJournal != "/run/happy-baidu-journal" || je != nil || os.SameFile(journal, relay) || os.SameFile(journal, data) || os.SameFile(journal, inputs) {
					return errors.New("baidu Compose manual upload requires an independent original journal")
				}
				currentData := func() bool {
					fingerprint, err := baiduComposeDataFingerprint(dataPath)
					return err == nil && fingerprint == baiduManualPin
				}
				if !currentData() {
					return errors.New("baidu Compose manual upload refuses a changed data volume")
				}
				configure := h.ConfigureRegionalBaiduRelayedManualUpload
				if baiduComposeSync {
					configure = h.ConfigureRegionalBaiduRelayedSync
				}
				e = configure(profile.ClientID, profile.Secret, profile.Folder, profile.Callback, baiduRelay, profile.UploadJournal, profile.JournalIdentity, profile.JournalFingerprint, currentData)
			}
		} else if profile.UploadJournal != "" {
			e = h.ConfigureRegionalBaiduUpload(profile.ClientID, profile.Secret, profile.Folder, profile.Callback, profile.UploadJournal, profile.JournalIdentity, profile.JournalFingerprint)
		} else {
			e = h.ConfigureRegionalBaiduDirectory(profile.ClientID, profile.Secret, profile.Folder, profile.Callback)
		}
		if e != nil {
			return errors.New("baidu profile cannot open the selected directory mode")
		}
	}
	id115, secret115 := os.Getenv("HAPPY_115_OPEN_CLIENT_ID"), os.Getenv("HAPPY_115_OPEN_CLIENT_SECRET_FILE")
	folder115, origin115 := os.Getenv("HAPPY_115_OPEN_FOLDER"), os.Getenv("HAPPY_115_OPEN_DOWNLOAD_ORIGIN")
	mode115 := os.Getenv("HAPPY_115_OPEN_AUTH_MODE")
	if id115 != "" || secret115 != "" || folder115 != "" || origin115 != "" || mode115 != "" {
		if id115 == "" || folder115 == "" || origin115 == "" {
			return errors.New("115 Open requires an app ID, configured folder and exact download origin")
		}
		switch mode115 {
		case "device":
			if secret115 != "" || h.ConfigureRegionalOfficial115Device(id115, folder115, origin115) != nil {
				return errors.New("115 Open device authorization requires local-account HTTPS and no client-secret file")
			}
		case "", "callback":
			invalid := errors.New("115 Open callback requires a registered HTTPS callback and private client secret")
			if secret115 == "" || !outsideMCPManagementData(secret115, dataPath) {
				return invalid
			}
			key, err := privateRegionalSecret(secret115)
			if err != nil || h.ConfigureRegionalOfficial115(id115, key, folder115, origin115) != nil {
				return invalid
			}
		default:
			return errors.New("115 Open authorization mode must be device or callback")
		}
	}
	keysAlipan := []string{"CLIENT_ID", "CLIENT_SECRET_FILE", "ACCOUNT", "DRIVE", "FOLDER", "DOWNLOAD_ORIGIN"}
	configAlipan := make([]string, len(keysAlipan))
	activeAlipan := false
	for i, k := range keysAlipan {
		configAlipan[i] = os.Getenv("HAPPY_ALIPAN_OPEN_" + k)
		activeAlipan = activeAlipan || configAlipan[i] != ""
	}
	if activeAlipan {
		rejected := errors.New("Alipan Open read requires a registered HTTPS callback, private app secret, fixed account/drive/folder and download origin")
		for _, v := range configAlipan {
			if v == "" {
				return rejected
			}
		}
		if !outsideMCPManagementData(configAlipan[1], dataPath) {
			return rejected
		}
		secret, err := privateRegionalSecret(configAlipan[1])
		if err != nil || h.ConfigureRegionalOfficialAlipan(configAlipan[0], secret, configAlipan[2], configAlipan[3], configAlipan[4], configAlipan[5]) != nil {
			return rejected
		}
	}
	composeBinding := os.Getenv("HAPPY_GOOGLE_DRIVE_COMPOSE_UPLOAD_BINDING")
	if composeBinding != "" && !googleCompose {
		return errors.New("google Compose upload requires the qualified local HTTPS profile")
	}
	for _, p := range []struct{ name, prefix string }{{"google", "HAPPY_GOOGLE_DRIVE_"}, {"baidu", "HAPPY_BAIDU_NETDISK_"}, {"dropbox", "HAPPY_DROPBOX_"}} {
		id := os.Getenv(p.prefix + "CLIENT_ID")
		file := os.Getenv(p.prefix + "CLIENT_SECRET_FILE")
		folder := os.Getenv(p.prefix + "FOLDER")
		project, key, journal, directory, journalIdentity, journalFingerprint := "", "", "", "", "", ""
		if p.name == "baidu" {
			directory = os.Getenv(p.prefix + "DIRECTORY_CALLBACK")
			journal = os.Getenv(p.prefix + "UPLOAD_JOURNAL_DIR")
			journalIdentity = os.Getenv(p.prefix + "UPLOAD_JOURNAL_IDENTITY")
			journalFingerprint = os.Getenv(p.prefix + "UPLOAD_JOURNAL_FINGERPRINT")
			if (journal == "") != (journalIdentity == "") || (journal == "") != (journalFingerprint == "") {
				return errors.New("baidu upload requires an explicitly bound private journal identity and fingerprint")
			}
			if journal != "" && (directory == "" || !allowSameDevice || !outsideMCPManagementData(filepath.Join(journal, "attempt"), dataPath)) {
				return errors.New("baidu upload requires native directory OAuth and a private journal outside Happy data")
			}
		}
		if p.name == "dropbox" {
			journal = os.Getenv(p.prefix + "JOURNAL_DIR")
		}
		if p.name == "google" {
			project = os.Getenv(p.prefix + "PICKER_PROJECT_NUMBER")
			key = os.Getenv(p.prefix + "PICKER_BROWSER_KEY")
			journal = os.Getenv(p.prefix + "UPLOAD_JOURNAL_DIR")
			if composeBinding != "" && (journal != googleComposeJournalPath || filepath.Dir(file) != "/run/happy-cloud" || filepath.Clean(file) != file) {
				return errors.New("google Compose upload requires the separately mounted journal and private profile")
			}
			if journal != "" && ((!allowSameDevice && composeBinding == "") || key == "" || project == "" || folder == "" || !outsideMCPManagementData(filepath.Join(journal, "attempt"), dataPath) || !outsideMCPManagementData(file, dataPath)) {
				return errors.New("google upload requires qualified local HTTPS, fixed Picker folder and private journal and secret outside Happy data")
			}
		}
		if id == "" && file == "" && folder == "" && project == "" && key == "" && journal == "" && directory == "" {
			continue
		}
		failed := errors.New(p.name + " cloud storage needs a configured HTTPS callback, explicit folder, client ID and private secret file")
		if id == "" || file == "" || (project == "" && key == "") && folder == "" {
			return failed
		}
		if directory != "" && (!allowSameDevice || !outsideMCPManagementData(file, dataPath)) {
			return errors.New("baidu directory OAuth needs native same-device HTTPS and a private secret outside Happy data")
		}
		secret, e := privateRegionalSecret(file)
		if e != nil {
			return failed
		}
		if directory != "" {
			var dirErr error
			if journal != "" {
				dirErr = h.ConfigureRegionalBaiduUpload(id, secret, folder, directory, journal, journalIdentity, journalFingerprint)
			} else {
				dirErr = h.ConfigureRegionalBaiduDirectory(id, secret, folder, directory)
			}
			if dirErr != nil && journal != "" {
				return errors.New("baidu upload journal unavailable or does not match the configured identity")
			}
			if !allowSameDevice || dirErr != nil {
				return errors.New("baidu directory OAuth needs native same-device HTTPS and a fixed loopback callback")
			}
			continue
		}
		if project != "" || key != "" {
			if p.name == "google" && composeBinding != "" {
				if h.ConfigureRegionalGoogleContainerUpload(id, secret, folder, project, key, journal, composeBinding) != nil {
					return errors.New("google Compose upload journal unavailable or does not match the enrolled profile")
				}
				continue
			}
			if journal != "" {
				if h.ConfigureRegionalGooglePickerUpload(id, secret, folder, project, key, journal) != nil {
					return failed
				}
				continue
			}
			if h.ConfigureRegionalGooglePicker(id, secret, folder, project, key) != nil {
				return failed
			}
			continue
		}
		if journal != "" {
			if h.ConfigureRegionalDropboxFill(id, secret, folder, journal) != nil {
				return failed
			}
			continue
		}
		if h.ConfigureRegionalStorage(p.name, id, secret, folder) != nil {
			return failed
		}
	}
	return nil
}
func privateRegionalSecret(path string) (string, error) {
	failed := errors.New("invalid cloud storage secret file")
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() < 1 || st.Size() > 4096 {
		return "", failed
	}
	f, e := os.Open(path)
	if e != nil {
		return "", failed
	}
	defer f.Close()
	current, e := f.Stat()
	if e != nil || !os.SameFile(st, current) || current.Mode().Perm()&0077 != 0 {
		return "", failed
	}
	b, e := io.ReadAll(io.LimitReader(f, 4097))
	if e != nil || len(b) == 0 || len(b) > 4096 {
		return "", failed
	}
	return strings.TrimSpace(string(b)), nil
}
