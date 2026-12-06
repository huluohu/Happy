package main

import (
	"errors"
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

func configureRegionalStorageStartup(h *server.Server, allowSameDevice, googleCompose bool, dataPath, baiduProfile, baiduRelay string) error {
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
			if profile.UploadJournal != "" {
				return errors.New("baidu local Compose relay is read-only")
			}
			e = h.ConfigureRegionalBaiduRelayedDirectory(profile.ClientID, profile.Secret, profile.Folder, profile.Callback, baiduRelay)
		} else if profile.UploadJournal != "" {
			e = h.ConfigureRegionalBaiduUpload(profile.ClientID, profile.Secret, profile.Folder, profile.Callback, profile.UploadJournal, profile.JournalIdentity, profile.JournalFingerprint)
		} else {
			e = h.ConfigureRegionalBaiduDirectory(profile.ClientID, profile.Secret, profile.Folder, profile.Callback)
		}
		if e != nil {
			return errors.New("baidu profile cannot open the selected directory mode")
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
