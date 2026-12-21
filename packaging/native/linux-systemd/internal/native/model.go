package native

// These closed records are adapter metadata, never product state or recovery authority.
type Paths struct {
	Releases   string `json:"releases"`
	Activation string `json:"activation"`
	Data       string `json:"data"`
	Control    string `json:"control"`
	Unit       string `json:"unit"`
}

func ProductionPaths() Paths {
	return Paths{"/opt/happy/releases", "/opt/happy/activation.json", "/var/lib/happy", "/var/lib/happy-native", "/etc/systemd/system/happy.service"}
}

type Owner struct {
	Name string `json:"name"`
	UID  uint32 `json:"UID"`
	GID  uint32 `json:"GID"`
}
type Purpose string

const (
	NewInstall      Purpose = "new-install"
	ExistingInstall Purpose = "existing-install"
	RetainedReuse   Purpose = "retained-reuse"
)

type ManagerAction string

const (
	ManagerReload  ManagerAction = "reload"
	ManagerDisable ManagerAction = "disable"
	ManagerStop    ManagerAction = "stop"
	ManagerStart   ManagerAction = "start"
	ManagerEnable  ManagerAction = "enable"
)

type Release struct {
	ID             string   `json:"releaseID"`
	BinarySHA256   string   `json:"binarySHA256"`
	HelperSHA256   string   `json:"helperSHA256"`
	ManifestSHA256 string   `json:"manifestSHA256"`
	Directory      string   `json:"directory"`
	Manifest       Manifest `json:"manifest"`
}
type ReleaseIdentity struct {
	ID             string `json:"releaseID"`
	BinarySHA256   string `json:"binarySHA256"`
	HelperSHA256   string `json:"helperSHA256"`
	ManifestSHA256 string `json:"manifestSHA256"`
	Directory      string `json:"directory"`
}
type Activation struct {
	Format              string `json:"format"`
	InstallID           string `json:"installID"`
	ReleaseID           string `json:"releaseID"`
	BinarySHA256        string `json:"binarySHA256"`
	HelperSHA256        string `json:"helperSHA256"`
	ManifestSHA256      string `json:"manifestSHA256"`
	UnitSHA256          string `json:"unitSHA256"`
	UID                 uint32 `json:"UID"`
	GID                 uint32 `json:"GID"`
	TransactionID       string `json:"transactionID"`
	BootID              string `json:"bootID"`
	State               string `json:"state"`
	CandidateMayHaveRun bool   `json:"candidateMayHaveRun"`
}
type StateInspection struct {
	Format          string `json:"format"`
	Schema          int    `json:"schema"`
	Services        int    `json:"services"`
	EnabledServices int    `json:"enabledServices"`
	UnresolvedJobs  int    `json:"unresolvedJobs"`
}
type Inspection struct {
	restartBinding string
	Mode           string          `json:"mode"`
	Source         StateInspection `json:"source"`
	Candidate      StateInspection `json:"candidate"`
	EnrolledFence  bool            `json:"enrolledFence"`
	PendingJournal bool            `json:"pendingJournal"`
	Disposition    string          `json:"disposition"`
	Blockers       []string        `json:"blockers"`
	GrantIssued    bool            `json:"grantIssued"`
	ApplyAvailable bool            `json:"applyAvailable"`
}
type UnitSnapshot struct {
	LoadState     string
	ActiveState   string
	SubState      string
	MainPID       uint64
	ControlGroup  string
	FragmentPath  string
	DropInPaths   []string
	UnitFileState string
	Result        string
	Job           string
	Triggers      []string
	TriggeredBy   []string
}
type AccountObservation struct {
	Name                                   string
	UID, GID                               uint32
	Local, Persistent, NonLogin, UniqueUID bool
	SupplementaryGroups                    []uint32
}
type PathObservation struct {
	Path     string
	Exists   bool
	Identity ObjectIdentity
}
type HostSnapshot struct {
	OS, Arch                                           string
	SystemdVersion                                     uint64
	BootID                                             string
	Paths                                              []PathObservation
	Account                                            AccountObservation
	Unit                                               UnitSnapshot
	CgroupEmpty, ProductProcessAbsent, StoppedVerified bool
}
type ProcessTuple struct {
	PID, StartTime, ExeInode uint64
	ExeSHA256                string
	UID, GID                 uint32
	ControlGroup, DataPath   string
	NetNamespaceInode        uint64
	ListenAddress            string
	ListenSocketInode        uint64
	OwnedByMainPID           bool
}
type ProcessHealth struct {
	Ready                    bool
	PID, StartTime, ExeInode uint64
	ExeSHA256                string
	UID, GID                 uint32
	ControlGroup, DataPath   string
	NetNamespaceInode        uint64
	ListenAddress            string
	ListenSocketInode        uint64
	OwnedByMainPID           bool
	Before, After            ProcessTuple
}
type ServiceIdentity struct {
	EUID, EGID          uint32
	SupplementaryGroups []uint32
	BootID              string
	Executable          ProcessTuple
}
type ObjectIdentity struct {
	Device     uint64 `json:"device"`
	Inode      uint64 `json:"inode"`
	UID        uint32 `json:"UID"`
	GID        uint32 `json:"GID"`
	Mode       uint32 `json:"mode"`
	Kind       string `json:"kind"`
	Links      uint64 `json:"links"`
	Size       int64  `json:"size"`
	ModifiedNS int64  `json:"modifiedNS"`
	ChangedNS  int64  `json:"changedNS"`
}
type TreeEntry struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"UID"`
	GID    uint32 `json:"GID"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
type TreeInventory struct {
	SHA256     string      `json:"inventorySHA256"`
	Bytes      int64       `json:"bytes"`
	EntryCount uint64      `json:"entryCount"`
	Entries    []TreeEntry `json:"entries"`
}
type BackupReceipt struct {
	ID              string `json:"ID"`
	InventorySHA256 string `json:"inventorySHA256"`
	Bytes           int64  `json:"bytes"`
	EntryCount      uint64 `json:"entryCount"`
	MetadataSHA256  string `json:"metadataSHA256"`
}
type SettlementAction string

const (
	FinishInstall              SettlementAction = "finish-install"
	FinishUninstall            SettlementAction = "finish-uninstall"
	RestoreOldSelection        SettlementAction = "restore-old-selection"
	RestoreVerifiedApplication SettlementAction = "restore-verified-application"
	CompleteReady              SettlementAction = "complete-ready"
	StopSelected               SettlementAction = "stop-selected"
	StartSelected              SettlementAction = "start-selected"
	LeaveStopped               SettlementAction = "leave-stopped"
)

type Attempt struct {
	ID              string           `json:"attemptID"`
	Action          SettlementAction `json:"action"`
	Intent          string           `json:"intent"`
	ObservedOutcome string           `json:"observedOutcome"`
}
type Transaction struct {
	Format                 string          `json:"format"`
	ID                     string          `json:"ID"`
	Operation              string          `json:"operation"`
	Phase                  string          `json:"phase"`
	OldRelease             ReleaseIdentity `json:"oldRelease"`
	NewRelease             ReleaseIdentity `json:"newRelease"`
	OldUnitSHA256          string          `json:"oldUnitSHA256"`
	NewUnitSHA256          string          `json:"newUnitSHA256"`
	Owner                  Owner           `json:"owner"`
	DesiredRunning         bool            `json:"desiredRunning"`
	DesiredBoot            bool            `json:"desiredBoot"`
	SelectedRelease        ReleaseIdentity `json:"selectedRelease"`
	CandidateMayHaveRun    bool            `json:"candidateMayHaveRun"`
	StoppedInventorySHA256 string          `json:"stoppedInventorySHA256"`
	BackupReceipt          string          `json:"backupReceipt"`
	GateState              string          `json:"gateState"`
	Attempts               []Attempt       `json:"attempts"`
	TerminalStatus         string          `json:"terminalStatus"`
}

// Closed request/result records. StopStatus reports cleanup observation separately
// from management readiness; it is not part of any persisted journal schema.
type Admission string

const (
	RestartAdmission        Admission = "restart"
	UpgradeAdmission        Admission = "upgrade"
	forwardUpgradeAdmission Admission = "forward-upgrade"
)

type InstallRequest struct {
	Bundle                       *VerifiedBundle
	ServiceUser, ReuseRetainedID string
}
type Outcome struct {
	StopStatus             string             `json:"stopStatus"`
	Operation              string             `json:"operation"`
	Status                 string             `json:"status"`
	Code                   string             `json:"code"`
	TransactionID          string             `json:"transactionID"`
	RequiresInitialization bool               `json:"requiresInitialization"`
	ManagementReady        bool               `json:"managementReady"`
	BootEnabled            bool               `json:"bootEnabled"`
	RetainedData           bool               `json:"retainedData"`
	RetainedInstallID      string             `json:"retainedInstallID,omitempty"`
	AllowedActions         []SettlementAction `json:"allowedActions"`
}
type SettleRequest struct {
	TransactionID string
	Action        SettlementAction
	Bundle        *VerifiedBundle
}

// ReleaseRemovalIntent retains original verified provenance outside a release
// so a transaction-authorized retry can recognize already removed members.
type RemovalObject struct {
	Path     string         `json:"path"`
	Identity ObjectIdentity `json:"identity"`
}
type ReleaseRemovalIntent struct {
	Format           string          `json:"format"`
	InstallID        string          `json:"installID"`
	TransactionID    string          `json:"transactionID"`
	Release          ReleaseIdentity `json:"release"`
	Root             ObjectIdentity  `json:"root"`
	ManifestJSON     string          `json:"manifestJSON"`
	ManifestIdentity ObjectIdentity  `json:"manifestIdentity"`
	Files            []RemovalObject `json:"files"`
	Directories      []RemovalObject `json:"directories"`
}
