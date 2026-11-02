package main

import (
	"context"
	"flag"
	"fmt"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/server"
	"happy.local/happy/web"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func validManagementAddress(s string) bool {
	h, p, e := net.SplitHostPort(s)
	n, err := strconv.Atoi(p)
	return e == nil && err == nil && h == "127.0.0.1" && n >= 1024 && n <= 65535 && strconv.Itoa(n) == p
}

// A broken admission policy disables new-secret writes, not authentication
// against an already enrolled verifier. Never log file contents or raw errors.
func openGatewayWithPolicy(path, policyPath string) (*core.Gateway, error) {
	return openGatewayWithPolicyCheck(path, policyPath, nil)
}
func openGatewayWithPolicyCheck(path, policyPath string, check func(string) error, management ...managementPolicy) (*core.Gateway, error) {
	options := core.OpenOptions{StartupCheck: check}
	if len(management) > 0 {
		if !validManagementAddress(management[0].address) {
			return nil, fmt.Errorf("invalid_management_address")
		}
		managementHost, p, _ := net.SplitHostPort(management[0].address)
		options.ManagementHost = managementHost
		options.ManagementPort, _ = strconv.Atoi(p)
		options.PrivateNetworkBlocked = management[0].privateBlocked
		options.ManagementNetwork = management[0].network
	}
	if policyPath != "" {
		policy, e := core.LoadAccountPolicy(policyPath)
		if e != nil {
			log.Print("Local password policy unavailable; new credential writes disabled.")
		} else {
			options.PasswordPolicy = policy
		}
	}
	return core.OpenWithOptions(path, options)
}

func bootstrapCredential(g *core.Gateway, directory string) (string, string, error) {
	return bootstrapCredentialMode(g.AuthenticationMode(), directory)
}
func bootstrapCredentialMode(mode, directory string) (string, string, error) {
	if mode != "bootstrap-token" {
		return "", "", nil
	}
	credential := filepath.Join(directory, "access-token")
	tokenBytes, e := os.ReadFile(credential)
	if os.IsNotExist(e) {
		tokenBytes = []byte(core.NewID())
		e = os.WriteFile(credential, tokenBytes, 0600)
	}
	if e != nil {
		return "", "", e
	}
	info, e := os.Lstat(credential)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return "", "", fmt.Errorf("access-token must be a private regular file (0600)")
	}
	token := strings.TrimSpace(string(tokenBytes))
	if len(token) < 32 {
		return "", "", fmt.Errorf("invalid local credential")
	}
	return token, credential, nil
}

func run() error {
	listen := flag.String("listen", "127.0.0.1:16666", "literal loopback management address")
	containerBind := flag.String("container-bind", "", "explicit container bind: 0.0.0.0 with same port; native default stays loopback")
	managementNetwork := flag.String("container-management-network", "", "explicit management-only RFC1918 CIDR; restricts both socket endpoints, required for container private services")
	probe := flag.Bool("healthcheck", false, "probe local management readiness without opening state or creating credentials")
	data := flag.String("data", "data", "private local state directory")
	policyPath := flag.String("password-policy", "", "explicit private local JSON password policy; omitted disables new credential writes")
	identityAction := flag.String("identity-action", "", "local first initialization only; recover/resume disabled without independent authorization")
	identityInput := flag.String("identity-input", "", "explicit owner-private JSON input file; no password in arguments")
	recoveryInspect := flag.String("recovery-inspect", "", "read-only offline assessment of one private candidate file; does not restore or grant access")
	flag.Parse()
	if *probe {
		conflict := false
		flag.Visit(func(f *flag.Flag) {
			if f.Name != "listen" && f.Name != "healthcheck" {
				conflict = true
			}
		})
		if conflict {
			return fmt.Errorf("healthcheck_conflict")
		}
		return checkManagementHealth(*listen)
	}
	inspectionRequested, inspectionConflict := false, false
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "recovery-inspect":
			inspectionRequested = true
		case "identity-action", "identity-input", "password-policy":
			inspectionConflict = true
		}
	})
	if (*containerBind != "" || *managementNetwork != "") && (inspectionRequested || *identityAction != "" || *identityInput != "") {
		return fmt.Errorf("container_bind_lifecycle_conflict")
	}
	if inspectionRequested {
		if inspectionConflict {
			return fmt.Errorf("recovery_inspection_conflict")
		}
		if *recoveryInspect == "" {
			return fmt.Errorf("recovery_inspection_input_required")
		}
		return runRecoveryInspection(*data, *recoveryInspect, os.Stdout)
	}
	if *identityAction != "" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runLocalIdentity(ctx, *data, *identityAction, *identityInput, *policyPath, os.Stdout)
	}
	if *identityInput != "" {
		return fmt.Errorf("identity-input requires identity-action")
	}
	bind, e := managementBindAddress(*listen, *containerBind)
	if e != nil {
		return e
	}
	var admission func(net.Addr, net.Addr) bool
	if *managementNetwork != "" {
		if *containerBind == "" {
			return fmt.Errorf("container_management_network_requires_bind")
		}
		admission, e = managementNetworkAdmission(*managementNetwork)
		if e != nil {
			return e
		}
	}
	path, e := filepath.Abs(*data)
	if e != nil {
		return e
	}
	if e = os.MkdirAll(path, 0700); e != nil {
		return e
	}
	if info, e := os.Lstat(path); e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("data directory must be owned and private (0700), without a symlink")
	}
	// Bind before restoring service listeners: saved services cannot steal the management port.
	l, e := net.Listen("tcp4", bind)
	if e != nil {
		return e
	}
	defer l.Close()
	if admission != nil {
		l = &managementListener{Listener: l, allow: admission}
	}
	var token, credential string
	g, e := openGatewayWithPolicyCheck(filepath.Join(path, "state.json"), *policyPath, func(mode string) error {
		var err error
		token, credential, err = bootstrapCredentialMode(mode, path)
		return err
	}, managementPolicy{address: *listen, network: *managementNetwork, privateBlocked: *containerBind != "" && admission == nil})
	if e != nil {
		return e
	}
	defer g.Close()
	assets, e := fs.Sub(web.Assets, "dist")
	if e != nil {
		return e
	}
	h := server.New(g, token, *listen, assets)
	httpServer := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		httpServer.Shutdown(shutdown)
	}()
	if credential != "" {
		log.Printf("Happy / 大喜: http://%s — local bootstrap credential: %s", *listen, credential)
	} else {
		log.Printf("Happy / 大喜: http://%s — local account sign-in", *listen)
	}
	e = httpServer.Serve(l)
	if e == http.ErrServerClosed {
		return nil
	}
	return e
}
func main() {
	if e := run(); e != nil {
		log.Fatal(e)
	}
}
