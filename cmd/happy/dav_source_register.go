package main

import (
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"strconv"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/davsource"
)

const davSourceRegisterCommand = "dav-source-register"
const davSourceRegistrationFile = core.NativeDAVRegistrationFilename
const davSourceRegistrationMax = core.NativeDAVRegistrationMax

var errDAVSourceRegisterUsage = errors.New("dav_source_register_usage")

// Registration is offline and publishes one manifest without replacing an
// existing selection. Only a native explicitly opted-in startup reads it.
func runDAVSourceRegister(args []string, out io.Writer) error {
	fs := flag.NewFlagSet(davSourceRegisterCommand, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	data := fs.String("data", "", "")
	listen := fs.String("listen", "", "")
	collection := fs.String("collection", "", "")
	caPath := fs.String("ca", "", "")
	privateLAN := fs.Bool("private-lan", false, "register one approved literal private IPv4 HTTPS endpoint")
	privateIP := fs.String("private-ip", "", "optional fixed private IPv4 for a DNS-name HTTPS certificate")
	if fs.Parse(args) != nil {
		return errDAVSourceRegisterUsage
	}
	fieldCount := 4
	if *privateLAN {
		fieldCount++
	}
	if *privateIP != "" {
		if !*privateLAN {
			return errDAVSourceRegisterUsage
		}
		fieldCount++
	}
	if fs.NArg() != 0 || fs.NFlag() != fieldCount || *data == "" || *collection == "" || *caPath == "" {
		return errDAVSourceRegisterUsage
	}
	port, err := davNativeManagementPort(*listen)
	if err != nil {
		return err
	}
	ca, err := loadDAVSourceCA(*caPath)
	if err != nil {
		return err
	}
	registry, err := core.OpenNativeDAVRegistry(*data, port)
	if err != nil {
		return err
	}
	selected, err := registry.Prepare(*collection, ca, *privateLAN, *privateIP)
	if err != nil {
		return err
	}
	if err = registry.Publish(selected); err != nil {
		return err
	}
	if _, err = fmt.Fprintln(out, "dav-source registered; native restart required"); err != nil {
		return errors.New("dav_source_registration_receipt_unavailable")
	}
	return nil
}

func loadRegisteredDAVSource(data, managementPort string) (string, *x509.Certificate, error) {
	endpoint, ca, privateLAN, _, err := loadRegisteredDAVSelection(data, managementPort)
	if privateLAN && err == nil {
		return "", nil, davsource.ErrInput
	}
	return endpoint, ca, err
}

func loadRegisteredDAVSelection(data, managementPort string) (string, *x509.Certificate, bool, string, error) {
	return readRegisteredDAVSelection(data, managementPort, "")
}

// An explicit source ID is a process-local selection from the canonical
// owner-private registry. It never changes the live/default source or opens
// a different authority if the selected ID is missing/unavailable.
func readRegisteredDAVSelection(data, managementPort, sourceID string) (string, *x509.Certificate, bool, string, error) {
	registry, err := core.OpenNativeDAVRegistry(data, managementPort)
	if err != nil {
		return "", nil, false, "", err
	}
	book, _, err := registry.Catalog()
	if err != nil {
		return "", nil, false, "", davsource.ErrInput
	}
	if sourceID == "" {
		sourceID = book.Active
	}
	item, ok := book.Source(sourceID)
	if !ok {
		return "", nil, false, "", davsource.ErrInput
	}
	ca, err := x509.ParseCertificate(item.CA)
	if err != nil {
		return "", nil, false, "", davsource.ErrInput
	}
	return item.Collection, ca, item.PrivateLAN, item.PrivateIP, nil
}

// davNativeManagementPort keeps CLI consumers on the same literal native
// address contract as the offline registrar.
func davNativeManagementPort(listen string) (string, error) {
	addr, err := netip.ParseAddrPort(listen)
	if err != nil || addr.Port() == 0 || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" {
		return "", davsource.ErrInput
	}
	return strconv.Itoa(int(addr.Port())), nil
}
