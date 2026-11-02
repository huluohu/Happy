//go:build ignore

// One-hour synthetic frontend material for owned GUI acceptance only.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	if len(os.Args) != 2 {
		panic("owned fixture directory required")
	}
	dir := os.Args[1]
	if !filepath.IsAbs(dir) || !strings.HasPrefix(filepath.Base(dir), "happy-m02-acceptance-") {
		panic("not owned fixture path")
	}
	info, e := os.Lstat(dir)
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		panic("invalid owned directory")
	}
	marker, e := os.ReadFile(filepath.Join(dir, ".happy-test-only"))
	if e != nil || string(marker) != "happy-m02-synthetic-v1\n" {
		panic("missing ownership marker")
	}
	output := []map[string]string{}
	count := 3
	if os.Getenv("HAPPY_FRONTEND_DOMAIN") == "1" {
		count = 4
	}
	if os.Getenv("HAPPY_FRONTEND_WILDCARD") == "1" {
		count = 6
	}
	for i := 0; i < count; i++ {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			panic(e)
		}
		host := "business.test"
		if os.Getenv("HAPPY_FRONTEND_SNI") == "1" && i == 1 {
			host = "second.test"
		}
		if i == 3 {
			host = "xn--fsq.test"
		}
		names := []string{host}
		if i >= 4 {
			names = []string{"*.xn--fsq.test"}
		}
		if i == 5 {
			names = append(names, "api.xn--fsq.test")
		}
		cert := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), DNSNames: names, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
		der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
		if e != nil {
			panic(e)
		}
		raw, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			panic(e)
		}
		kp := filepath.Join(dir, fmt.Sprintf("synthetic-frontend-%d.key.pem", i))
		f, e := os.OpenFile(kp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			panic(e)
		}
		_, e = f.Write(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))
		clear(raw)
		if closeError := f.Close(); e != nil || closeError != nil {
			panic("owned key write failed")
		}
		pub, e := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if e != nil {
			panic(e)
		}
		digest := sha256.Sum256(pub)
		output = append(output, map[string]string{"certificatePEM": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), "keyPath": kp, "spki": base64.StdEncoding.EncodeToString(digest[:])})
	}
	if e = json.NewEncoder(os.Stdout).Encode(output); e != nil {
		panic(e)
	}
}
