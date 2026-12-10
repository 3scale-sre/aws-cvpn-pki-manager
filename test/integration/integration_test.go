//go:build integration

// Package integration exercises a running ACPM container against a dev Vault
// seeded by test/tf-dataset1 (see `make integration-test`).
//
// Scope: everything ACPM does with Vault. Operations that need AWS (issuing a
// certificate, pushing the CRL to a Client VPN endpoint) cannot run here and are
// deliberately not covered; this suite is not an AWS end-to-end test.
package integration

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/vault/api"
)

const (
	pkiPath = "pki"
	rootCN  = "3scale Root CA"
)

var (
	acpmURL        = env("ACPM_URL", "http://127.0.0.1:8080")
	acpmNoVaultURL = env("ACPM_NOVAULT_URL", "http://127.0.0.1:8081")
	vaultAddr      = env("VAULT_ADDR", "http://127.0.0.1:8200")
	vaultToken     = env("VAULT_TOKEN", "myroot")
	httpClient     = &http.Client{Timeout: 30 * time.Second}
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func TestMain(m *testing.M) {
	for _, url := range []string{vaultAddr + "/v1/sys/health", acpmURL + "/readyz", acpmNoVaultURL + "/readyz"} {
		if err := waitReady(url, 90*time.Second); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	os.Exit(m.Run())
}

func waitReady(url string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last error
	for time.Now().Before(deadline) {
		resp, err := httpClient.Get(url)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			err = fmt.Errorf("status %d", resp.StatusCode)
		}
		last = err
		time.Sleep(time.Second)
	}
	return fmt.Errorf("%s not ready after %s: %w", url, timeout, last)
}

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	resp, err := httpClient.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("GET %s: reading body: %v", url, err)
	}
	return resp.StatusCode, string(body)
}

func vaultClient(t *testing.T) *api.Client {
	t.Helper()
	c, err := api.NewClient(api.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetAddress(vaultAddr); err != nil {
		t.Fatal(err)
	}
	c.SetToken(vaultToken)
	return c
}

// issue asks Vault directly for a client certificate and returns its serial
// (colon-separated hex, as Vault reports it).
func issue(t *testing.T, c *api.Client, cn string) string {
	t.Helper()
	secret, err := c.Logical().Write(pkiPath+"/issue/client", map[string]interface{}{"common_name": cn})
	if err != nil {
		t.Fatalf("issuing certificate for %s: %v", cn, err)
	}
	return secret.Data["serial_number"].(string)
}

func serialInt(t *testing.T, vaultSerial string) *big.Int {
	t.Helper()
	n, ok := new(big.Int).SetString(strings.ReplaceAll(vaultSerial, ":", ""), 16)
	if !ok {
		t.Fatalf("bad serial %q", vaultSerial)
	}
	return n
}

// acpmSerial is the serial format ACPM reports: dash-separated hex bytes.
func acpmSerial(vaultSerial string) string {
	return strings.ReplaceAll(vaultSerial, ":", "-")
}

type userCert struct {
	Serial    string    `json:"serial"`
	IssuerCN  string    `json:"issuerCN"`
	SubjectCN string    `json:"subjectCN"`
	NotBefore time.Time `json:"notBefore"`
	NotAfter  time.Time `json:"notAfter"`
	Revoked   bool      `json:"revoked"`
	PEM       string    `json:"certificate-pem"`
}

func TestProbes(t *testing.T) {
	t.Run("readyz does not depend on Vault", func(t *testing.T) {
		for name, base := range map[string]string{"vault": acpmURL, "no vault": acpmNoVaultURL} {
			code, body := get(t, base+"/readyz")
			if code != http.StatusOK || strings.TrimSpace(body) != "OK" {
				t.Errorf("%s: GET /readyz = %d %q, want 200 OK", name, code, body)
			}
		}
	})

	t.Run("healthz succeeds with Vault", func(t *testing.T) {
		code, body := get(t, acpmURL+"/healthz")
		var rsp map[string]string
		if err := json.Unmarshal([]byte(body), &rsp); err != nil || code != http.StatusOK || rsp["status"] != "ok" {
			t.Errorf("GET /healthz = %d %q, want 200 {status: ok}", code, body)
		}
	})

	t.Run("healthz fails without Vault", func(t *testing.T) {
		code, body := get(t, acpmNoVaultURL+"/healthz")
		var rsp map[string]string
		if err := json.Unmarshal([]byte(body), &rsp); err != nil {
			t.Fatalf("GET /healthz body %q is not the JSON error report: %v", body, err)
		}
		if code != http.StatusInternalServerError || rsp["status"] != "ko" || rsp["error"] == "" {
			t.Errorf("GET /healthz = %d %q, want 500 with status ko and an error", code, body)
		}
	})
}

func TestUsersAndCRL(t *testing.T) {
	c := vaultClient(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	alice, bob := "it-alice-"+suffix, "it-bob-"+suffix

	aliceOld := issue(t, c, alice)
	aliceNew := issue(t, c, alice)
	bobSerial := issue(t, c, bob)

	// Revoke through Vault itself, then rebuild the CRL deterministically.
	if _, err := c.Logical().Write(pkiPath+"/revoke", map[string]interface{}{"serial_number": aliceOld}); err != nil {
		t.Fatalf("revoking %s: %v", aliceOld, err)
	}
	if _, err := c.Logical().Read(pkiPath + "/crl/rotate"); err != nil {
		t.Fatalf("rotating CRL: %v", err)
	}

	t.Run("users", func(t *testing.T) {
		code, body := get(t, acpmURL+"/users")
		if code != http.StatusOK {
			t.Fatalf("GET /users = %d %q", code, body)
		}
		users := map[string][]userCert{}
		if err := json.Unmarshal([]byte(body), &users); err != nil {
			t.Fatalf("GET /users body is not the user map: %v\n%s", err, body)
		}

		for name, certs := range users {
			for _, cert := range certs {
				if cert.SubjectCN == "server.cvpn" || strings.HasPrefix(name, "server.") {
					t.Errorf("server certificate listed as user %q", name)
				}
			}
		}

		byUser := func(name string) map[string]userCert {
			m := map[string]userCert{}
			for _, cert := range users[name] {
				m[cert.Serial] = cert
			}
			return m
		}

		a := byUser(alice)
		if len(a) != 2 {
			t.Fatalf("user %s has %d certificates, want 2: %v", alice, len(a), a)
		}
		if cert, ok := a[acpmSerial(aliceOld)]; !ok || !cert.Revoked {
			t.Errorf("%s old certificate %s: present=%v revoked=%v, want present and revoked", alice, aliceOld, ok, cert.Revoked)
		}
		if cert, ok := a[acpmSerial(aliceNew)]; !ok || cert.Revoked {
			t.Errorf("%s new certificate %s: present=%v revoked=%v, want present and valid", alice, aliceNew, ok, cert.Revoked)
		}

		b := byUser(bob)
		cert, ok := b[acpmSerial(bobSerial)]
		if len(b) != 1 || !ok || cert.Revoked {
			t.Fatalf("user %s: got %v, want exactly %s unrevoked", bob, b, bobSerial)
		}
		if cert.SubjectCN != bob || cert.IssuerCN != rootCN {
			t.Errorf("bob certificate subject/issuer = %q/%q, want %q/%q", cert.SubjectCN, cert.IssuerCN, bob, rootCN)
		}
		if !cert.NotAfter.After(cert.NotBefore) || !cert.NotAfter.After(time.Now()) {
			t.Errorf("bob certificate validity %s..%s is not current", cert.NotBefore, cert.NotAfter)
		}
		block, _ := pem.Decode([]byte(cert.PEM))
		if block == nil {
			t.Fatalf("bob certificate-pem is not PEM: %q", cert.PEM)
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil || parsed.SerialNumber.Cmp(serialInt(t, bobSerial)) != 0 {
			t.Errorf("bob certificate-pem does not carry serial %s (err=%v)", bobSerial, err)
		}
	})

	t.Run("crl", func(t *testing.T) {
		code, body := get(t, acpmURL+"/crl")
		if code != http.StatusOK {
			t.Fatalf("GET /crl = %d %q", code, body)
		}
		var rsp map[string]string
		if err := json.Unmarshal([]byte(body), &rsp); err != nil {
			t.Fatalf("GET /crl body is not JSON: %v\n%s", err, body)
		}
		block, _ := pem.Decode([]byte(rsp["crl"]))
		if block == nil || block.Type != "X509 CRL" {
			t.Fatalf("crl field is not a PEM X509 CRL: %q", rsp["crl"])
		}
		list, err := x509.ParseRevocationList(block.Bytes)
		if err != nil {
			t.Fatalf("parsing CRL: %v", err)
		}
		revoked := map[string]bool{}
		for _, entry := range list.RevokedCertificateEntries {
			revoked[entry.SerialNumber.String()] = true
		}
		if !revoked[serialInt(t, aliceOld).String()] {
			t.Errorf("CRL does not list the revoked certificate %s", aliceOld)
		}
		for _, valid := range []string{aliceNew, bobSerial} {
			if revoked[serialInt(t, valid).String()] {
				t.Errorf("CRL lists the valid certificate %s", valid)
			}
		}
	})
}
