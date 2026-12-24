package signer_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	vaultapi "github.com/hashicorp/vault/api"
	"github.com/nais/digdirator/internal/crypto/signer"
	pkgcrypto "github.com/nais/digdirator/pkg/crypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- NewVaultSigner ---

func TestNewVaultSigner_RejectsKeyVersionBelowOne(t *testing.T) {
	pemBytes := generateSelfSignedCertPEM(t)

	for _, v := range []int{0, -1} {
		_, err := signer.NewVaultSigner(t.Context(), "http://127.0.0.1:8200", "test-token", "transit", "digdirator", v, pemBytes)
		require.Error(t, err, "key version %d should be rejected", v)
		assert.Contains(t, err.Error(), "must be >= 1")
	}
}

func TestNewVaultSigner_RequiresToken(t *testing.T) {
	pemBytes := generateSelfSignedCertPEM(t)

	_, err := signer.NewVaultSigner(t.Context(), "http://127.0.0.1:8200", "", "transit", "digdirator", 1, pemBytes)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "vault token is required")
}

func TestNewVaultSigner_RequiresAtLeastOneCertificate(t *testing.T) {
	_, err := signer.NewVaultSigner(t.Context(), "http://127.0.0.1:8200", "test-token", "transit", "digdirator", 1, []byte("not a pem cert chain"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no certificates found")
}

func TestNewVaultSigner_SucceedsWithValidInputs(t *testing.T) {
	pemBytes := generateSelfSignedCertPEM(t)

	s, err := signer.NewVaultSigner(t.Context(), "http://127.0.0.1:8200", "test-token", "transit", "digdirator", 3, pemBytes)
	require.NoError(t, err)
	require.NotNil(t, s)

	// NewVaultSigner builds a ConfigurableSigner wrapping a VaultByteSigner; assert both
	// the backend fields and the x5c header got wired through correctly.
	configurable, ok := s.(signer.ConfigurableSigner)
	require.True(t, ok, "expected a signer.ConfigurableSigner")

	vaultByteSigner, ok := configurable.ByteSigner.(signer.VaultByteSigner)
	require.True(t, ok, "expected a signer.VaultByteSigner")
	assert.Equal(t, "digdirator", vaultByteSigner.KeyName)
	assert.Equal(t, 3, vaultByteSigner.KeyVersion)
	assert.Equal(t, "transit", vaultByteSigner.MountPath)

	x5c, ok := configurable.SignerOptions.ExtraHeaders["x5c"].([]string)
	require.True(t, ok, "expected x5c header to be set")
	require.Len(t, x5c, 1)
}

// --- VaultByteSigner.SignBytes ---

func TestVaultByteSigner_SignBytes_Success(t *testing.T) {
	payload := []byte("hello from digdirator")
	wantDigest := sha256.Sum256(payload)
	wantSig := []byte{0xDE, 0xAD, 0xBE, 0xEF}

	var gotPath string
	var gotBody map[string]interface{}

	srv := newFakeVaultServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		require.NoError(t, json.NewDecoder(r.Body).Decode(&gotBody))

		writeVaultSecret(w, map[string]interface{}{
			"signature": "vault:v2:" + base64.StdEncoding.EncodeToString(wantSig),
		})
	})
	defer srv.Close()

	vbs := signer.VaultByteSigner{
		Client:     newTestVaultLogicalClient(t, srv.URL),
		KeyName:    "digdirator",
		KeyVersion: 2,
		MountPath:  "transit",
	}

	got, err := vbs.SignBytes(payload)
	require.NoError(t, err)
	assert.Equal(t, wantSig, got)

	assert.Equal(t, "/v1/transit/sign/digdirator", gotPath)
	assert.Equal(t, base64.StdEncoding.EncodeToString(wantDigest[:]), gotBody["input"])
	assert.Equal(t, true, gotBody["prehashed"])
	assert.Equal(t, "sha2-256", gotBody["hash_algorithm"])
	assert.Equal(t, "pkcs1v15", gotBody["signature_algorithm"])
	// JSON numbers decode as float64 on the receiving end.
	assert.Equal(t, float64(2), gotBody["key_version"])
}

func TestVaultByteSigner_SignBytes_UsesConfiguredMountPath(t *testing.T) {
	var gotPath string
	srv := newFakeVaultServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		writeVaultSecret(w, map[string]interface{}{"signature": "vault:v1:" + base64.StdEncoding.EncodeToString([]byte{0x01})})
	})
	defer srv.Close()

	vbs := signer.VaultByteSigner{
		Client:     newTestVaultLogicalClient(t, srv.URL),
		KeyName:    "my-key",
		KeyVersion: 1,
		MountPath:  "some/custom/mount",
	}

	_, err := vbs.SignBytes([]byte("payload"))
	require.NoError(t, err)
	assert.Equal(t, "/v1/some/custom/mount/sign/my-key", gotPath)
}

func TestVaultByteSigner_SignBytes_NoDataInResponse(t *testing.T) {
	srv := newFakeVaultServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeVaultSecret(w, nil)
	})
	defer srv.Close()

	vbs := signer.VaultByteSigner{Client: newTestVaultLogicalClient(t, srv.URL), KeyName: "k", KeyVersion: 1, MountPath: "transit"}

	_, err := vbs.SignBytes([]byte("payload"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "vault returned no data")
}

func TestVaultByteSigner_SignBytes_MissingSignatureField(t *testing.T) {
	srv := newFakeVaultServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeVaultSecret(w, map[string]interface{}{"not_signature": "oops"})
	})
	defer srv.Close()

	vbs := signer.VaultByteSigner{Client: newTestVaultLogicalClient(t, srv.URL), KeyName: "k", KeyVersion: 1, MountPath: "transit"}

	_, err := vbs.SignBytes([]byte("payload"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "missing string")
}

func TestVaultByteSigner_SignBytes_MalformedSignatureFormat(t *testing.T) {
	srv := newFakeVaultServer(t, func(w http.ResponseWriter, r *http.Request) {
		// Missing the "vault:v<n>:" envelope Transit normally returns.
		writeVaultSecret(w, map[string]interface{}{"signature": "not-a-vault-signature"})
	})
	defer srv.Close()

	vbs := signer.VaultByteSigner{Client: newTestVaultLogicalClient(t, srv.URL), KeyName: "k", KeyVersion: 1, MountPath: "transit"}

	_, err := vbs.SignBytes([]byte("payload"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected vault signature format")
}

func TestVaultByteSigner_SignBytes_VaultError(t *testing.T) {
	srv := newFakeVaultServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"errors": []string{"permission denied"},
		})
	})
	defer srv.Close()

	vbs := signer.VaultByteSigner{Client: newTestVaultLogicalClient(t, srv.URL), KeyName: "k", KeyVersion: 1, MountPath: "transit"}

	_, err := vbs.SignBytes([]byte("payload"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "signing digest with vault")
}

// --- test helpers ---

// newFakeVaultServer returns an httptest.Server that runs handler for the sign request.
func newFakeVaultServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler(w, r)
	}))
}

// writeVaultSecret writes a minimal, valid Vault API response envelope carrying data.
// Based on Vault's documented HTTP API response shape; if the installed vault/api version
// expects additional fields, a test failure here will point at this helper first.
func writeVaultSecret(w http.ResponseWriter, data map[string]interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"request_id":     "test-request-id",
		"lease_id":       "",
		"renewable":      false,
		"lease_duration": 0,
		"data":           data,
	})
}

// newTestVaultLogicalClient builds a real *vaultapi.Client pointed at the given test server
// address, the same way signer.NewVaultSigner does, and returns its Logical() client.
func newTestVaultLogicalClient(t *testing.T, addr string) *vaultapi.Logical {
	t.Helper()
	cfg := vaultapi.DefaultConfig()
	cfg.Address = addr
	client, err := vaultapi.NewClient(cfg)
	require.NoError(t, err)
	client.SetToken("test-token")
	return client.Logical()
}

// generateSelfSignedCertPEM builds a throwaway self-signed certificate for tests that only
// need *some* valid PEM certificate to build an x5c header from — it is not meant to relate
// to any Vault-held key, since these tests never check x5c against a real signature.
func generateSelfSignedCertPEM(t *testing.T) []byte {
	t.Helper()

	privateKey, err := pkgcrypto.GenerateRSAKey()
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "digdirator-test",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	require.NoError(t, err)

	var buf bytes.Buffer
	require.NoError(t, pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes}))
	return buf.Bytes()
}

// Sanity check that the fake cert helper itself produces something x509 can parse, so a
// failure in the tests above points at vault.go rather than at this test helper.
func TestGenerateSelfSignedCertPEM_IsValid(t *testing.T) {
	pemBytes := generateSelfSignedCertPEM(t)
	block, _ := pem.Decode(pemBytes)
	require.NotNil(t, block)
	_, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
}
