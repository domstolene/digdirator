package signer

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/go-jose/go-jose/v4"
	vaultapi "github.com/hashicorp/vault/api"
	"github.com/nais/digdirator/internal/crypto"
)

var _ ByteSigner = (*VaultByteSigner)(nil)

type VaultByteSigner struct {
	Client     *vaultapi.Logical
	KeyName    string // Transit key name
	KeyVersion int    // Transit key version that corresponds to the certificate's public key
	MountPath  string // e.g. "transit" (configurable, since dev vs. prod mounts differ)
}

// NewVaultSigner builds a signer backed by Vault's Transit secrets engine.
//
// keyVersion MUST be pinned to the Transit key version whose public key matches the
// certificate in pemChain. Transit keys can be rotated to a new version at any time;
// signing with "whatever the latest version is" would silently start producing
// signatures that don't verify against the x5c certificate advertised in the JWT header,
// breaking DigDir authentication in a way that's hard to diagnose. There is deliberately
// no "use latest version" default here.
func NewVaultSigner(ctx context.Context, addr, token, mountPath, keyName string, keyVersion int, pemChain []byte) (jose.Signer, error) {
	if keyVersion < 1 {
		return nil, fmt.Errorf("vault key version must be >= 1 (got %d); it must be pinned to the version matching the supplied certificate", keyVersion)
	}

	certs, err := crypto.ConvertPEMChainToX509Chain(pemChain)
	if err != nil {
		return nil, fmt.Errorf("converting PEM cert chain to X509 cert chain: %w", err)
	}

	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificates found in PEM chain")
	}

	opts := &jose.SignerOptions{}
	opts.WithType("JWT")
	opts.WithHeader("x5c", crypto.ConvertX509CertificatesToX5c(certs))

	vaultConfig := vaultapi.DefaultConfig()
	vaultConfig.Address = addr

	client, err := vaultapi.NewClient(vaultConfig)
	if err != nil {
		return nil, fmt.Errorf("creating vault client: %w", err)
	}
	if token == "" {
		return nil, fmt.Errorf("vault token is required: Kubernetes authentication is not implemented")
	}
	client.SetToken(token)

	return ConfigurableSigner{
		SignerOptions: opts,
		ByteSigner: VaultByteSigner{
			Client:     client.Logical(),
			KeyName:    keyName,
			KeyVersion: keyVersion,
			MountPath:  mountPath,
		},
	}, nil
}

func (v VaultByteSigner) SignBytes(payload []byte) ([]byte, error) {
	digest := sha256.Sum256(payload)

	data := map[string]interface{}{
		"input":               base64.StdEncoding.EncodeToString(digest[:]),
		"prehashed":           true,
		"hash_algorithm":      "sha2-256",
		"signature_algorithm": "pkcs1v15",
		"key_version": v.KeyVersion,
	}

	path := fmt.Sprintf("%s/sign/%s", v.MountPath, v.KeyName)

	secret, err := v.Client.Write(path, data)
	if err != nil {
		return nil, fmt.Errorf("signing digest with vault: %w", err)
	}
	if secret == nil || secret.Data == nil {
		return nil, fmt.Errorf("vault returned no data for sign request at %q", path)
	}

	sigRaw, ok := secret.Data["signature"].(string)
	if !ok {
		return nil, fmt.Errorf("vault response missing string \"signature\" field")
	}

	// Vault's Transit sign response is of the form "vault:v<version>:<base64-signature>".
	parts := strings.SplitN(sigRaw, ":", 3)
	if len(parts) != 3 {
		return nil, fmt.Errorf("unexpected vault signature format: %q", sigRaw)
	}

	sig, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("decoding vault signature: %w", err)
	}

	return sig, nil
}
