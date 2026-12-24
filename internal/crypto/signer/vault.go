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
	Client    *vaultapi.Logical
	KeyName   string // Transit key name
	MountPath string // e.g. "transit" (configurable, since dev vs. prod mounts differ)
}

func NewVaultSigner(ctx context.Context, addr, token, mountPath, keyName string, pemChain []byte) (jose.Signer, error) {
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
			Client:    client.Logical(),
			KeyName:   keyName,
			MountPath: mountPath,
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
