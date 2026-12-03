/*
Copyright 2020 Skyscanner Limited.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package signer

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha3"
	"crypto/x509"
	"errors"
	"fmt"
	"io"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/Skyscanner/kms-issuer/v4/pkg/interfaces"
)

// maxRawMessageSize is the largest message KMS accepts with MessageType RAW.
const maxRawMessageSize = 4096

// KMSSigner implements the crypto/Signer interface that can be used for signing operations
// using an AWS KMS key. see https://golang.org/pkg/crypto/#Signer
//
// The KMS signing algorithm is chosen from the key type: RSA keys use RSASSA-PKCS1-v1_5 or
// RSASSA-PSS with the hash in the signer options, NIST P-256/P-384/P-521 keys use ECDSA with
// the hash fixed by their curve, and ML-DSA keys use ML_DSA_SHAKE_256 over the whole message.
type KMSSigner struct {
	// client is and instance of the aws kms client
	client interfaces.KMSClient
	// keyID is the KMS Key Id used for signing
	keyID string
	// public key
	publicKey crypto.PublicKey
}

// New returns a KMSSigner instance given and AWS client and a KMS key used for signing.
// The key must be an asymmetric SIGN_VERIFY key with an RSA, ECC_NIST_P256, ECC_NIST_P384,
// ECC_NIST_P521 or ML_DSA key spec.
// TODO: implement PublicKey caching with periodical refresh
func New(ctx context.Context, client interfaces.KMSClient, keyID string) (*KMSSigner, error) {
	response, err := client.GetPublicKey(ctx, &kms.GetPublicKeyInput{
		KeyId: &keyID,
	})
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKIXPublicKey(response.PublicKey)
	if err != nil {
		return nil, err
	}
	switch key := key.(type) {
	case *rsa.PublicKey, *mldsa.PublicKey:
	case *ecdsa.PublicKey:
		if _, _, err := ecdsaAlgorithm(key.Curve); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("kms signer: unsupported KMS public key type %T", key)
	}
	return &KMSSigner{
		client:    client,
		keyID:     keyID,
		publicKey: key,
	}, nil
}

// Public returns the public key corresponding to the opaque, private key.
func (s *KMSSigner) Public() crypto.PublicKey {
	return s.publicKey
}

// Sign signs digest with the KMS key.
//
// For RSA and ECDSA keys, digest is the message hashed with opts.HashFunc(). For ML-DSA keys,
// opts.HashFunc() is zero and digest is the whole message, as crypto/x509 passes it, or
// crypto.MLDSAMu with digest the 64-byte message representative μ.
// For compatibility, nil options with an RSA key select PKCS #1 v1.5 with SHA-256.
// All other key types require explicit options.
func (s *KMSSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	input, err := s.signInput(digest, opts)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Sign(context.TODO(), input)
	if err != nil {
		return nil, err
	}
	return resp.Signature, nil
}

func (s *KMSSigner) signInput(digest []byte, opts crypto.SignerOpts) (*kms.SignInput, error) {
	if opts == nil {
		if _, ok := s.publicKey.(*rsa.PublicKey); !ok {
			return nil, errors.New("kms signer: signer options are required")
		}
		opts = crypto.SHA256
	}
	input := &kms.SignInput{
		KeyId:       &s.keyID,
		Message:     digest,
		MessageType: kmstypes.MessageTypeDigest,
	}
	var err error
	switch pub := s.publicKey.(type) {
	case *rsa.PublicKey:
		input.SigningAlgorithm, err = rsaSigningAlgorithm(opts)
	case *ecdsa.PublicKey:
		input.SigningAlgorithm, err = ecdsaSigningAlgorithm(pub, opts.HashFunc())
	case *mldsa.PublicKey:
		err = setMLDSAInput(input, pub, opts)
	default:
		err = fmt.Errorf("kms signer: unsupported public key type %T", pub)
	}
	if err != nil {
		return nil, err
	}
	return input, nil
}

func rsaSigningAlgorithm(opts crypto.SignerOpts) (kmstypes.SigningAlgorithmSpec, error) {
	hash := opts.HashFunc()
	pss, isPSS := opts.(*rsa.PSSOptions)
	if isPSS && pss.SaltLength != rsa.PSSSaltLengthEqualsHash && pss.SaltLength != hash.Size() {
		return "", errors.New("kms signer: RSASSA-PSS signing requires a salt as long as the hash")
	}
	return rsaAlgorithm(hash, isPSS)
}

func ecdsaSigningAlgorithm(pub *ecdsa.PublicKey, hash crypto.Hash) (kmstypes.SigningAlgorithmSpec, error) {
	algorithm, curveHash, err := ecdsaAlgorithm(pub.Curve)
	if err != nil {
		return "", err
	}
	if hash != curveHash {
		return "", fmt.Errorf("kms signer: %s keys sign %s digests, not %s", pub.Curve.Params().Name, curveHash, hash)
	}
	return algorithm, nil
}

// setMLDSAInput signs the message itself: RAW up to KMS's 4096-byte limit, and through its
// external μ beyond it. A caller that passes crypto.MLDSAMu supplies μ itself.
func setMLDSAInput(input *kms.SignInput, pub *mldsa.PublicKey, opts crypto.SignerOpts) error {
	if o, ok := opts.(*mldsa.Options); ok && o.Context != "" {
		return errors.New("kms signer: KMS does not support ML-DSA context strings")
	}
	input.SigningAlgorithm = kmstypes.SigningAlgorithmSpecMlDsaShake256
	switch hash := opts.HashFunc(); {
	case hash == crypto.MLDSAMu:
		if len(input.Message) != 64 {
			return fmt.Errorf("kms signer: ML-DSA message representative must be 64 bytes, got %d", len(input.Message))
		}
		input.MessageType = kmstypes.MessageTypeExternalMu
	case hash != 0:
		return fmt.Errorf("kms signer: ML-DSA keys sign the message itself, not a %s digest", hash)
	case len(input.Message) <= maxRawMessageSize:
		input.MessageType = kmstypes.MessageTypeRaw
	default:
		// FIPS 204, Algorithm 7, line 6, with an empty context.
		input.MessageType = kmstypes.MessageTypeExternalMu
		input.Message = externalMu(pub, input.Message)
	}
	return nil
}

func rsaAlgorithm(hash crypto.Hash, pss bool) (kmstypes.SigningAlgorithmSpec, error) {
	switch {
	case hash == crypto.SHA256 && pss:
		return kmstypes.SigningAlgorithmSpecRsassaPssSha256, nil
	case hash == crypto.SHA384 && pss:
		return kmstypes.SigningAlgorithmSpecRsassaPssSha384, nil
	case hash == crypto.SHA512 && pss:
		return kmstypes.SigningAlgorithmSpecRsassaPssSha512, nil
	case hash == crypto.SHA256:
		return kmstypes.SigningAlgorithmSpecRsassaPkcs1V15Sha256, nil
	case hash == crypto.SHA384:
		return kmstypes.SigningAlgorithmSpecRsassaPkcs1V15Sha384, nil
	case hash == crypto.SHA512:
		return kmstypes.SigningAlgorithmSpecRsassaPkcs1V15Sha512, nil
	}
	return "", fmt.Errorf("kms signer: unsupported RSA hash %s", hash)
}

// ecdsaAlgorithm returns the only KMS signing algorithm for a curve and the hash it signs.
func ecdsaAlgorithm(curve elliptic.Curve) (kmstypes.SigningAlgorithmSpec, crypto.Hash, error) {
	switch curve {
	case elliptic.P256():
		return kmstypes.SigningAlgorithmSpecEcdsaSha256, crypto.SHA256, nil
	case elliptic.P384():
		return kmstypes.SigningAlgorithmSpecEcdsaSha384, crypto.SHA384, nil
	case elliptic.P521():
		return kmstypes.SigningAlgorithmSpecEcdsaSha512, crypto.SHA512, nil
	}
	return "", 0, fmt.Errorf("kms signer: unsupported ECDSA curve %s", curve.Params().Name)
}

// externalMu returns μ = SHAKE256(SHAKE256(pk, 64) || 0 || 0 || message, 64), the message
// representative ML-DSA signs for message under an empty context.
func externalMu(pub *mldsa.PublicKey, message []byte) []byte {
	// SHAKE writes and reads never fail.
	h := sha3.NewSHAKE256()
	_, _ = h.Write(sha3.SumSHAKE256(pub.Bytes(), 64))
	_, _ = h.Write([]byte{0, 0}) // pure ML-DSA domain separator, then the context length
	_, _ = h.Write(message)
	mu := make([]byte, 64)
	_, _ = h.Read(mu)
	return mu
}
