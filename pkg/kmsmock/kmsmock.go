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

package kmsmock

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/google/uuid"

	"github.com/Skyscanner/kms-issuer/v4/pkg/interfaces"
)

// maxRawMessageSize is the largest message KMS accepts with MessageType RAW.
const maxRawMessageSize = 4096

var (
	privateKey = []byte(`
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAwySom9ZEPwxZ0v020XI8RDi9dzWtnIRzl4P4S2mHiap47Css
QPxcxlUdsg+cnh+2XO1krhQlv3ww9E1OjvUa/E/Otpus/DuDsap7KTwUEDZqK35N
lZB/fpNlx9ck4KzoZl9Sc1CUw0MyVX3nm89bEgP/6EAspj125ZaA7VIdxdA4SsTZ
Ce1ijYVBs79vi1GWFz/U4uHP+e8dugGtxBCuKED8cgHmj31sxJB2BZuuoOEsUxGR
5w2MA2fCur3HPc8kcaXhFqcB76RwEMOCWHMW8s0/gwFwaj2kncR4Msd6WLXDvemI
z46TKCJI3LlSANsHhXfEILidgN9fLoecOQMP1QIDAQABAoIBAAERkJKbF+N69vNs
6mLAAEdRsZ/IT6bSlbntu0L/7KhNDSpeUQWSjDYcsfpI3E0mXt+7Xczb58CL570w
nJXvZCzbK8IieJrzmK5XK4nJt9oTNazLmQz/+MltghttQ25aAWEPVd73r/tC41L9
wlRp4bnWtpoF+JvSggtBYRV2R6wocl239xvQhrxtOBtcuU5Cz3GR5xpNZSQ2KxuM
WSbZ7y6PP5bkcpFaxA7srVo7UAGYSQsGSDVyg0Js8yATbrDclhrEAXjR92RuA/5o
OYfzoIcgkO1mgdK3ZdBqnh4qzH/c16klv5Vay691JcNqToI8gWQZ1Sd1uMSeq6XB
SWA6xJECgYEA9w05r4Oe55oB5mQhWwN3js/AIw/9RWDorJed66uHoaT1tGCzeBWs
Btxc9QKtaPlNtHf+S8BFThicSodk4B1os+p4ryVmYvL/BoSqZPvhADJ1ND59mcT7
vwReO49J8fLjyjrycohrcYQO2t6m2gZRUbfpQxkSdLdEcO76hqyI6rECgYEAyjYd
U5nyEZpkOE/ed/qUD1qbSLlMQE/tHfwOZalKYizvwDvLSqdT6k6JsJuMLMcxtz1L
PwVlKxHp/8j/QwHEa5fBBDk/O6jKD3M8yg/uHEC1+T6R38h4Bzv0fyeuXyjQI5TE
m/bnOy/+ohqB8a06MNKwBtGxAXczYR9qUsCT+GUCgYEAw6QiiX6HCUups4SZ8ZRG
Sr70ng+cdyOuPnd25NmaeATFWwm1NiSbbXd22cQ8BURgJ8lahSyG9biBlHeyB9Ti
RJAq8DCC61sZYFURBxV8cgaDUFMobexTnEpeQXZQjZzWjSCvPMoRo/x7MxJdOY0F
OtyUicFCH1G+jlyB4sKhTpECgYA8+L41BBlCh4wqkqKhCLR2QLrL3duJFNCJlwP8
UWR1X9lW3HC67ONXpiDMWMqWgeWSu++hbA4KQ5eMId4eJT1Ft/diP6S6Z3Wt3PB6
eP0yFa0JH326vWa7v69EXAGu/c5svCHgaT1l0l30IQwHhFUkfZLIK5g0ue2LHn7f
vuOfJQKBgQCalMj/BczrsYXvwF8n+mSgSJ1Q3Dbz7OGtcPQjsmORXB6cVnPqSwlz
Oc8K7aRu5LzBTvVkXYVMhtOoQrBJwJAr9JpC0kU3QGsP8B/ImDgfqtx50cb2EJmi
Ce+P5wm/tp+Zl38cj6s1xlld+H9IfKrqcpdlQ4fJKzfrPWM7jgpcUw==
-----END RSA PRIVATE KEY-----
`)
)

// KMSMock Define a simple mock of the KMS client
type KMSMock struct {
	keys    map[string]*kms.CreateKeyInput
	signers map[string]crypto.Signer
	alias   map[string]string
}

// Ensure KMSMock implements interface
var _ interfaces.KMSClient = &KMSMock{}

// New creates a new KMSMock instance
func New() *KMSMock {
	return &KMSMock{
		keys:    map[string]*kms.CreateKeyInput{},
		signers: map[string]crypto.Signer{},
		alias:   map[string]string{},
	}
}

// CreateKey mocks of the KMS CreateKey method.
// Returns a valid CreateKeyOutput response
func (m *KMSMock) CreateKey(_ context.Context, input *kms.CreateKeyInput, _ ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
	signer, err := newSigner(input.KeySpec)
	if err != nil {
		return nil, err
	}
	uid := uuid.New().String()
	m.keys[uid] = input
	m.signers[uid] = signer
	return &kms.CreateKeyOutput{
		KeyMetadata: &kmstypes.KeyMetadata{
			KeyId: aws.String(uid),
		},
	}, nil
}

// CreateAlias mocks of the KMS CreateAlias method.
// Returns a valid CreateAliasOutput response
func (m *KMSMock) CreateAlias(_ context.Context, input *kms.CreateAliasInput, _ ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
	m.alias[aws.ToString(input.AliasName)] = aws.ToString(input.TargetKeyId)
	return &kms.CreateAliasOutput{}, nil
}

// DeleteAlias mocks of the KMS DeleteAlias method.
// Returns a valid DeleteAliasOutput response
func (m *KMSMock) DeleteAlias(_ context.Context, input *kms.DeleteAliasInput, _ ...func(*kms.Options)) (*kms.DeleteAliasOutput, error) {
	delete(m.alias, aws.ToString(input.AliasName))
	return &kms.DeleteAliasOutput{}, nil
}

// DescribeKey mocks of the KMS DescribeKey method.
// Returns a valid DescribeKeyOutput response
func (m *KMSMock) DescribeKey(_ context.Context, input *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	keyID := aws.ToString(input.KeyId)
	// fetch key id from alias
	if strings.HasPrefix(keyID, "alias/") {
		keyID = m.alias[keyID]
		if keyID == "" {
			return nil, &kmstypes.NotFoundException{}
		}
	}
	return &kms.DescribeKeyOutput{
		KeyMetadata: &kmstypes.KeyMetadata{
			KeyId: aws.String(keyID),
		},
	}, nil
}

// ListResourceTags mocks of the KMS ListResourceTags method.
func (m *KMSMock) ListResourceTags(_ context.Context, input *kms.ListResourceTagsInput, _ ...func(*kms.Options)) (*kms.ListResourceTagsOutput, error) {
	if key, ok := m.keys[aws.ToString(input.KeyId)]; ok {
		return &kms.ListResourceTagsOutput{
			Tags: key.Tags,
		}, nil
	}
	return nil, &kmstypes.NotFoundException{}
}

// ScheduleKeyDeletion mocks of the KMS ScheduleKeyDeletion method.
func (m *KMSMock) ScheduleKeyDeletion(_ context.Context, input *kms.ScheduleKeyDeletionInput, _ ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
	if _, ok := m.keys[aws.ToString(input.KeyId)]; ok {
		return &kms.ScheduleKeyDeletionOutput{}, nil
	}
	return nil, &kmstypes.NotFoundException{}
}

// GetPublicKey mocks of the KMS GetPublicKey method.
func (m *KMSMock) GetPublicKey(_ context.Context, input *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	keyID := aws.ToString(input.KeyId)
	key, ok := m.keys[keyID]
	if !ok {
		return nil, &kmstypes.NotFoundException{}
	}
	der, err := x509.MarshalPKIXPublicKey(m.signers[keyID].Public())
	if err != nil {
		return nil, err
	}
	return &kms.GetPublicKeyOutput{
		KeySpec:   key.KeySpec,
		KeyUsage:  key.KeyUsage,
		PublicKey: der,
	}, nil
}

// Sign mocks of the KMS Sign method. Like KMS, it rejects a signing algorithm that doesn't
// match the key spec, and a message whose MessageType or length the algorithm doesn't accept.
// An empty SigningAlgorithm on an RSA key means RSASSA_PKCS1_V1_5_SHA_256 over a digest.
func (m *KMSMock) Sign(_ context.Context, input *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	signer, found := m.signers[aws.ToString(input.KeyId)]
	if !found {
		return nil, &kmstypes.NotFoundException{}
	}
	var message []byte
	var opts crypto.SignerOpts
	var err error
	switch key := signer.(type) {
	case *rsa.PrivateKey:
		message, opts, err = rsaSignRequest(input)
	case *ecdsa.PrivateKey:
		message, opts, err = ecdsaSignRequest(input, key.Curve)
	case *mldsa.PrivateKey:
		message, opts, err = mldsaSignRequest(input)
	default:
		return nil, invalidKeyUsage("unsupported signing key type %T", key)
	}
	if err != nil {
		return nil, err
	}
	signature, err := signer.Sign(rand.Reader, message, opts)
	if err != nil {
		return nil, err
	}
	return &kms.SignOutput{
		KeyId:            input.KeyId,
		Signature:        signature,
		SigningAlgorithm: input.SigningAlgorithm,
	}, nil
}

func invalidKeyUsage(format string, args ...any) error {
	return &kmstypes.InvalidKeyUsageException{Message: aws.String(fmt.Sprintf(format, args...))}
}

var rsaHashes = map[kmstypes.SigningAlgorithmSpec]crypto.Hash{
	"": crypto.SHA256,
	kmstypes.SigningAlgorithmSpecRsassaPkcs1V15Sha256: crypto.SHA256,
	kmstypes.SigningAlgorithmSpecRsassaPkcs1V15Sha384: crypto.SHA384,
	kmstypes.SigningAlgorithmSpecRsassaPkcs1V15Sha512: crypto.SHA512,
	kmstypes.SigningAlgorithmSpecRsassaPssSha256:      crypto.SHA256,
	kmstypes.SigningAlgorithmSpecRsassaPssSha384:      crypto.SHA384,
	kmstypes.SigningAlgorithmSpecRsassaPssSha512:      crypto.SHA512,
}

func rsaSignRequest(input *kms.SignInput) ([]byte, crypto.SignerOpts, error) {
	hash, known := rsaHashes[input.SigningAlgorithm]
	if !known {
		return nil, nil, invalidKeyUsage("%s is not valid for an RSA key", input.SigningAlgorithm)
	}
	var opts crypto.SignerOpts = hash
	if strings.HasPrefix(string(input.SigningAlgorithm), "RSASSA_PSS") {
		opts = &rsa.PSSOptions{Hash: hash, SaltLength: rsa.PSSSaltLengthEqualsHash}
	}
	digest, valid := digestOf(input, hash)
	if !valid {
		return nil, nil, invalidKeyUsage("bad %s message for %s", input.MessageType, input.SigningAlgorithm)
	}
	return digest, opts, nil
}

func ecdsaSignRequest(input *kms.SignInput, curve elliptic.Curve) ([]byte, crypto.SignerOpts, error) {
	algorithms := map[elliptic.Curve]kmstypes.SigningAlgorithmSpec{
		elliptic.P256(): kmstypes.SigningAlgorithmSpecEcdsaSha256,
		elliptic.P384(): kmstypes.SigningAlgorithmSpecEcdsaSha384,
		elliptic.P521(): kmstypes.SigningAlgorithmSpecEcdsaSha512,
	}
	hashes := map[elliptic.Curve]crypto.Hash{elliptic.P256(): crypto.SHA256, elliptic.P384(): crypto.SHA384, elliptic.P521(): crypto.SHA512}
	if algorithms[curve] != input.SigningAlgorithm {
		return nil, nil, invalidKeyUsage("%s is not valid for a %s key", input.SigningAlgorithm, curve.Params().Name)
	}
	digest, valid := digestOf(input, hashes[curve])
	if !valid {
		return nil, nil, invalidKeyUsage("bad %s message for %s", input.MessageType, input.SigningAlgorithm)
	}
	return digest, hashes[curve], nil
}

func mldsaSignRequest(input *kms.SignInput) ([]byte, crypto.SignerOpts, error) {
	if input.SigningAlgorithm != kmstypes.SigningAlgorithmSpecMlDsaShake256 {
		return nil, nil, invalidKeyUsage("%s is not valid for an ML-DSA key", input.SigningAlgorithm)
	}
	switch {
	case input.MessageType == kmstypes.MessageTypeRaw && len(input.Message) <= maxRawMessageSize:
		return input.Message, crypto.Hash(0), nil
	case input.MessageType == kmstypes.MessageTypeExternalMu && len(input.Message) == 64:
		return input.Message, crypto.MLDSAMu, nil
	}
	return nil, nil, invalidKeyUsage("bad %s message of %d bytes for ML_DSA_SHAKE_256", input.MessageType, len(input.Message))
}

// digestOf returns the digest KMS signs for a DIGEST or RAW message under hash.
func digestOf(input *kms.SignInput, hash crypto.Hash) ([]byte, bool) {
	switch input.MessageType {
	case kmstypes.MessageTypeDigest, "":
		return input.Message, len(input.Message) == hash.Size()
	case kmstypes.MessageTypeRaw:
		if len(input.Message) > maxRawMessageSize {
			return nil, false
		}
		h := hash.New()
		h.Write(input.Message)
		return h.Sum(nil), true
	}
	return nil, false
}

// newSigner returns key material for a key spec. RSA_2048, the default, uses the fixed key above.
func newSigner(spec kmstypes.KeySpec) (crypto.Signer, error) {
	switch spec {
	case "", kmstypes.KeySpecRsa2048:
		block, _ := pem.Decode(privateKey)
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case kmstypes.KeySpecRsa3072:
		return rsa.GenerateKey(rand.Reader, 3072)
	case kmstypes.KeySpecRsa4096:
		return rsa.GenerateKey(rand.Reader, 4096)
	case kmstypes.KeySpecEccNistP256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case kmstypes.KeySpecEccNistP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case kmstypes.KeySpecEccNistP521:
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case kmstypes.KeySpecMlDsa44:
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case kmstypes.KeySpecMlDsa65:
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case kmstypes.KeySpecMlDsa87:
		return mldsa.GenerateKey(mldsa.MLDSA87())
	}
	return nil, &kmstypes.UnsupportedOperationException{Message: aws.String(fmt.Sprintf("kmsmock: unsupported key spec %s", spec))}
}
