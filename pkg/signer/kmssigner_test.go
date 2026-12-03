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

package signer_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"

	mocks "github.com/Skyscanner/kms-issuer/v4/pkg/kmsmock"
	"github.com/Skyscanner/kms-issuer/v4/pkg/signer"

	"math/big"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Context("Signer", func() {

	Describe("Given a cert and valid KMS key", func() {

		It("should sign the certificate using KMS key", func() {
			cert := &x509.Certificate{
				SerialNumber: big.NewInt(2020),
				Subject: pkix.Name{
					CommonName: "Root CA",
				},
				NotBefore:             time.Now(),
				NotAfter:              time.Now().AddDate(10, 0, 0),
				IsCA:                  true,
				ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
				KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
				BasicConstraintsValid: true,
			}
			By("creating a KMS key")
			client := mocks.New()
			key, err := client.CreateKey(context.TODO(), &kms.CreateKeyInput{})
			Expect(err).To(BeNil())

			By("creating a new KMSSigner")
			signer, err := signer.New(context.TODO(), client, *key.KeyMetadata.KeyId)
			Expect(signer).NotTo(BeNil())
			Expect(err).To(BeNil())

			By("extracting the public key")
			pub := signer.Public()
			Expect(pub).NotTo(BeNil())

			By("signing the certificate")
			signedBytes, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, signer)
			Expect(err).To(BeNil())
			signed, err := x509.ParseCertificate(signedBytes)
			Expect(err).To(BeNil())

			By("verifying the signature is valid")
			roots := x509.NewCertPool()
			roots.AddCert(signed)
			_, err = signed.Verify(x509.VerifyOptions{
				Roots: roots,
			})
			Expect(err).To(BeNil())
		})
	})

	Describe("Given an invalid KMS key ID", func() {
		It("should fail", func() {
			client := mocks.New()
			By("erroring out")
			signer, err := signer.New(context.TODO(), client, "invalid key ID")
			Expect(signer).To(BeNil())
			Expect(err).NotTo(BeNil())
		})
	})

	Describe("Given keys of each supported type", func() {
		DescribeTable("should sign a self-signed CA with the algorithm the key type requires",
			func(spec kmstypes.KeySpec, sans int, wantSigAlg x509.SignatureAlgorithm, wantKMSAlg kmstypes.SigningAlgorithmSpec, wantType kmstypes.MessageType) {
				client := &recordingClient{KMSMock: mocks.New()}
				key, err := client.CreateKey(context.TODO(), &kms.CreateKeyInput{KeySpec: spec})
				Expect(err).To(BeNil())
				s, err := signer.New(context.TODO(), client, *key.KeyMetadata.KeyId)
				Expect(err).To(BeNil())

				tmpl := caTemplate()
				for i := range sans {
					tmpl.DNSNames = append(tmpl.DNSNames, fmt.Sprintf("service-%04d.namespace.svc.cluster.local", i))
				}
				der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, s.Public(), s)
				Expect(err).To(BeNil())
				cert, err := x509.ParseCertificate(der)
				Expect(err).To(BeNil())
				Expect(cert.SignatureAlgorithm).To(Equal(wantSigAlg))
				Expect(cert.CheckSignatureFrom(cert)).To(Succeed())

				Expect(client.inputs).To(HaveLen(1))
				Expect(client.inputs[0].SigningAlgorithm).To(Equal(wantKMSAlg))
				Expect(client.inputs[0].MessageType).To(Equal(wantType))
				if wantType == kmstypes.MessageTypeRaw {
					Expect(client.inputs[0].Message).To(Equal(cert.RawTBSCertificate))
				}
			},
			Entry("RSA_2048", kmstypes.KeySpecRsa2048, 0, x509.SHA256WithRSA, kmstypes.SigningAlgorithmSpecRsassaPkcs1V15Sha256, kmstypes.MessageTypeDigest),
			Entry("ECC_NIST_P384", kmstypes.KeySpecEccNistP384, 0, x509.ECDSAWithSHA384, kmstypes.SigningAlgorithmSpecEcdsaSha384, kmstypes.MessageTypeDigest),
			Entry("ML_DSA_44", kmstypes.KeySpecMlDsa44, 0, x509.MLDSA44, kmstypes.SigningAlgorithmSpecMlDsaShake256, kmstypes.MessageTypeRaw),
			Entry("ML_DSA_65", kmstypes.KeySpecMlDsa65, 0, x509.MLDSA65, kmstypes.SigningAlgorithmSpecMlDsaShake256, kmstypes.MessageTypeRaw),
			Entry("ML_DSA_87", kmstypes.KeySpecMlDsa87, 0, x509.MLDSA87, kmstypes.SigningAlgorithmSpecMlDsaShake256, kmstypes.MessageTypeRaw),
			Entry("ML_DSA_65 with a TBS over KMS's 4096-byte RAW limit", kmstypes.KeySpecMlDsa65, 100, x509.MLDSA65, kmstypes.SigningAlgorithmSpecMlDsaShake256, kmstypes.MessageTypeExternalMu),
		)

		It("should sign RSA-PSS when asked for it", func() {
			client := &recordingClient{KMSMock: mocks.New()}
			key, err := client.CreateKey(context.TODO(), &kms.CreateKeyInput{KeySpec: kmstypes.KeySpecRsa3072})
			Expect(err).To(BeNil())
			s, err := signer.New(context.TODO(), client, *key.KeyMetadata.KeyId)
			Expect(err).To(BeNil())
			tmpl := caTemplate()
			tmpl.SignatureAlgorithm = x509.SHA384WithRSAPSS
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, s.Public(), s)
			Expect(err).To(BeNil())
			cert, err := x509.ParseCertificate(der)
			Expect(err).To(BeNil())
			Expect(cert.CheckSignatureFrom(cert)).To(Succeed())
			Expect(client.inputs[0].SigningAlgorithm).To(Equal(kmstypes.SigningAlgorithmSpecRsassaPssSha384))
		})

		It("should preserve RSA SHA-256 signing with nil options", func() {
			client := &recordingClient{KMSMock: mocks.New()}
			key, err := client.CreateKey(context.TODO(), &kms.CreateKeyInput{KeySpec: kmstypes.KeySpecRsa2048})
			Expect(err).To(BeNil())
			s, err := signer.New(context.TODO(), client, *key.KeyMetadata.KeyId)
			Expect(err).To(BeNil())
			digest := sha256.Sum256([]byte("message"))

			signature, err := s.Sign(rand.Reader, digest[:], nil)
			Expect(err).To(BeNil())
			Expect(client.inputs).To(HaveLen(1))
			Expect(client.inputs[0].SigningAlgorithm).To(Equal(kmstypes.SigningAlgorithmSpecRsassaPkcs1V15Sha256))
			Expect(client.inputs[0].MessageType).To(Equal(kmstypes.MessageTypeDigest))
			Expect(client.inputs[0].Message).To(Equal(digest[:]))
			Expect(rsa.VerifyPKCS1v15(s.Public().(*rsa.PublicKey), crypto.SHA256, digest[:], signature)).To(Succeed())
		})

		DescribeTable("should refuse nil options for non-RSA keys before calling KMS",
			func(spec kmstypes.KeySpec) {
				client := &recordingClient{KMSMock: mocks.New()}
				key, err := client.CreateKey(context.TODO(), &kms.CreateKeyInput{KeySpec: spec})
				Expect(err).To(BeNil())
				s, err := signer.New(context.TODO(), client, *key.KeyMetadata.KeyId)
				Expect(err).To(BeNil())

				signature, err := s.Sign(rand.Reader, []byte("message"), nil)
				Expect(err).To(MatchError("kms signer: signer options are required"))
				Expect(signature).To(BeNil())
				Expect(client.inputs).To(BeEmpty())
			},
			Entry("ECDSA", kmstypes.KeySpecEccNistP384),
			Entry("ML-DSA", kmstypes.KeySpecMlDsa65),
		)

		It("should refuse a digest that doesn't match the ECDSA curve", func() {
			client := mocks.New()
			key, err := client.CreateKey(context.TODO(), &kms.CreateKeyInput{KeySpec: kmstypes.KeySpecEccNistP384})
			Expect(err).To(BeNil())
			s, err := signer.New(context.TODO(), client, *key.KeyMetadata.KeyId)
			Expect(err).To(BeNil())
			digest := sha256.Sum256([]byte("message"))
			_, err = s.Sign(rand.Reader, digest[:], crypto.SHA256)
			Expect(err).To(MatchError(ContainSubstring("SHA-384")))
		})

		It("should refuse to sign a pre-hashed digest with an ML-DSA key", func() {
			client := mocks.New()
			key, err := client.CreateKey(context.TODO(), &kms.CreateKeyInput{KeySpec: kmstypes.KeySpecMlDsa65})
			Expect(err).To(BeNil())
			s, err := signer.New(context.TODO(), client, *key.KeyMetadata.KeyId)
			Expect(err).To(BeNil())
			digest := sha256.Sum256([]byte("message"))
			_, err = s.Sign(rand.Reader, digest[:], crypto.SHA256)
			Expect(err).NotTo(BeNil())
		})

		DescribeTable("should refuse an ML-DSA message representative of the wrong length before calling KMS",
			func(size int) {
				client := &recordingClient{KMSMock: mocks.New()}
				key, err := client.CreateKey(context.TODO(), &kms.CreateKeyInput{KeySpec: kmstypes.KeySpecMlDsa65})
				Expect(err).To(BeNil())
				s, err := signer.New(context.TODO(), client, *key.KeyMetadata.KeyId)
				Expect(err).To(BeNil())

				signature, err := s.Sign(rand.Reader, make([]byte, size), crypto.MLDSAMu)
				Expect(err).To(MatchError(fmt.Sprintf("kms signer: ML-DSA message representative must be 64 bytes, got %d", size)))
				Expect(signature).To(BeNil())
				Expect(client.inputs).To(BeEmpty())
			},
			Entry("empty", 0),
			Entry("too short", 63),
			Entry("too long", 65),
		)

		It("should sign a caller-supplied ML-DSA message representative unchanged", func() {
			client := &recordingClient{KMSMock: mocks.New()}
			key, err := client.CreateKey(context.TODO(), &kms.CreateKeyInput{KeySpec: kmstypes.KeySpecMlDsa65})
			Expect(err).To(BeNil())
			s, err := signer.New(context.TODO(), client, *key.KeyMetadata.KeyId)
			Expect(err).To(BeNil())

			// Obtain a valid message representative from the large-message signing path.
			message := bytes.Repeat([]byte("message"), 600)
			_, err = s.Sign(rand.Reader, message, crypto.Hash(0))
			Expect(err).To(BeNil())
			Expect(client.inputs).To(HaveLen(1))
			mu := append([]byte(nil), client.inputs[0].Message...)
			Expect(mu).To(HaveLen(64))

			signature, err := s.Sign(rand.Reader, mu, crypto.MLDSAMu)
			Expect(err).To(BeNil())
			Expect(client.inputs).To(HaveLen(2))
			Expect(client.inputs[1].MessageType).To(Equal(kmstypes.MessageTypeExternalMu))
			Expect(client.inputs[1].SigningAlgorithm).To(Equal(kmstypes.SigningAlgorithmSpecMlDsaShake256))
			Expect(client.inputs[1].Message).To(Equal(mu))
			Expect(mldsa.Verify(s.Public().(*mldsa.PublicKey), message, signature, nil)).To(Succeed())
		})
	})
})

// recordingClient records every Sign request it forwards to the mock.
type recordingClient struct {
	*mocks.KMSMock
	inputs []*kms.SignInput
}

func (c *recordingClient) Sign(ctx context.Context, input *kms.SignInput, opts ...func(*kms.Options)) (*kms.SignOutput, error) {
	c.inputs = append(c.inputs, input)
	return c.KMSMock.Sign(ctx, input, opts...)
}

func caTemplate() *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(2020),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
}
