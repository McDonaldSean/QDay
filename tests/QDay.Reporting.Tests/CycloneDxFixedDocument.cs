// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Core.Algorithms;
using QDay.Core.Model;

using static QDay.Reporting.Tests.CsvTestSupport;
using static QDay.Reporting.Tests.CycloneDxTestSupport;

namespace QDay.Reporting.Tests;

/// <summary>The whole document of <see cref="Report"/>, as it must be written with the fixed serial number (without the final line feed).</summary>
internal static class CycloneDxFixedDocument
{
    /// <summary>
    /// Two certificates that share a signature algorithm (SHA256withRSA), one of them with a finding, one skipped resource, status Partial.
    /// The first has full details and thumbprints that fit; the second has a SHA-256 thumbprint that does not fit and no resource ID.
    /// </summary>
    public static ScanReport Report()
    {
        var first = AssetOf("a1", CryptoAssetKind.Certificate, Use(AlgorithmCatalog.Rsa(2048), AlgorithmRole.PublicKey), Use(AlgorithmCatalog.FromSignatureOid("1.2.840.113549.1.1.11"), AlgorithmRole.Signature)) with
        {
            Name = "web-cert",
            Location = new AssetLocation
            {
                ProviderId = "azure",
                ResourceId = "/subscriptions/1/vaults/kv/certificates/web-cert",
                ResourceType = "Microsoft.KeyVault/vaults/certificates",
                AccountId = "tenant-1",
                ScopeId = "/subscriptions/1",
                ParentResourceId = "/subscriptions/1/vaults/kv",
                Region = "westus",
            },
            Certificate = new CertificateDetails
            {
                Subject = "CN=web.example.test",
                Issuer = "CN=Example Issuing CA",
                SerialNumber = "0A1B2C",
                Sha256Thumbprint = new string('A', 64),
                Sha1Thumbprint = new string('b', 40),
                NotBefore = new DateTimeOffset(2026, 3, 4, 0, 0, 0, TimeSpan.Zero),
                NotAfter = new DateTimeOffset(2031, 3, 4, 0, 0, 0, TimeSpan.Zero),
                IsCertificateAuthority = false,
                PathLengthConstraint = 0,
                IsSelfIssued = false,
                SubjectAlternativeNames = ["DNS:web.example.test", "DNS:www.example.test"],
                KeyUsages = ["digitalSignature"],
                ExtendedKeyUsages = ["serverAuth", "clientAuth"],
            },
            Properties = new Dictionary<string, string> { ["vault"] = "kv", ["enabled"] = "true" },
        };
        var second = AssetOf("a2", CryptoAssetKind.Certificate, Use(AlgorithmCatalog.EllipticCurve("P-256"), AlgorithmRole.PublicKey), Use(AlgorithmCatalog.FromSignatureOid("1.2.840.113549.1.1.11"), AlgorithmRole.Signature)) with
        {
            Name = "api-cert",
            Location = new AssetLocation { ProviderId = "azure", ResourceId = string.Empty, ResourceType = "Microsoft.KeyVault/vaults/certificates" },
            Certificate = FittingCertificate() with
            {
                Subject = "CN=api.example.test",
                Issuer = "CN=Example Issuing CA",
                SerialNumber = "0D",
                Sha256Thumbprint = "AABB",
                NotBefore = new DateTimeOffset(2026, 5, 6, 7, 8, 9, TimeSpan.FromHours(2)),
                NotAfter = new DateTimeOffset(2027, 5, 6, 7, 8, 9, TimeSpan.Zero),
                IsCertificateAuthority = true,
                IsSelfIssued = true,
            },
        };
        var finding = Finding("a1", "QDAY1001", 65, "Quantum-vulnerable certificate key: web-cert") with { Priority = FindingPriority.High };
        var result = Result([first, second], [finding], [Skipped("/subscriptions/1/vaults/locked")]) with
        {
            Status = ScanStatus.Partial,
            StartedAt = new DateTimeOffset(2026, 12, 10, 8, 15, 30, TimeSpan.Zero),
            CompletedAt = new DateTimeOffset(2026, 12, 10, 8, 16, 45, TimeSpan.Zero),
        };
        return new ScanReport(result, "0.1.0");
    }

    public const string Text = """
{
  "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:11111111-2222-4333-8444-555555555555",
  "version": 1,
  "metadata": {
    "timestamp": "2026-12-10T08:16:45Z",
    "lifecycles": [
      {
        "phase": "discovery"
      }
    ],
    "tools": {
      "components": [
        {
          "type": "application",
          "name": "QDay",
          "version": "0.1.0"
        }
      ]
    },
    "properties": [
      {
        "name": "qday:scan:status",
        "value": "Partial"
      },
      {
        "name": "qday:scan:startedAt",
        "value": "2026-12-10T08:15:30Z"
      },
      {
        "name": "qday:scan:completedAt",
        "value": "2026-12-10T08:16:45Z"
      },
      {
        "name": "qday:scan:skippedResource",
        "value": "/subscriptions/1/vaults/locked"
      },
      {
        "name": "qday:milestones:asOf",
        "value": "2026-12-12"
      },
      {
        "name": "qday:milestone:NIST-IR-8547-HASH-2030:title",
        "value": "SHA-1 and 224-bit hashes disallowed after 2030"
      },
      {
        "name": "qday:milestone:NIST-IR-8547-HASH-2030:scope",
        "value": "Systems that follow NIST standards (US federal systems and FIPS-validated modules)"
      },
      {
        "name": "qday:milestone:NIST-IR-8547-HASH-2030:date",
        "value": "2030-12-31"
      },
      {
        "name": "qday:milestone:NIST-IR-8547-HASH-2030:source",
        "value": "NIST IR 8547 (October 2026) https://csrc.nist.gov/pubs/ir/8547/final"
      },
      {
        "name": "qday:milestone:NIST-IR-8547-DEPRECATED-2030:title",
        "value": "Quantum-vulnerable public-key algorithms deprecated after 2030"
      },
      {
        "name": "qday:milestone:NIST-IR-8547-DEPRECATED-2030:scope",
        "value": "Systems that follow NIST standards (US federal systems and FIPS-validated modules)"
      },
      {
        "name": "qday:milestone:NIST-IR-8547-DEPRECATED-2030:date",
        "value": "2030-12-31"
      },
      {
        "name": "qday:milestone:NIST-IR-8547-DEPRECATED-2030:source",
        "value": "NIST IR 8547 (October 2026) https://csrc.nist.gov/pubs/ir/8547/final"
      },
      {
        "name": "qday:milestone:EO-14412-KEY-ESTABLISHMENT-2030:title",
        "value": "Post-quantum key establishment by 2030-12-31"
      },
      {
        "name": "qday:milestone:EO-14412-KEY-ESTABLISHMENT-2030:scope",
        "value": "US federal high value assets and high-impact systems"
      },
      {
        "name": "qday:milestone:EO-14412-KEY-ESTABLISHMENT-2030:date",
        "value": "2030-12-31"
      },
      {
        "name": "qday:milestone:EO-14412-KEY-ESTABLISHMENT-2030:source",
        "value": "Executive Order 14412 (2026-06-22) https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks"
      },
      {
        "name": "qday:milestone:EO-14412-KEY-ESTABLISHMENT-2030:source",
        "value": "OMB M-26-15 (2026-06-24) https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf"
      },
      {
        "name": "qday:milestone:EO-14412-SIGNATURES-2031:title",
        "value": "Post-quantum digital signatures by 2031-12-31"
      },
      {
        "name": "qday:milestone:EO-14412-SIGNATURES-2031:scope",
        "value": "US federal high value assets and high-impact systems"
      },
      {
        "name": "qday:milestone:EO-14412-SIGNATURES-2031:date",
        "value": "2031-12-31"
      },
      {
        "name": "qday:milestone:EO-14412-SIGNATURES-2031:source",
        "value": "Executive Order 14412 (2026-06-22) https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks"
      },
      {
        "name": "qday:milestone:EO-14412-SIGNATURES-2031:source",
        "value": "OMB M-26-15 (2026-06-24) https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf"
      },
      {
        "name": "qday:milestone:NIST-IR-8547-DISALLOWED-2035:title",
        "value": "Quantum-vulnerable public-key algorithms disallowed after 2035"
      },
      {
        "name": "qday:milestone:NIST-IR-8547-DISALLOWED-2035:scope",
        "value": "Systems that follow NIST standards (US federal systems and FIPS-validated modules)"
      },
      {
        "name": "qday:milestone:NIST-IR-8547-DISALLOWED-2035:date",
        "value": "2035-12-31"
      },
      {
        "name": "qday:milestone:NIST-IR-8547-DISALLOWED-2035:source",
        "value": "NIST IR 8547 (October 2026) https://csrc.nist.gov/pubs/ir/8547/final"
      }
    ]
  },
  "components": [
    {
      "type": "cryptographic-asset",
      "bom-ref": "asset-1",
      "name": "web-cert",
      "hashes": [
        {
          "alg": "SHA-256",
          "content": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        },
        {
          "alg": "SHA-1",
          "content": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        }
      ],
      "evidence": {
        "occurrences": [
          {
            "location": "/subscriptions/1/vaults/kv/certificates/web-cert"
          }
        ]
      },
      "cryptoProperties": {
        "assetType": "certificate",
        "certificateProperties": {
          "subjectName": "CN=web.example.test",
          "issuerName": "CN=Example Issuing CA",
          "notValidBefore": "2026-03-04T00:00:00Z",
          "notValidAfter": "2031-03-04T00:00:00Z",
          "signatureAlgorithmRef": "algorithm-2",
          "subjectPublicKeyRef": "key-1",
          "certificateFormat": "X.509"
        }
      },
      "properties": [
        {
          "name": "qday:asset:id",
          "value": "a1"
        },
        {
          "name": "qday:asset:kind",
          "value": "Certificate"
        },
        {
          "name": "qday:asset:remediability",
          "value": "CustomerControlled"
        },
        {
          "name": "qday:asset:priority",
          "value": "High"
        },
        {
          "name": "qday:asset:score",
          "value": "65"
        },
        {
          "name": "qday:milestone:earliest",
          "value": "NIST-IR-8547-DEPRECATED-2030"
        },
        {
          "name": "qday:milestone:earliestDate",
          "value": "2030-12-31"
        },
        {
          "name": "qday:milestone",
          "value": "NIST-IR-8547-DEPRECATED-2030"
        },
        {
          "name": "qday:milestone",
          "value": "EO-14412-SIGNATURES-2031"
        },
        {
          "name": "qday:milestone",
          "value": "NIST-IR-8547-DISALLOWED-2035"
        },
        {
          "name": "qday:location:provider",
          "value": "azure"
        },
        {
          "name": "qday:location:resourceType",
          "value": "Microsoft.KeyVault/vaults/certificates"
        },
        {
          "name": "qday:location:resourceId",
          "value": "/subscriptions/1/vaults/kv/certificates/web-cert"
        },
        {
          "name": "qday:location:parentResourceId",
          "value": "/subscriptions/1/vaults/kv"
        },
        {
          "name": "qday:location:accountId",
          "value": "tenant-1"
        },
        {
          "name": "qday:location:scopeId",
          "value": "/subscriptions/1"
        },
        {
          "name": "qday:location:region",
          "value": "westus"
        },
        {
          "name": "qday:certificate:serialNumber",
          "value": "0A1B2C"
        },
        {
          "name": "qday:certificate:isCertificateAuthority",
          "value": "false"
        },
        {
          "name": "qday:certificate:pathLengthConstraint",
          "value": "0"
        },
        {
          "name": "qday:certificate:isSelfIssued",
          "value": "false"
        },
        {
          "name": "qday:certificate:subjectAlternativeName",
          "value": "DNS:web.example.test"
        },
        {
          "name": "qday:certificate:subjectAlternativeName",
          "value": "DNS:www.example.test"
        },
        {
          "name": "qday:certificate:keyUsage",
          "value": "digitalSignature"
        },
        {
          "name": "qday:certificate:extendedKeyUsage",
          "value": "serverAuth"
        },
        {
          "name": "qday:certificate:extendedKeyUsage",
          "value": "clientAuth"
        },
        {
          "name": "qday:asset:property:enabled",
          "value": "true"
        },
        {
          "name": "qday:asset:property:vault",
          "value": "kv"
        }
      ]
    },
    {
      "type": "cryptographic-asset",
      "bom-ref": "key-1",
      "name": "RSA-2048",
      "cryptoProperties": {
        "assetType": "related-crypto-material",
        "relatedCryptoMaterialProperties": {
          "type": "public-key",
          "algorithmRef": "algorithm-1",
          "size": 2048
        }
      }
    },
    {
      "type": "cryptographic-asset",
      "bom-ref": "asset-2",
      "name": "api-cert",
      "hashes": [
        {
          "alg": "SHA-1",
          "content": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
        }
      ],
      "cryptoProperties": {
        "assetType": "certificate",
        "certificateProperties": {
          "subjectName": "CN=api.example.test",
          "issuerName": "CN=Example Issuing CA",
          "notValidBefore": "2026-05-06T05:08:09Z",
          "notValidAfter": "2027-05-06T07:08:09Z",
          "signatureAlgorithmRef": "algorithm-2",
          "subjectPublicKeyRef": "key-2",
          "certificateFormat": "X.509"
        }
      },
      "properties": [
        {
          "name": "qday:asset:id",
          "value": "a2"
        },
        {
          "name": "qday:asset:kind",
          "value": "Certificate"
        },
        {
          "name": "qday:asset:remediability",
          "value": "CustomerControlled"
        },
        {
          "name": "qday:milestone:earliest",
          "value": "NIST-IR-8547-DEPRECATED-2030"
        },
        {
          "name": "qday:milestone:earliestDate",
          "value": "2030-12-31"
        },
        {
          "name": "qday:milestone",
          "value": "NIST-IR-8547-DEPRECATED-2030"
        },
        {
          "name": "qday:milestone",
          "value": "EO-14412-SIGNATURES-2031"
        },
        {
          "name": "qday:milestone",
          "value": "NIST-IR-8547-DISALLOWED-2035"
        },
        {
          "name": "qday:location:provider",
          "value": "azure"
        },
        {
          "name": "qday:location:resourceType",
          "value": "Microsoft.KeyVault/vaults/certificates"
        },
        {
          "name": "qday:location:resourceId",
          "value": ""
        },
        {
          "name": "qday:certificate:serialNumber",
          "value": "0D"
        },
        {
          "name": "qday:certificate:isCertificateAuthority",
          "value": "true"
        },
        {
          "name": "qday:certificate:isSelfIssued",
          "value": "true"
        },
        {
          "name": "qday:certificate:sha256Thumbprint",
          "value": "AABB"
        }
      ]
    },
    {
      "type": "cryptographic-asset",
      "bom-ref": "key-2",
      "name": "EC-P-256",
      "cryptoProperties": {
        "assetType": "related-crypto-material",
        "relatedCryptoMaterialProperties": {
          "type": "public-key",
          "algorithmRef": "algorithm-3",
          "size": 256
        }
      }
    },
    {
      "type": "cryptographic-asset",
      "bom-ref": "algorithm-1",
      "name": "RSA-2048",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "pke",
          "parameterSetIdentifier": "2048",
          "nistQuantumSecurityLevel": 0
        },
        "oid": "1.2.840.113549.1.1.1"
      },
      "properties": [
        {
          "name": "qday:algorithm:family",
          "value": "Rsa"
        },
        {
          "name": "qday:algorithm:quantumSafety",
          "value": "Vulnerable"
        },
        {
          "name": "qday:algorithm:safetyReason",
          "value": "RSA is broken by Shor\u0027s algorithm on a large quantum computer."
        },
        {
          "name": "qday:algorithm:keySizeBits",
          "value": "2048"
        }
      ]
    },
    {
      "type": "cryptographic-asset",
      "bom-ref": "algorithm-2",
      "name": "SHA256withRSA",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "signature",
          "nistQuantumSecurityLevel": 0
        },
        "oid": "1.2.840.113549.1.1.11"
      },
      "properties": [
        {
          "name": "qday:algorithm:family",
          "value": "Rsa"
        },
        {
          "name": "qday:algorithm:quantumSafety",
          "value": "Vulnerable"
        },
        {
          "name": "qday:algorithm:safetyReason",
          "value": "RSA is broken by Shor\u0027s algorithm on a large quantum computer."
        },
        {
          "name": "qday:algorithm:hash",
          "value": "SHA-256"
        }
      ]
    },
    {
      "type": "cryptographic-asset",
      "bom-ref": "algorithm-3",
      "name": "EC-P-256",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "signature",
          "curve": "P-256",
          "nistQuantumSecurityLevel": 0
        },
        "oid": "1.2.840.10045.2.1"
      },
      "properties": [
        {
          "name": "qday:algorithm:family",
          "value": "EllipticCurve"
        },
        {
          "name": "qday:algorithm:quantumSafety",
          "value": "Vulnerable"
        },
        {
          "name": "qday:algorithm:safetyReason",
          "value": "Elliptic-curve cryptography is broken by Shor\u0027s algorithm on a large quantum computer."
        },
        {
          "name": "qday:algorithm:keySizeBits",
          "value": "256"
        }
      ]
    }
  ],
  "dependencies": [
    {
      "ref": "asset-1",
      "dependsOn": [
        "key-1",
        "algorithm-2"
      ]
    },
    {
      "ref": "key-1",
      "dependsOn": [
        "algorithm-1"
      ]
    },
    {
      "ref": "asset-2",
      "dependsOn": [
        "key-2",
        "algorithm-2"
      ]
    },
    {
      "ref": "key-2",
      "dependsOn": [
        "algorithm-3"
      ]
    },
    {
      "ref": "algorithm-1"
    },
    {
      "ref": "algorithm-2"
    },
    {
      "ref": "algorithm-3"
    }
  ],
  "compositions": [
    {
      "aggregate": "incomplete"
    }
  ]
}
""";
}
