// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

namespace QDay.Reporting.Tests;

/// <summary>The whole document of <see cref="JsonTestSupport.FixedReport"/>, as it must be written (without the final line feed).</summary>
internal static class SarifFixedDocument
{
    public const string Text = """
{
  "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "QDay",
          "version": "0.1.0",
          "rules": [
            {
              "id": "QDAY1001",
              "name": "QuantumVulnerableCertificateKey",
              "shortDescription": {
                "text": "Quantum-vulnerable certificate key"
              },
              "fullDescription": {
                "text": "The public key of the certificate uses an algorithm that a large quantum computer can break. Whoever recovers the private key can impersonate the subject of the certificate."
              },
              "help": {
                "text": "Plan to replace the certificate with one whose key uses a post-quantum algorithm such as ML-DSA, or a hybrid of a classical and a post-quantum algorithm, once the certificate authority and the systems that validate the certificate support it. Until then, prefer short validity periods so that the replacement does not have to wait for an expiry date."
              },
              "defaultConfiguration": {
                "level": "warning"
              },
              "properties": {
                "tags": [
                  "security",
                  "cryptography",
                  "post-quantum"
                ],
                "quantumSafety": "Vulnerable"
              }
            },
            {
              "id": "QDAY1002",
              "name": "QuantumVulnerableCertificateSignature",
              "shortDescription": {
                "text": "Quantum-vulnerable certificate signature"
              },
              "fullDescription": {
                "text": "The issuer signed the certificate with an algorithm that a large quantum computer can break, while the key of the certificate itself was not found vulnerable. Whoever recovers the private key of the issuer can forge certificates that chain to the same issuer."
              },
              "help": {
                "text": "The signature comes from the issuing certificate authority. Ask the issuer for a certificate chain that is signed with a post-quantum or hybrid algorithm, or move to an issuer that offers one, and have the certificate reissued."
              },
              "defaultConfiguration": {
                "level": "warning"
              },
              "properties": {
                "tags": [
                  "security",
                  "cryptography",
                  "post-quantum"
                ],
                "quantumSafety": "Vulnerable"
              }
            },
            {
              "id": "QDAY1003",
              "name": "UnrecognisedCertificateAlgorithm",
              "shortDescription": {
                "text": "Unrecognised certificate algorithm"
              },
              "fullDescription": {
                "text": "The public key or the signature of the certificate uses an algorithm that the scanner does not recognise, so its quantum safety is unknown."
              },
              "help": {
                "text": "Review the algorithm by hand. Treat it as vulnerable until it is shown to resist quantum attacks."
              },
              "defaultConfiguration": {
                "level": "note"
              },
              "properties": {
                "tags": [
                  "security",
                  "cryptography",
                  "post-quantum"
                ],
                "quantumSafety": "Unknown"
              }
            },
            {
              "id": "QDAY1004",
              "name": "HybridCertificateAlgorithm",
              "shortDescription": {
                "text": "Hybrid certificate algorithm"
              },
              "fullDescription": {
                "text": "The public key or the signature of the certificate uses a hybrid of a classical and a post-quantum algorithm. It stays secure while either part holds."
              },
              "help": {
                "text": "No urgent action is needed. A hybrid algorithm is a step of the migration: plan the move to a post-quantum algorithm alone when your standards ask for it."
              },
              "defaultConfiguration": {
                "level": "note"
              },
              "properties": {
                "tags": [
                  "security",
                  "cryptography",
                  "post-quantum"
                ],
                "quantumSafety": "Transitional"
              }
            },
            {
              "id": "QDAY2001",
              "name": "QuantumVulnerableAlgorithm",
              "shortDescription": {
                "text": "Quantum-vulnerable algorithm"
              },
              "fullDescription": {
                "text": "The asset uses an algorithm that a large quantum computer can break. Where the algorithm protects confidentiality (key exchange, encryption, key wrapping), data recorded today can be decrypted later. Where it proves identity, forgery becomes possible."
              },
              "help": {
                "text": "Move to a post-quantum algorithm (ML-KEM for key establishment, ML-DSA or SLH-DSA for signatures) or to a hybrid of a classical and a post-quantum algorithm. Start with the uses that protect confidentiality, because recorded data is exposed from the day it is recorded."
              },
              "defaultConfiguration": {
                "level": "warning"
              },
              "properties": {
                "tags": [
                  "security",
                  "cryptography",
                  "post-quantum"
                ],
                "quantumSafety": "Vulnerable"
              }
            },
            {
              "id": "QDAY2002",
              "name": "WeakenedAlgorithm",
              "shortDescription": {
                "text": "Weakened algorithm"
              },
              "fullDescription": {
                "text": "The asset uses a symmetric algorithm whose security margin a quantum computer reduces, for example AES-128 or Triple DES."
              },
              "help": {
                "text": "Move to AES-256 or another cipher with a 256-bit key."
              },
              "defaultConfiguration": {
                "level": "note"
              },
              "properties": {
                "tags": [
                  "security",
                  "cryptography",
                  "post-quantum"
                ],
                "quantumSafety": "Weakened"
              }
            },
            {
              "id": "QDAY2003",
              "name": "UnrecognisedAlgorithm",
              "shortDescription": {
                "text": "Unrecognised algorithm"
              },
              "fullDescription": {
                "text": "The asset uses an algorithm that the scanner does not recognise, so its quantum safety is unknown."
              },
              "help": {
                "text": "Review the algorithm by hand. Treat it as vulnerable until it is shown to resist quantum attacks."
              },
              "defaultConfiguration": {
                "level": "note"
              },
              "properties": {
                "tags": [
                  "security",
                  "cryptography",
                  "post-quantum"
                ],
                "quantumSafety": "Unknown"
              }
            },
            {
              "id": "QDAY2004",
              "name": "HybridAlgorithm",
              "shortDescription": {
                "text": "Hybrid algorithm"
              },
              "fullDescription": {
                "text": "The asset uses a hybrid of a classical and a post-quantum algorithm. It stays secure while either part holds."
              },
              "help": {
                "text": "No urgent action is needed. A hybrid algorithm is a step of the migration: plan the move to a post-quantum algorithm alone when your standards ask for it."
              },
              "defaultConfiguration": {
                "level": "note"
              },
              "properties": {
                "tags": [
                  "security",
                  "cryptography",
                  "post-quantum"
                ],
                "quantumSafety": "Transitional"
              }
            }
          ],
          "notifications": [
            {
              "id": "QDAY9001",
              "name": "ScanIncomplete",
              "shortDescription": {
                "text": "The scan did not cover everything it was asked to cover"
              },
              "defaultConfiguration": {
                "level": "warning"
              }
            },
            {
              "id": "QDAY9002",
              "name": "ResourceSkipped",
              "shortDescription": {
                "text": "A resource could not be read"
              },
              "defaultConfiguration": {
                "level": "warning"
              }
            },
            {
              "id": "QDAY9003",
              "name": "TargetUnresolved",
              "shortDescription": {
                "text": "A scan target could not be resolved"
              },
              "defaultConfiguration": {
                "level": "warning"
              }
            },
            {
              "id": "QDAY9004",
              "name": "ScopeFailed",
              "shortDescription": {
                "text": "An analyzer failed on a scope"
              },
              "defaultConfiguration": {
                "level": "error"
              }
            }
          ]
        }
      },
      "invocations": [
        {
          "executionSuccessful": false,
          "startTimeUtc": "2026-12-10T08:15:30Z",
          "endTimeUtc": "2026-12-10T08:16:45Z",
          "toolExecutionNotifications": [
            {
              "descriptor": {
                "id": "QDAY9001",
                "index": 0
              },
              "level": "error",
              "message": {
                "text": "The scan is incomplete. Skipped resources: 1. Unresolved targets: 1. Failed scopes: 1. The findings cover only what could be read."
              }
            },
            {
              "descriptor": {
                "id": "QDAY9002",
                "index": 1
              },
              "level": "warning",
              "message": {
                "text": "Skipped Microsoft.KeyVault/vaults \u0027/subscriptions/1/vaults/locked\u0027: Forbidden. Error code: Forbidden."
              },
              "locations": [
                {
                  "logicalLocations": [
                    {
                      "fullyQualifiedName": "/subscriptions/1/vaults/locked",
                      "kind": "resource"
                    }
                  ]
                }
              ],
              "properties": {
                "provider": "azure",
                "resourceType": "Microsoft.KeyVault/vaults",
                "resourceId": "/subscriptions/1/vaults/locked",
                "reason": "Forbidden",
                "errorCode": "Forbidden"
              }
            },
            {
              "descriptor": {
                "id": "QDAY9003",
                "index": 2
              },
              "level": "warning",
              "message": {
                "text": "Could not resolve subscription \u0027sub-1\u0027: NotFound."
              },
              "properties": {
                "provider": "azure",
                "kind": "subscription",
                "id": "sub-1",
                "reason": "NotFound"
              }
            },
            {
              "descriptor": {
                "id": "QDAY9004",
                "index": 3
              },
              "level": "error",
              "message": {
                "text": "The analyzer azure.keyvault.certificates failed on subscription \u0027/subscriptions/1\u0027. Error code: TimeoutException."
              },
              "properties": {
                "provider": "azure",
                "scopeKind": "subscription",
                "scopeId": "/subscriptions/1",
                "analyzer": "azure.keyvault.certificates",
                "errorCode": "TimeoutException"
              }
            }
          ]
        }
      ],
      "results": [
        {
          "ruleId": "QDAY1001",
          "ruleIndex": 0,
          "level": "error",
          "rank": 65,
          "message": {
            "text": "The certificate \u0027web-cert\u0027 uses RSA-2048 as its public key."
          },
          "locations": [
            {
              "logicalLocations": [
                {
                  "name": "web-cert",
                  "fullyQualifiedName": "/subscriptions/1/vaults/kv/certificates/web-cert",
                  "kind": "resource"
                }
              ]
            }
          ],
          "partialFingerprints": {
            "qdayFindingId/v1": "00c86e1e812a32a32b51545ecaa3b59b83add770894211470812c5b6844910ff"
          },
          "properties": {
            "findingId": "QDAY1001/a1",
            "title": "Quantum-vulnerable certificate key: web-cert",
            "priority": "High",
            "score": 65,
            "quantumSafety": "Vulnerable",
            "exposure": "Authentication",
            "remediability": "CustomerControlled",
            "algorithm": "RSA-2048",
            "algorithmRole": "PublicKey",
            "assetId": "a1",
            "earliestMilestoneId": "NIST-IR-8547-DEPRECATED-2030",
            "earliestMilestoneDate": "2030-12-31",
            "milestoneIds": [
              "NIST-IR-8547-DEPRECATED-2030",
              "EO-14412-SIGNATURES-2031",
              "NIST-IR-8547-DISALLOWED-2035"
            ],
            "asset": {
              "name": "web-cert",
              "kind": "Certificate",
              "provider": "azure",
              "resourceType": "Microsoft.KeyVault/vaults/certificates",
              "resourceId": "/subscriptions/1/vaults/kv/certificates/web-cert",
              "parentResourceId": "/subscriptions/1/vaults/kv",
              "accountId": "tenant-1",
              "scopeId": "/subscriptions/1",
              "region": "westus",
              "properties": [
                {
                  "name": "enabled",
                  "value": "true"
                },
                {
                  "name": "vault",
                  "value": "kv"
                }
              ]
            },
            "certificate": {
              "subject": "CN=web.example.test",
              "issuer": "CN=Example Issuing CA",
              "serialNumber": "0A1B2C",
              "notBefore": "2026-03-04T00:00:00Z",
              "notAfter": "2031-03-04T00:00:00Z",
              "isCertificateAuthority": false,
              "sha256Thumbprint": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            },
            "factors": [
              {
                "name": "VulnerableAlgorithm",
                "points": 40,
                "reason": "RSA-2048 can be broken."
              },
              {
                "name": "AuthenticationExposure",
                "points": 10,
                "reason": "A certificate proves identity."
              }
            ]
          }
        },
        {
          "ruleId": "QDAY1009",
          "level": "note",
          "rank": 10,
          "message": {
            "text": "The asset is not in the result."
          },
          "locations": [
            {
              "logicalLocations": [
                {
                  "fullyQualifiedName": "ghost",
                  "kind": "resource"
                }
              ]
            }
          ],
          "partialFingerprints": {
            "qdayFindingId/v1": "e66e8a8861e9f0475fc83d839aac1779403c9be18a1626b55d1313a23574a49a"
          },
          "properties": {
            "findingId": "QDAY1009/ghost",
            "title": "Other rule",
            "priority": "Low",
            "score": 10,
            "quantumSafety": "Vulnerable",
            "exposure": "Unknown",
            "remediability": "Unknown",
            "algorithm": "RSA-2048",
            "algorithmRole": "PublicKey",
            "assetId": "ghost"
          }
        }
      ],
      "properties": {
        "scanStatus": "Partial",
        "assets": 1,
        "findings": 2,
        "skippedResources": 1,
        "unresolvedTargets": 1,
        "failedScopes": 1,
        "milestonesAsOf": "2026-12-12",
        "milestones": [
          {
            "id": "NIST-IR-8547-HASH-2030",
            "title": "SHA-1 and 224-bit hashes disallowed after 2030",
            "scope": "Systems that follow NIST standards (US federal systems and FIPS-validated modules)",
            "kind": "Disallowed",
            "date": "2030-12-31",
            "sources": [
              {
                "name": "NIST IR 8547 (October 2026)",
                "url": "https://csrc.nist.gov/pubs/ir/8547/final"
              }
            ]
          },
          {
            "id": "NIST-IR-8547-DEPRECATED-2030",
            "title": "Quantum-vulnerable public-key algorithms deprecated after 2030",
            "scope": "Systems that follow NIST standards (US federal systems and FIPS-validated modules)",
            "kind": "Deprecated",
            "date": "2030-12-31",
            "sources": [
              {
                "name": "NIST IR 8547 (October 2026)",
                "url": "https://csrc.nist.gov/pubs/ir/8547/final"
              }
            ]
          },
          {
            "id": "EO-14412-KEY-ESTABLISHMENT-2030",
            "title": "Post-quantum key establishment by 2030-12-31",
            "scope": "US federal high value assets and high-impact systems",
            "kind": "MigrateBy",
            "date": "2030-12-31",
            "sources": [
              {
                "name": "Executive Order 14412 (2026-06-22)",
                "url": "https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks"
              },
              {
                "name": "OMB M-26-15 (2026-06-24)",
                "url": "https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf"
              }
            ]
          },
          {
            "id": "EO-14412-SIGNATURES-2031",
            "title": "Post-quantum digital signatures by 2031-12-31",
            "scope": "US federal high value assets and high-impact systems",
            "kind": "MigrateBy",
            "date": "2031-12-31",
            "sources": [
              {
                "name": "Executive Order 14412 (2026-06-22)",
                "url": "https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks"
              },
              {
                "name": "OMB M-26-15 (2026-06-24)",
                "url": "https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf"
              }
            ]
          },
          {
            "id": "NIST-IR-8547-DISALLOWED-2035",
            "title": "Quantum-vulnerable public-key algorithms disallowed after 2035",
            "scope": "Systems that follow NIST standards (US federal systems and FIPS-validated modules)",
            "kind": "Disallowed",
            "date": "2035-12-31",
            "sources": [
              {
                "name": "NIST IR 8547 (October 2026)",
                "url": "https://csrc.nist.gov/pubs/ir/8547/final"
              }
            ]
          }
        ],
        "scopes": [
          {
            "provider": "azure",
            "kind": "subscription",
            "id": "/subscriptions/1",
            "displayName": "Production",
            "analyzer": "azure.keyvault.certificates",
            "status": "Failed",
            "resourcesExamined": 12,
            "resourcesSkipped": 1,
            "assetsFound": 2,
            "errorCode": "TimeoutException"
          }
        ],
        "weights": {
          "VulnerableAlgorithm": 40,
          "UnknownAlgorithm": 20,
          "WeakenedAlgorithm": 10,
          "TransitionalAlgorithm": 5,
          "ConfidentialityExposure": 30,
          "AuthenticationExposure": 10,
          "CertificateAuthority": 15,
          "ValidBeyondHorizon": 15,
          "Expired": -30,
          "HorizonYear": 2030,
          "CriticalThreshold": 80,
          "HighThreshold": 60,
          "MediumThreshold": 40,
          "LowThreshold": 20
        }
      }
    }
  ]
}
""";
}
