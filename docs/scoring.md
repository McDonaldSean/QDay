# How QDay scores findings

This page explains how QDay turns what it finds into a score and a priority, so that you
can decide what to migrate first. It is written for the person who has to make that call.

## What a finding is

QDay inventories cryptographic assets: certificates, keys and the TLS settings of
Application Gateway listeners. For each asset it records which algorithms are in use and what each one does for
the asset (its role: public key, signature, key exchange, encryption, key wrap, integrity).

A finding is raised when an asset uses an algorithm that a future quantum computer
weakens or breaks, or that QDay cannot classify. Algorithms that are safe against quantum
attack produce no finding. Each algorithm is placed in one of these classes:

- **Vulnerable**: broken outright by Shor's algorithm (RSA, DSA, Diffie-Hellman, elliptic
  curves, EdDSA, X25519, X448), at any key size.
- **Weakened**: its security margin shrinks under Grover's algorithm (AES-128, 3DES).
- **Transitional**: a hybrid of a classical and a post-quantum algorithm.
- **Unknown**: QDay does not recognise it, so a person has to look.
- **Safe**: post-quantum algorithms, and symmetric algorithms with enough margin
  (AES-192, AES-256, ChaCha20).

## Safe or not, and what the priority adds

QDay answers two different questions. The first is whether an asset is safe against a quantum
computer. The second is which asset to migrate first.

The first answer is the asset's `Safety`, and `IsQuantumSafe` is the yes-or-no form of it. It
is the worst class among all the algorithms of the asset, whatever each one does for it. A
certificate has two: its public key and the signature on it. From worst to best the order is
Vulnerable, Unknown, Weakened, Transitional, Safe. `IsQuantumSafe` is true only when the answer
is Safe.

- One weak algorithm is enough. A certificate with a post-quantum key that is signed with a
  classical algorithm such as RSA is not safe, because its signature is Vulnerable.
- An algorithm QDay does not recognise is never called safe. Unknown ranks directly under
  Vulnerable, because an algorithm that is not recognised may be vulnerable.
- A hybrid stays Transitional. It is not called safe, so that a program can accept it on
  purpose by testing for Safe or Transitional.
- An asset with no algorithms is Unknown: nothing is known about it, so it is not called safe.

The score and the priority answer the second question. They rank what is not safe, so that you
can decide what to migrate first. They are not a measure of safety: a Low priority does not
make an asset nearly safe, and an asset that is safe has no finding, so there is nothing to
rank.

## The two exposure types

Every finding has an exposure: what an attacker with a quantum computer could do.

- **Confidentiality**: the attacker can read data. This applies to key exchange,
  encryption and key wrapping.
- **Authentication**: the attacker can forge a signature or impersonate someone. This
  applies to signatures, certificates and the other roles.

Confidentiality outranks authentication because of "harvest now, decrypt later". An
attacker can record encrypted traffic or stored ciphertext today and decrypt it years from
now, once a capable quantum computer exists. Data that must stay secret for a long time is
already exposed to that attack. Authentication has no equivalent: a forged signature is
only useful once the quantum computer exists, so you can still replace the algorithm
before then. That is why, by default, the confidentiality weight is three times the authentication
weight.

## How the score is built

The score is a sum of factors, clamped to the range 0 to 100. Every finding lists the
factors that produced it, in the order they were applied, so you can see why it scored
what it did.

1. A base factor for the class of the algorithm (Vulnerable, Unknown, Weakened or
   Transitional).
2. An exposure factor: Confidentiality or Authentication.
3. For certificates only: CertificateAuthority when the certificate is a certificate
   authority, ValidBeyondHorizon when it is valid after 31 December of the horizon year,
   and Expired when its end date has already passed.

### Weights

All values can be changed by passing a different `ScoringWeights` to the scanner. The
numbers below are the defaults.

| Name | Default | Meaning |
| --- | --- | --- |
| VulnerableAlgorithm | 40 | Base points for an algorithm that Shor's algorithm breaks. |
| UnknownAlgorithm | 20 | Base points for an algorithm QDay does not recognise. |
| WeakenedAlgorithm | 10 | Base points for an algorithm whose margin Grover's algorithm reduces. |
| TransitionalAlgorithm | 5 | Base points for a hybrid of a classical and a post-quantum algorithm. |
| ConfidentialityExposure | 30 | Added when the algorithm protects secrecy (key exchange, encryption, key wrap). |
| AuthenticationExposure | 10 | Added when the algorithm protects identity (signatures, certificates, other roles). |
| CertificateAuthority | 15 | Added for a certificate authority, because its key vouches for other certificates. |
| ValidBeyondHorizon | 15 | Added when a certificate stays valid after 31 December of the horizon year. |
| Expired | -30 | Added (it is negative) when a certificate's end date has passed. |
| HorizonYear | 2030 | The year used by ValidBeyondHorizon. It is a year, not points. |
| CriticalThreshold | 80 | Lowest score that is Critical. |
| HighThreshold | 60 | Lowest score that is High. |
| MediumThreshold | 40 | Lowest score that is Medium. |
| LowThreshold | 20 | Lowest score that is Low. |

### From score to priority

The priority is the highest threshold the score reaches:

- 80 or more: Critical
- 60 to 79: High
- 40 to 59: Medium
- 20 to 39: Low
- below 20: Info

A score exactly on a threshold gets that threshold's priority.

## Certificates in phase 1

Certificate findings are decided by the first rule that matches, and a certificate that a
rule matches gets that one finding:

1. QDAY1001: the certificate's public key is Vulnerable.
2. QDAY1002: the public key is not Vulnerable, but the signature on the certificate is.
3. QDAY1003: the public key or the signature is Unknown.
4. QDAY1004: the public key or the signature is Transitional.

Every other asset gets one finding per algorithm use that is not Safe: QDAY2001
(Vulnerable), QDAY2002 (Weakened), QDAY2003 (Unknown) or QDAY2004 (Transitional). So does a
certificate that none of the four rules matches, for example one whose key is Weakened.

An asset of which no algorithm is known gets one QDAY2003 finding. So every asset that is
not Safe has at least one finding, and an asset that is Safe has none.

In phase 1 every certificate finding has Authentication exposure. A certificate on its own
does not tell QDay whether its key also protects confidentiality (for example, whether it
sits behind a TLS key exchange that records can be decrypted from). Calling it
Confidentiality without that evidence would overstate the risk. Later phases will read
protocol data and refine this. Until then, a certificate whose key is also used for
encryption may deserve more urgency than its score suggests. QDay records the key usage of a
certificate, but the score does not use it yet.

The verdict of a certificate covers its own public key and the signature on it. It does not
cover the certificates of its issuers: a certificate with a post-quantum key and signature is
called Safe even when a certificate further up its chain is not.

## Application Gateway listener certificates

QDay reads the TLS listener certificates (`sslCertificates`) of the Application Gateways in a subscription from
Azure Resource Graph. The gateway returns the public part of each one as a PKCS#7 bundle that may also hold the
certificates of the chain. QDay reports one asset per listener certificate: the end-entity certificate of the
bundle. Candidates are the certificates that are not the issuer of another certificate in it; when several remain, the
ones that are a certificate authority or self-signed are dropped (a leaf next to a root whose intermediate is missing
is still the leaf). The end entity is inspected and scored exactly like a Key Vault certificate, with the rules above.
A single certificate alone in a bundle is reported whatever it is, as a self-signed listener certificate is normal.

An entry is reported as skipped, with a code, and is not scored, when: no single end entity can be chosen
(`AmbiguousEndEntity`, for example two leaves); the bundle holds a chain and no end entity (`NoEndEntity`, for
example an intermediate and a root); no certificate can be read or the chosen one cannot be loaded
(`UnreadableCertificate`, `UnreadableCertificateData`, `NoCertificateInBundle`); the data is too large or holds too many
certificates (`CertificateDataTooLarge`, `TooManyCertificatesInBundle`); or the name of the entry is invalid or a
duplicate (`InvalidCertificateName`, `DuplicateCertificateName`).

A listener certificate that comes from a Key Vault has no public data on the gateway, only the secret ID of the
certificate. QDay reads the public part of that certificate from the vault the gateway names, with the Key Vault
certificate read permission, also when the vault is outside the subscriptions that are scanned, and scores it exactly
like any other certificate. The asset is reported under the gateway (`azure.applicationGateway.keyVaultCertificate`
says which vault certificate it was read from), and the same certificate also appears under its vault when that vault is
scanned. A reference that is not strictly the secret of a certificate of a vault of the cloud is skipped
(`InvalidKeyVaultReference`) and no host is contacted for it. When the vault cannot be read, the entry is skipped with the
reason of the failure, for example `Forbidden`, or `NotFound` with `KeyVaultCertificateNotFound` when the reference is a
secret that is not a certificate. QDay never requests the secret.

## Application Gateway TLS policies

For each HTTPS listener (`httpListeners` with the protocol `Https`) of the Application Gateways in a subscription, QDay reports one
protocol asset: the TLS policy that applies to the listener, and the weakest key exchange that policy allows. It reads the same Resource Graph
row as the listener certificates, so the query is not sent twice, and it sends nothing to a gateway. The asset ID is the ID of the
gateway, `/httpListeners/` and the listener name, so it does not change between runs. Listeners with another protocol are not reported.

Why it matters: the key exchange of a TLS connection protects the data of that connection, so a recorded connection can be decrypted
later once the key exchange is broken ("harvest now, decrypt later", see above). The certificate only proves identity. Executive Order
14412 and OMB M-26-15 set 2030-12-31 for post-quantum key establishment on US federal high value assets and high-impact systems; QDay
lists that milestone for these assets (see [Milestones](#milestones)).

### Which policy applies

The first of these that exists, for each listener:

1. The `sslPolicy` of the SSL profile that the listener names (`sslProfile.id`), when the profile has one. A profile that holds only
   client authentication does not change the policy. A listener that names a profile that the gateway does not have is skipped.
2. The `sslPolicy` of the gateway.
3. The policy that the gateway itself reports as its default, in the read-only property `defaultPredefinedSslPolicy`. Which policy is
   the default depends on the API version the gateway was created with, and on [the change of default that Microsoft announced for
   gateways of the v2 SKU](https://learn.microsoft.com/en-us/azure/application-gateway/application-gateway-tls-version-retirement),
   so QDay does not work it out. **A gateway whose row does not report a default policy and that sets no policy of its own is
   skipped (`DefaultPolicyNotReported`) and the scan is Partial.** This may happen with older gateways. Setting an explicit policy on the
   gateway, or on the SSL profile of the listener, resolves it.

A predefined policy is read from the table below. A `Custom` or `CustomV2` policy is read from its `minProtocolVersion` and its
`cipherSuites`: a cipher suite that starts with `TLS_ECDHE_` means an ECDHE key exchange, `TLS_DHE_` DHE, `TLS_RSA_` RSA key transport. TLS 1.3
cipher suites (`TLS_AES_`) have an ECDHE key exchange. Only a `CustomV2` policy can negotiate TLS 1.3, and it always has ECDHE for
it, even when the list does not name the two TLS 1.3 cipher suites (the documentation says they need not be named). When a `CustomV2`
policy starts at TLS 1.3, the cipher suites of TLS 1.2 are not used and only ECDHE is reported.

| Policy | Lowest TLS version | TLS 1.3 | Key exchanges of its cipher suites |
| --- | --- | --- | --- |
| `AppGwSslPolicy20150501` | 1.0 | No | ECDHE, DHE, RSA |
| `AppGwSslPolicy20170401` | 1.1 | No | ECDHE, RSA |
| `AppGwSslPolicy20170401S` | 1.2 | No | ECDHE, RSA |
| `AppGwSslPolicy20220101` | 1.2 | Yes | ECDHE |
| `AppGwSslPolicy20220101S` | 1.2 | Yes | ECDHE |

Source: "TLS policy overview for Azure Application Gateway" (page updated 2026-08-26, checked 2026-12-12),
<https://learn.microsoft.com/en-us/azure/application-gateway/application-gateway-ssl-policy-overview>. The shape of the properties is
from the Resource Manager reference of `Microsoft.Network/applicationGateways`
(<https://learn.microsoft.com/en-us/azure/templates/microsoft.network/applicationgateways>) and from the REST API specification
(`applicationGateway.json` of API version 2026-05-01 in the azure-rest-api-specs repository), which has the read-only
`properties.defaultPredefinedSslPolicy` and the tiers of the SKU. Listener-specific policies and what they
override: <https://learn.microsoft.com/en-us/azure/application-gateway/application-gateway-configure-listener-specific-ssl-policy>.
The retirement of TLS 1.0 and 1.1 (August 2025) and the older policies:
<https://learn.microsoft.com/en-us/azure/application-gateway/application-gateway-tls-version-retirement>.

Notes on the table:

- The documentation lists DHE cipher suites in 20150501 and says that Application Gateway v2 does not use them (the "Limitations" of
  the TLS policy overview above, and the "DHE Ciphers" row of
  <https://learn.microsoft.com/en-us/azure/application-gateway/overview-v2>, page updated 2026-10-19). QDay reads the tier of the SKU
  (`sku.tier`) and leaves DHE out for `Standard_v2`, `WAF_v2`, `Basic`, `Basic_v2` and `Basic_WAF_v2`, which are the v2 tiers; `Standard` and
  `WAF` are v1 and keep it. A row without a tier keeps DHE, as the policy lists it.
- The documentation says that the older predefined policies 20150501 and 20170401 and the TLS versions 1.0 and 1.1 of a `Custom` policy
  were retired in August 2025. QDay reports the minimum version that the configuration says, and has no way to know whether Azure still
  serves it.
- The documentation lists no groups or curves for any policy. QDay does not say which group a client gets: a TLS 1.3 handshake
  with a certificate uses an (EC)DHE group, and every TLS 1.2 key exchange above is classical.

### The asset and its findings

- Kind `Protocol`. The name is `{gateway}/{listener}`. The remediability is provider-controlled: only Application Gateway can
  offer a post-quantum key exchange on a listener.
- One algorithm use, in the role KeyExchange, for the weakest key exchange the policy allows: `RSA` (RSA key transport, where the
  certificate key encrypts the secret and the connection has no forward secrecy), else `DHE` (finite-field Diffie-Hellman), else
  `ECDHE` (elliptic-curve family). All three are Vulnerable. A listener has one use, so it has one finding, as a certificate has one;
  the algorithm shown is the weakest allowed, and `azure.applicationGateway.tls.keyExchanges` lists all that are allowed, for example
  `ECDHE,RSA`. A hybrid group such as X25519MLKEM768 would be Transitional, but no policy documents one.
- Findings are the generic ones. A key exchange is a Confidentiality exposure, so the use is one QDAY2001 finding that scores 70 (High)
  with the default weights. No rule was added.
- The properties are `azure.applicationGateway.id` (the gateway), `.listener`, `.tls.policySource` (`profile`, `gateway` or `default`),
  `.tls.policyType` (`Predefined`, `Custom` or `CustomV2`), `.tls.policyName` (predefined only), `.tls.sslProfile` (when the listener
  names one), `.tls.minVersion`, `.tls.tls13` (`yes` or `no`), `.tls.keyExchanges` and `.tls.postQuantumKeyExchange`.
- `azure.applicationGateway.tls.postQuantumKeyExchange` says "none documented as of 2026-12-12" with the address of the documentation
  page. It is a statement about that page on that day, not about Application Gateway in general and not about any plan of Microsoft.
  When the documentation names a hybrid or post-quantum group for a policy, the table above, the date and this property change
  together.
- A lowest TLS version below 1.2 has no rule of its own and does not change the score, in the same way as a weak hash does not
  (see [Hash algorithms](#hash-algorithms)): it is a classical weakness that other tools report, and it is in the property for anyone
  who filters on it. A listener that allows TLS 1.0 and a listener that does not are scored alike.

### Skipped listeners

A listener that QDay cannot judge is reported as skipped (reason Unsupported) with a code, and has no asset: `InvalidListenerName` and
`DuplicateListenerName` (the name is not 1 to 80 ASCII letters, digits, underscores, periods or hyphens, or two listeners have
the same name in any casing, in which case the first in ordinal order of the name is reported and the others are skipped; an invalid
name is replaced by the position in the array in the ID); `InvalidSslProfileReference` and
`UnknownSslProfile`; `DefaultPolicyNotReported` (see above); `UnsupportedPolicy` (the policy only disables single protocols, with no policy type);
`UnreadablePolicy` (a predefined policy with no name, a custom one with no usable minimum version or no key exchange);
`UnknownPolicyType`; `UnknownPredefinedPolicy` (a name that is not in the table, for example a newer policy); and
`UnknownCipherSuite`. A skipped listener makes the scan Partial, like any other skipped resource. A gateway query that fails or may be incomplete is
reported once, as a skipped scope of the certificate analyzer, because both analyzers read the same rows.

## Key Vault keys

A key in a Key Vault is scored by what it is allowed to do, which the vault reports as the key's
operations. QDay reads the public part of the key only, never a private key.

A key has one use, the most exposed one of what it may do, because one key is one thing to migrate and
is listed once:

- A key that may wrap or unwrap keys (`wrapKey`, `unwrapKey`) is a key-wrap use. Confidentiality
  exposure.
- Otherwise a key that may encrypt or decrypt is an encryption use. Confidentiality exposure.
- Otherwise a key that may sign or verify is a signature use. Authentication exposure.
- A key whose operations include none of these has one use with an unknown role, which is
  Authentication exposure.

A key that may both wrap and sign is scored for wrapping, because data that is wrapped today can be
recorded now and decrypted later, and that outweighs a forged signature. Every permitted operation
stays in the property `azure.keyVault.operations`, so the inventory loses nothing.

The algorithm is the one of the key: RSA with the size of its modulus, or the elliptic curve of the
key (P-256, P-384, P-521 and P-256K, which QDay names EC-secp256k1). All of them are Vulnerable. A
key type that QDay does not recognise, or an RSA key without a modulus or an elliptic-curve key
without a curve, is Unknown and is never called safe (QDAY2003). The findings are the generic ones,
QDAY2001 to QDAY2004, so a key has at most one finding. A disabled key is scored like any other: what was
wrapped or signed with it earlier is still at risk.

A symmetric key (key type `oct` or `oct-HSM`) is reported as Unknown in this version: QDay does
not classify it by its size yet.

With the default weights a vulnerable key that wraps or encrypts scores 70 (High) and a vulnerable
key that only signs scores 50 (Medium). A key has none of the certificate factors.

A Key Vault creates a key for each certificate, and that key is the key of the certificate. QDay
does not report it a second time: it is counted as "keys that back a certificate" and the
certificate carries it.

## TLS key exchange (the opt-in probe)

With `--probe-tls` (`AzureScanOptions.ProbeTls`, off by default) QDay measures which key exchange the TLS endpoints of App Service
and Functions sites and of Azure Front Door endpoints negotiate. Key exchange is the part of TLS that "harvest now, decrypt later" targets:
recorded traffic can be decrypted once a quantum computer breaks the key exchange that protected it, whatever the certificate says. A
setting does not show what a server really negotiates, so QDay asks the server.

**What it sends.** Two connections per host, to port 443, one after the other. Each carries one TLS ClientHello and nothing else. The
ClientHello offers TLS 1.3 and TLS 1.2 (three TLS 1.3 cipher suites and ordinary TLS 1.2 suites), the signature algorithms, the host
name (server_name) and a `supported_groups` list, and an **empty** `key_share`, so QDay generates and sends no key. Per RFC 8446
section 4.2.8 (RFC 9846 section 4.3.8) a client may send an empty list "to request group selection from the server", and a TLS 1.3 server that supports a group
of the list then answers with a HelloRetryRequest that names the group it selected (RFC 8446 section 4.1.4, RFC 9846 section 4.2.4), without any key material. The
first connection offers only the hybrid groups (does the server support any, and which); the second offers the hybrid groups first and
then the classical ones (which group does the server prefer when it may pick either). QDay reads the first record of the reply
(at most 16 KiB) and closes. It never completes a handshake or sends application data. The bytes of the ClientHello are, in order:
a record header (type 22, version 0x0301, length); a handshake header (type 1, 3-byte length); legacy_version 0x0303; 32 random bytes;
a 32-byte legacy_session_id; the cipher suites; the null compression method; and the extensions server_name (0), supported_groups (10),
signature_algorithms (13), supported_versions (43: TLS 1.3 and TLS 1.2) and key_share (51, empty).

The groups it offers, with their code points in the IANA "TLS Supported Groups" registry: the hybrid groups X25519MLKEM768 (0x11EC),
SecP256r1MLKEM768 (0x11EB) and SecP384r1MLKEM1024 (0x11ED), defined by RFC 10024 (formerly draft-ietf-tls-ecdhe-mlkem), then x25519
(0x001D), secp256r1 (0x0017), secp384r1 (0x0018), x448 (0x001E) and secp521r1 (0x0019).

**Where the host names come from.** Only from Resource Graph rows of the subscription being scanned: the `enabledHostNames` and
`hostNames` of `microsoft.web/sites` (App Service and Functions, but not their deployment slots) and the `hostName` of
`microsoft.cdn/profiles/afdendpoints` (Front Door). A name must be a plain DNS name: an IP address, a wildcard, a name of one label, a
`.local` name, a name that `IPAddress.TryParse` reads as an address (`0x7f.0x1` is one) or whose last label does not start with a letter, and the Kudu site
of an App Service (`name.scm.azurewebsites.net`, and `name.scm.{environment}.appserviceenvironment.net` in an App Service Environment) are left out. Another name with a label
`scm` is the customer's own and is probed. After the name resolves (as a fully qualified name, so that no search suffix is added), addresses that are unspecified (`0.0.0.0/8`),
loopback, link-local (`169.254.0.0/16`, `fe80::/10`), site-local (`fec0::/10`), multicast, broadcast, reserved (`240.0.0.0/4`) or the Azure wire server (`168.63.129.16`) are refused, and so is an
IPv6 address that carries one of them as IPv4 (mapped `::ffff:0:0/96`, translated `::ffff:0:0:0/96`, NAT64 `64:ff9b::/96`, 6to4 `2002::/16` or compatible `::/96`).
Private addresses are allowed: a custom domain can point to an internal address, and the probe then connects there. IPv4 addresses are tried before IPv6 ones, at most 3 in all, 5 seconds each, inside the 10 seconds of a probe.
The name is the customer's, but what answers on it may not be: a custom domain can resolve to a CDN or a firewall of someone else, and a TLS-inspecting proxy on the path answers instead of the server, so the probe measures whatever answers. At most 100 names per resource and 1000 hosts per scope are probed, in the order of their names.
The custom domains of Front Door (`microsoft.cdn/profiles/customdomains`) are not a Resource Graph type, and the listener host names of
Application Gateways are not read yet: they are not probed.

**How a reply becomes an asset.** An asset of kind Protocol, named after the host, with its ID `tls://{host}:443` and one algorithm use
with the role KeyExchange. It comes from the second probe (the one a current client would make); when that says nothing about the key
exchange, the first probe is used.

| Reply | Key exchange of the asset |
| --- | --- |
| HelloRetryRequest that names a group (TLS 1.3) | That group |
| ServerHello of TLS 1.3 with a key share | The group of the key share |
| ServerHello of TLS 1.2 | ECDHE, DHE or RSA, as the cipher suite says. The group of an ECDHE suite is in a later message that QDay does not read. |
| Alert, closed connection, not TLS, no group in the reply | None: the host is skipped (see below) unless the other probe gave an answer |

A reply is believed only if it is well-formed and names a group or suite that the ClientHello offered. Anything else is "not TLS".

**Safety.** The group is classified by the same table as every algorithm (see the classes above): the hybrid groups
(X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) are **Transitional** and never called safe; x25519, x448 and the secp groups,
and a TLS 1.2 ECDHE, DHE or RSA key exchange, are **Vulnerable**. A hybrid stays Transitional because it is secure while either of its
parts holds, and QDay does not accept it on your behalf. A classical key exchange is a Confidentiality finding, QDAY2001, with the
default score 70 (High) and the dated milestones of key establishment: `NIST-IR-8547-DEPRECATED-2030`, `EO-14412-KEY-ESTABLISHMENT-2030`
and `NIST-IR-8547-DISALLOWED-2035`, which apply as the table below says. A hybrid is QDAY2004, score 35 (Low) and no milestone. A TLS 1.2
RSA key exchange also has no forward secrecy. The endpoint is marked provider-controlled: the platform chooses what it negotiates.

**What the asset records.** The properties `azure.tls.host`, `azure.tls.sourceResourceId` (the site or endpoint), `azure.tls.version`
(`TLS 1.3`, `TLS 1.2`), `azure.tls.keyExchange` (the group, or ECDHE, DHE or RSA), `azure.tls.groupPqOnlyOffer` and
`azure.tls.groupFullOffer` (the group each probe got), `azure.tls.resultPqOnlyOffer` and `azure.tls.resultFullOffer` (how each probe ended:
`hrr`, `serverhello`, `alert:40`, `closed`, `malformed`, `timeout`, `refused`, `dns`, `unreachable` or `blocked`) and
`azure.tls.pqGroupSupported` (`yes` when either probe was answered with a hybrid group, `no` only when the hybrid-only offer drew alert 40, 47 or 71 (handshake_failure, illegal_parameter, insufficient_security) or a classical group, otherwise
`unknown`). A server that supports a hybrid group but prefers a classical one is a Vulnerable asset with `pqGroupSupported` `yes`: the
classical group is what a client that offers both gets today.

**A host that cannot be measured** is a skipped resource with a code and never a finding, and it makes the scan Partial (exit code 2), so
that a host that was not measured is not taken for a host that is fine: `TlsNameNotResolved`, `TlsConnectionRefused`, `TlsTimeout`,
`TlsUnreachable` (no answer at all, and the host is not asked again), `TlsAddressNotAllowed`, `TlsAlert{n}` (an alert, for example
`TlsAlert40` is handshake_failure and `TlsAlert71` is insufficient_security), `TlsConnectionClosed`, `TlsUnreadableReply`, `TlsNoGroup` and
`TooManyHosts` (for the scope). A private endpoint that the machine running the scan cannot reach is common and shows up here: run the probe
from a network that can reach it.

Sources: RFC 8446, "The Transport Layer Security (TLS) Protocol Version 1.3", sections 4.1.2 (ClientHello), 4.1.3 and 4.1.4 (ServerHello and
HelloRetryRequest, with its special Random value), 4.2.7 (supported groups), 4.2.8 (key share, including the empty list), 5.1 (records of at most
2^14 bytes) and 6 (alerts), <https://www.rfc-editor.org/rfc/rfc8446>; RFC 9846 (July 2026) obsoletes it with the same messages under other
section numbers: 4.2.2 (ClientHello), 4.2.3 (ServerHello), 4.2.4 (HelloRetryRequest), 4.3.7 (supported groups), 4.3.8 (key share), 5.1 (records) and 6 (alerts)
(<https://www.rfc-editor.org/rfc/rfc9846>); RFC 10024, "Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3" (August 2026, formerly draft-ietf-tls-ecdhe-mlkem),
<https://www.rfc-editor.org/rfc/rfc10024>; the IANA registry "TLS Supported Groups",
<https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml>.

## Hash algorithms

QDay records the hash algorithm of the signature on a certificate, for example SHA-256, and
does not rate it. The verdict and the score never depend on the hash.

- A certificate that is signed with RSA or an elliptic curve is already Vulnerable because of
  that signature, whatever the hash.
- SHA-1 and MD5 are weak against attacks that need no quantum computer. That is a different
  problem from quantum readiness, and QDay leaves it to the tools that already report it. The one
  exception is a dated milestone: a certificate signed with SHA-1, SHA-224, SHA-512/224 or SHA3-224 is
  marked with the date after which NIST disallows that hash in FIPS-validated cryptographic modules (see [Milestones](#milestones)). It still
  changes no verdict, finding or score.
- Whether SHA-256 is enough or a longer hash is required depends on the standard you follow.
  CNSA 2.0, for example, requires SHA-384 or SHA-512. QDay does not apply such a profile.

## Worked examples

**A root certificate authority with an RSA-2048 key, valid until 2040 and not yet expired.**
The key is Vulnerable (QDAY1001).

- VulnerableAlgorithm: 40
- AuthenticationExposure: 10
- CertificateAuthority: 15
- ValidBeyondHorizon: 15
- Total: 80, which is Critical.

**An RSA-2048 key used to wrap other keys, on an asset that is not a certificate.** The
algorithm is Vulnerable (QDAY2001) and the role is key wrap, so the exposure is
Confidentiality.

- VulnerableAlgorithm: 40
- ConfidentialityExposure: 30
- Total: 70, which is High.

**A leaf certificate with an RSA-2048 key that expired last year.** The key is Vulnerable
(QDAY1001). It is not a certificate authority, and having expired before the horizon year it
cannot also be valid beyond it.

- VulnerableAlgorithm: 40
- AuthenticationExposure: 10
- Expired: -30
- Total: 20, which is Low.

An expired certificate can still matter if something keeps trusting it, which is why it is
reduced rather than dropped.

## Milestones

A finding says what is wrong and how urgent it is for you. A milestone says which published date
applies to an asset, so that a report can say "n assets have a milestone in 2030". Milestones
are information for planning and reporting. They never change the quantum-safety verdict, the
findings, the score, the priority or the exit code of a scan, and they are not a statement that
anything complies with, or is certified under, a standard. QDay is not affiliated with, and not endorsed by,
any of the organisations that publish them.

The catalog is in one file, `MilestoneCatalog` in `QDay.Core`. Its dates are as the sources publish them, and the
list was last updated on 2026-12-12. These are all of its entries:

| ID | Date | Applies to | What it says |
| --- | --- | --- | --- |
| `NIST-IR-8547-HASH-2030` | 2030-12-31 | Systems that follow NIST standards (US federal systems and FIPS-validated modules) | SHA-1 and the 112-bit hashes SHA-224, SHA-512/224 and SHA3-224 are disallowed after 2030 in FIPS-validated cryptographic modules. |
| `NIST-IR-8547-DEPRECATED-2030` | 2030-12-31 | Systems that follow NIST standards (US federal systems and FIPS-validated modules) | Quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, finite-field DH and MQV, ECDH and MQV) are deprecated after 2030, at every key size. |
| `EO-14412-KEY-ESTABLISHMENT-2030` | 2030-12-31 | US federal high value assets and high-impact systems | Post-quantum key establishment by 2030-12-31. |
| `EO-14412-SIGNATURES-2031` | 2031-12-31 | US federal high value assets and high-impact systems | Post-quantum digital signatures by 2031-12-31. |
| `NIST-IR-8547-DISALLOWED-2035` | 2035-12-31 | Systems that follow NIST standards (US federal systems and FIPS-validated modules) | The same algorithms are disallowed after 2035. |

Deprecated means that use of the algorithm is discouraged and carries risk. Disallowed means that it may no longer be
used under that standard. A milestone "after 2030" is shown as 2030-12-31, so its status starts on 2031-01-01; a
milestone "by 2030-12-31" is due on that day. The executive order and the OMB memorandum cover US federal high value
assets and high-impact systems, and not national security systems. QDay cannot tell whether an asset belongs to one of
those, or to a system that follows NIST standards, so every milestone is listed with its scope and left for the reader to apply.

Sources: NIST IR 8547, "Transition to Post-Quantum Cryptography Standards" (October 2026),
<https://csrc.nist.gov/pubs/ir/8547/final>; Executive Order 14412, "Securing the Nation Against Advanced Cryptographic Attacks"
(2026-06-22), Federal Register document 2026-12909,
<https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks>;
OMB memorandum M-26-15 (2026-06-24),
<https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf>.

Which milestones apply to an asset:

- An algorithm use that is Vulnerable brings the two NIST milestones for such algorithms, deprecated after 2030
  and disallowed after 2035. This holds for the public key of a certificate and for its signature alike, so a
  certificate with a post-quantum key and an RSA signature gets them. X25519 and X448 are ECDH and get them.
  DSA does not: NIST IR 8547 does not list it (FIPS 186-5 already retired it for signing), and a date after 2030
  would understate it. DSA gets the federal milestones only, which list it as quantum-vulnerable.
- The same use brings the federal milestones, by what it does. Diffie-Hellman, X25519 and X448 only establish keys,
  so they are key establishment (2030-12-31) whatever role the asset gives them. For the others the role decides,
  with the split the score uses for exposure: a key exchange, encryption or key-wrap use is key establishment;
  every other role is a signature (2031-12-31). So a certificate, public key or signature, is a signature, and so is
  a use whose role is integrity. A use whose role is not known gets both milestones, because either may apply and
  fewer would understate it. An asset with several uses in both roles gets both.
- QDay models a Key Vault key as one use, the most exposed one (wrap, then encrypt, then sign). A key that is allowed
  to wrap or encrypt and also to sign is therefore shown with the key-establishment milestone only. That is the
  earlier date, so the earliest milestone of the key is the same; the signature milestone is not listed for it.
- A signature whose hash is SHA-1, SHA-224, SHA-512/224 or SHA3-224 brings the hash milestone, whatever the
  signature algorithm and whether or not the asset is otherwise quantum-safe. SHA-256 and longer hashes bring none.
- An algorithm that QDay does not recognise brings no NIST algorithm milestone and no federal one. It may be a symmetric
  key, and a date that is not known to apply is not stated. Such an asset is still not quantum-safe and has its
  finding. The reports count assets that are not quantum-safe and have no dated milestone on a line of their own, so that
  a table of milestones never makes them look fine. A weakened symmetric algorithm and a hybrid bring no
  milestone either, and neither does an algorithm that is quantum-safe.

The earliest milestone of an asset is the one with the earliest date. It does not depend on today's date: one whose date has
passed can still be the earliest. When two share a date, the one that comes first in the table above is earliest, which puts
the milestones for systems that follow NIST standards before those for US federal systems. The reports count the assets
each milestone applies to, and an asset can be counted for several.

In the reports for programs, a milestone is an ID of the table above. The CSV has `earliest_milestone_id`,
`earliest_milestone_date` and `milestone_ids` (separated by `;`), and the ID says who it applies to through this table.
The SARIF report lists every milestone of the table in the run property `milestones` (title, scope, kind, date and sources) and
gives each result `earliestMilestoneId`, `earliestMilestoneDate` and `milestoneIds`. The CycloneDX report has, in the properties
of its metadata, `qday:milestone:<id>:title`, `:scope`, `:date` and `:source` for every milestone, and on each component
`qday:milestone:earliest`, `qday:milestone:earliestDate` and one `qday:milestone` for each.

Not included yet: CNSA 2.0, the dates for TLS 1.3, and the draft revision of NIST SP 800-131A. Dates in other
standards are not guessed. When a source changes a date, the catalog and this table change together.

## What the score does not tell you

- It is a ranking aid, not a measurement of risk. It does not know how long your data must
  stay secret, how much of it there is, or how likely an attacker is to have it.
- It does not model when a capable quantum computer will exist.
- It does not know whether you can change the asset. Each finding carries a
  remediability flag (customer-controlled or provider-controlled), which is separate from
  the score. A provider-controlled finding may score high but need a request to the
  provider, not a change by you.
- The default weights are judgement, not research. Change them if your situation differs.
- A clean scan is not a clean estate. QDay reads cloud control-plane configuration only. It
  does not inspect traffic, application code, data stored in your resources, or anything
  outside the scopes and permissions it was given. Resources it could not read are
  reported as skipped, and an algorithm QDay cannot see produces no finding.
- Some things in an Azure estate are not examined at all, and nothing in a report stands
  for them:
  - the key exchange of anything that the TLS probe does not reach: it is off by default, and with it on it still reads only the
    sites and Front Door endpoints named above, and what a server negotiates with one particular client may differ;
  - keys in a Managed HSM (only Key Vaults are scanned);
  - certificates and keys that are stored as secrets;
  - on an Application Gateway, the trusted root, trusted client and authentication certificates, the chain certificates of a
    listener certificate, the TLS connection to the backend, and what a listener negotiates with a client (QDay reads the
    configuration and does not connect). Application Gateway for Containers is not scanned either;
  - the TLS key exchange policy of Azure Front Door;
  - the TLS and TCP proxy listeners of an Application Gateway (`properties.listeners`, protocol Tls or Tcp), which are not read yet;
  - older versions of a certificate or key (the current version is read);
  - certificates that are still pending, and deleted items;
  - the certificates of the issuers of a certificate.
