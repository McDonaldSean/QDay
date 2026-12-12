// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

namespace QDay.Reporting.Tests;

/// <summary>
/// The HTML report of <see cref="MarkdownTestSupport.FixedReport"/>, exactly, in three parts: the style sheet and the script
/// of <c>HtmlReportAssets</c> stand between them. Line ends are LF whatever the line ends of this file are: a test that
/// compares with these texts normalises them first.
/// </summary>
internal static class HtmlFixedDocument
{
    /// <summary>From the first character to the start tag of the style element.</summary>
    public const string BeforeStyle = """
        <!DOCTYPE html>
        <html lang="en">
        <head>
        <meta charset="utf-8" />
        <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'sha256-8mEhiT5eaTh3AdfJ0E2FMhqPmzCe8guj8mUWDrjwM64='; script-src 'sha256-gA5+3EbBlhY5mnpkGNeLaAQqlsWzZOed4GeOUk1PCPo='; base-uri 'none'; form-action 'none'" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <meta name="color-scheme" content="light dark" />
        <title>QDay report</title>
        <style>
        """;

    /// <summary>From the end tag of the style element to the start tag of the script element.</summary>
    public const string BetweenStyleAndScript = """
        </style>
        </head>
        <body>
        <main>
        <header>
        <h1>QDay report</h1>
        <p class="meta">Written by <bdi>QDay</bdi> <bdi>1.2.3</bdi>. Scan finished 2030-01-01 00:01 UTC. Status: <strong>Partial</strong>.</p>
        <p class="note"><strong>The scan is incomplete.</strong> 1 resource could not be read and 1 target could not be resolved. What could not be read is not in the results. See <a href="#not-read">Not read</a> and <a href="#not-resolved">Not resolved</a>.</p>
        </header>
        <section id="summary" aria-labelledby="h-summary">
        <h2 id="h-summary">Executive summary</h2>
        <ul>
        <li>Scan: <strong>Partial</strong>. The scan is incomplete: 1 resource could not be read and 1 target could not be resolved. What could not be read is not counted below.</li>
        <li>Assets examined: 3. Quantum-safe: 1. Not quantum-safe: 2.</li>
        <li>Migrate first, findings by priority: 1 critical, 0 high, 1 medium, 1 low, 0 informational.</li>
        </ul>
        <h3>Dated milestones</h3>
        <p class="lead">Each row counts the assets that a dated milestone applies to, and an asset can be counted for several. Deprecated means that use of the algorithm is discouraged and carries risk; disallowed means that it may no longer be used under that standard. A milestone that starts after 2030 has the date 2030-12-31, so its status starts on 2031-01-01. QDay does not know whether a milestone applies to you: the milestones for US federal systems apply only to US federal high value assets and high-impact systems, not to national security systems.</p>
        <div class="panel wide">
        <table class="grid c4">
        <thead><tr><th scope="col">Date</th><th scope="col">Milestone</th><th scope="col">Applies to</th><th scope="col" class="n">Assets</th></tr></thead>
        <tbody>
        <tr><td>2030-12-31</td><td>SHA-1 and 224-bit hashes disallowed after 2030</td><td>Systems that follow NIST standards (US federal systems and FIPS-validated modules)</td><td class="n">0</td></tr>
        <tr><td>2030-12-31</td><td>Quantum-vulnerable public-key algorithms deprecated after 2030</td><td>Systems that follow NIST standards (US federal systems and FIPS-validated modules)</td><td class="n">2</td></tr>
        <tr><td>2030-12-31</td><td>Post-quantum key establishment by 2030-12-31</td><td>US federal high value assets and high-impact systems</td><td class="n">0</td></tr>
        <tr><td>2031-12-31</td><td>Post-quantum digital signatures by 2031-12-31</td><td>US federal high value assets and high-impact systems</td><td class="n">2</td></tr>
        <tr><td>2035-12-31</td><td>Quantum-vulnerable public-key algorithms disallowed after 2035</td><td>Systems that follow NIST standards (US federal systems and FIPS-validated modules)</td><td class="n">2</td></tr>
        </tbody>
        </table>
        </div>
        <p class="prose">Assets that are not quantum-safe and have no dated milestone: 0.</p>
        <p class="prose">Milestones are for planning and reporting. They do not change whether an asset is quantum-safe, its findings, its score or its priority, and they are not a statement of compliance.</p>
        <p class="prose">Dates as published in these sources; QDay&#39;s list was last updated 2026-12-12:</p>
        <ul>
        <li>NIST IR 8547 (October 2026): <span class="id">https://csrc.nist.gov/pubs/ir/8547/final</span></li>
        <li>Executive Order 14412 (2026-06-22): <span class="id">https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks</span></li>
        <li>OMB M-26-15 (2026-06-24): <span class="id">https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf</span></li>
        </ul>
        </section>
        <dl class="tiles">
        <div class="tile"><dt>Quantum-safe assets</dt><dd class="tv">1 of 3</dd><dd>2 not quantum-safe</dd></div>
        <div class="tile"><dt>Findings</dt><dd class="tv">3</dd></div>
        <div class="tile"><dt>Critical and high</dt><dd class="tv">1</dd></div>
        <div class="tile"><dt>Scopes scanned</dt><dd class="tv">1</dd></div>
        <div class="tile"><dt>Not read</dt><dd class="tv">2</dd><dd>1 resource, 1 target</dd></div>
        </dl>
        <section aria-labelledby="h-overview">
        <h2 id="h-overview">Overview</h2>
        <p class="lead">In every chart the colour shows the priority of the findings.</p>
        <div class="cards">
        <figure class="card">
        <figcaption>Findings by priority</figcaption>
        <svg class="seg" width="100%" height="8" aria-hidden="true" focusable="false">
        <clipPath id="pill"><rect width="100%" height="8" rx="4" /></clipPath>
        <g clip-path="url(#pill)">
        <rect class="p4" x="0.00%" width="33.33%" height="8"><title>Critical: 1</title></rect>
        <rect class="p2" x="33.33%" width="33.34%" height="8"><title>Medium: 1</title></rect>
        <rect class="p1" x="66.67%" width="33.33%" height="8"><title>Low: 1</title></rect>
        <rect class="gap" x="33.33%" width="2" height="8" transform="translate(-1)" />
        <rect class="gap" x="66.67%" width="2" height="8" transform="translate(-1)" />
        </g>
        </svg>
        <table class="split">
        <tbody>
        <tr><th scope="row"><span class="sw p4"></span>Critical</th><td class="n">1</td></tr>
        <tr><th scope="row"><span class="sw p3"></span>High</th><td class="n">0</td></tr>
        <tr><th scope="row"><span class="sw p2"></span>Medium</th><td class="n">1</td></tr>
        <tr><th scope="row"><span class="sw p1"></span>Low</th><td class="n">1</td></tr>
        <tr><th scope="row"><span class="sw p0"></span>Info</th><td class="n">0</td></tr>
        <tr class="g"><th scope="rowgroup" colspan="2">Exposure</th></tr>
        <tr><th scope="row">Confidentiality</th><td class="n">1</td></tr>
        <tr><th scope="row">Authentication</th><td class="n">1</td></tr>
        <tr><th scope="row">Unknown</th><td class="n">1</td></tr>
        <tr class="g"><th scope="rowgroup" colspan="2">Who can fix it</th></tr>
        <tr><th scope="row">Customer-controlled</th><td class="n">1</td></tr>
        <tr><th scope="row">Provider-controlled</th><td class="n">1</td></tr>
        <tr><th scope="row">Unknown</th><td class="n">1</td></tr>
        </tbody>
        </table>
        </figure>
        <figure class="card">
        <figcaption>Findings by algorithm</figcaption>
        <ul class="rows">
        <li><span class="rl"><bdi>RSA-2048</bdi></span><span class="rv">3</span><svg class="bar" width="100%" height="12" aria-hidden="true" focusable="false"><rect class="p1" width="100.00%" height="12" rx="4"><title>Low: 1</title></rect><rect class="p4" x="0.00%" width="33.33%" height="12"><title>Critical: 1</title></rect><rect class="p2" x="33.33%" width="33.34%" height="12"><title>Medium: 1</title></rect><rect class="p4" width="4" height="12"><title>Critical: 1</title></rect><rect class="gap" x="33.33%" width="2" height="12" transform="translate(-1)" /><rect class="gap" x="66.67%" width="2" height="12" transform="translate(-1)" /></svg></li>
        </ul>
        <details><summary>Show as table</summary>
        <div>
        <table class="grid">
        <thead><tr><th scope="col">Algorithm</th><th scope="col" class="n">Critical</th><th scope="col" class="n">High</th><th scope="col" class="n">Medium</th><th scope="col" class="n">Low</th><th scope="col" class="n">Info</th><th scope="col" class="n">Total</th></tr></thead>
        <tbody>
        <tr><th scope="row"><bdi>RSA-2048</bdi></th><td class="n">1</td><td class="n">0</td><td class="n">1</td><td class="n">1</td><td class="n">0</td><td class="n">3</td></tr>
        </tbody>
        </table>
        </div>
        </details>
        </figure>
        </div>
        </section>
        <section aria-labelledby="h-findings">
        <h2 id="h-findings">Findings</h2>
        <p class="lead">3 findings, highest-ranked first. The line under each finding names its resource: open it to see how the score was built.</p>
        <div id="filters" class="filters" hidden="hidden">
        <label><span class="lb">Search</span> <input id="f-text" type="search" autocomplete="off" spellcheck="false" /></label>
        <fieldset><legend>Priority</legend>
        <label><input type="checkbox" value="4" checked="checked" /><span class="sw p4"></span>Critical</label>
        <label><input type="checkbox" value="3" checked="checked" /><span class="sw p3"></span>High</label>
        <label><input type="checkbox" value="2" checked="checked" /><span class="sw p2"></span>Medium</label>
        <label><input type="checkbox" value="1" checked="checked" /><span class="sw p1"></span>Low</label>
        <label><input type="checkbox" value="0" checked="checked" /><span class="sw p0"></span>Info</label>
        </fieldset>
        <label><span class="lb">Exposure</span> <select id="f-exposure"><option value="">All</option><option value="2">Confidentiality</option><option value="1">Authentication</option><option value="0">Unknown</option></select></label>
        <label><span class="lb">Who can fix it</span> <select id="f-fixer"><option value="">All</option><option value="1">Customer-controlled</option><option value="2">Provider-controlled</option><option value="0">Unknown</option></select></label>
        <button type="button" id="f-clear">Clear filters</button>
        <button type="button" id="f-open">Open all</button>
        <button type="button" id="f-close">Close all</button>
        <output id="f-count" aria-live="polite"></output>
        </div>
        <div class="panel">
        <table id="findings" class="grid">
        <thead><tr><th scope="col" class="n" data-sort="n">#</th><th scope="col" data-sort="p" data-first="d">Priority</th><th scope="col" class="n" data-sort="n" data-first="d">Score</th><th scope="col" data-sort="t">Rule</th><th scope="col" data-sort="t">Asset</th><th scope="col" data-sort="t">Algorithm</th><th scope="col" data-sort="t">Exposure</th></tr></thead>
        <tbody data-p="4" data-e="1" data-r="1">
        <tr><td class="n">1</td><td><span class="sw p4"></span>Critical</td><td class="n">80</td><td class="id"><bdi>QDAY1001</bdi></td><td><bdi>web-cert</bdi></td><td><bdi>RSA-2048</bdi></td><td>Authentication</td></tr>
        <tr class="more"><td></td><td colspan="6"><details><summary><span class="vh">Resource </span><bdi>/res/a1</bdi></summary>
        <div class="detail">
        <p class="ft"><bdi>RSA key in a long-lived certificate</bdi></p>
        <p><bdi>The certificate uses RSA.</bdi></p>
        <dl class="kv">
        <div><dt>Algorithm</dt><dd><bdi>RSA-2048</bdi></dd></div>
        <div><dt>Used as</dt><dd>Public key</dd></div>
        <div><dt>Quantum safety</dt><dd>Vulnerable</dd></div>
        <div><dt>Who can fix it</dt><dd>Customer-controlled</dd></div>
        <div><dt>Resource type</dt><dd><bdi>Microsoft.KeyVault/vaults/certificates</bdi></dd></div>
        <div><dt>Subject</dt><dd><bdi>CN=web, O=Example</bdi></dd></div>
        <div><dt>Issuer</dt><dd><bdi>CN=issuer</bdi></dd></div>
        <div><dt>Valid</dt><dd>2025-01-02 to 2031-03-04, certificate authority</dd></div>
        <div><dt>SHA-256 thumbprint</dt><dd class="id"><bdi>AABB</bdi></dd></div>
        </dl>
        <table class="grid c3">
        <thead><tr><th scope="col" class="n">Points</th><th scope="col">Factor</th><th scope="col">Why</th></tr></thead>
        <tbody>
        <tr><td class="n">40</td><td><bdi>VulnerableAlgorithm</bdi></td><td><bdi>RSA is quantum-vulnerable</bdi></td></tr>
        <tr><td class="n">-30</td><td><bdi>Expired</bdi></td><td><bdi>The certificate has expired</bdi></td></tr>
        </tbody>
        </table>
        <p>What to do: see <a href="#rule-QDAY1001">Quantum-vulnerable certificate key</a>.</p>
        </div>
        </details></td></tr>
        </tbody>
        <tbody data-p="2" data-e="2" data-r="2">
        <tr><td class="n">2</td><td><span class="sw p2"></span>Medium</td><td class="n">55</td><td class="id"><bdi>QDAY1002</bdi></td><td><bdi>api-cert</bdi></td><td><bdi>RSA-2048</bdi></td><td>Confidentiality</td></tr>
        <tr class="more"><td></td><td colspan="6"><details><summary><span class="vh">Resource </span><bdi>/res/a2</bdi></summary>
        <div class="detail">
        <p class="ft"><bdi>EC key</bdi></p>
        <p><bdi>The certificate uses an elliptic curve.</bdi></p>
        <dl class="kv">
        <div><dt>Algorithm</dt><dd><bdi>RSA-2048</bdi></dd></div>
        <div><dt>Used as</dt><dd>Public key</dd></div>
        <div><dt>Quantum safety</dt><dd>Vulnerable</dd></div>
        <div><dt>Who can fix it</dt><dd>Provider-controlled</dd></div>
        <div><dt>Resource type</dt><dd><bdi>Microsoft.KeyVault/vaults/certificates</bdi></dd></div>
        <div><dt>Subject</dt><dd><bdi>CN=api</bdi></dd></div>
        <div><dt>Issuer</dt><dd><bdi>CN=issuer</bdi></dd></div>
        <div><dt>Valid</dt><dd>2024-05-06 to 2026-07-08</dd></div>
        <div><dt>SHA-256 thumbprint</dt><dd class="id"><bdi>AABB</bdi></dd></div>
        </dl>
        <p>What to do: see <a href="#rule-QDAY1002">Quantum-vulnerable certificate signature</a>.</p>
        </div>
        </details></td></tr>
        </tbody>
        <tbody data-p="1" data-e="0" data-r="0">
        <tr><td class="n">3</td><td><span class="sw p1"></span>Low</td><td class="n">10</td><td class="id"><bdi>QDAY1003</bdi></td><td>-</td><td><bdi>RSA-2048</bdi></td><td>Unknown</td></tr>
        <tr class="more"><td></td><td colspan="6"><details><summary><span class="vh">Resource </span><bdi>ghost</bdi></summary>
        <div class="detail">
        <p class="ft"><bdi>Unknown key</bdi></p>
        <p><bdi>The asset is not in the result.</bdi></p>
        <dl class="kv">
        <div><dt>Algorithm</dt><dd><bdi>RSA-2048</bdi></dd></div>
        <div><dt>Used as</dt><dd>Public key</dd></div>
        <div><dt>Quantum safety</dt><dd>Vulnerable</dd></div>
        <div><dt>Who can fix it</dt><dd>Unknown</dd></div>
        </dl>
        <p>What to do: see <a href="#rule-QDAY1003">Unrecognised certificate algorithm</a>.</p>
        </div>
        </details></td></tr>
        </tbody>
        </table>
        </div>
        <p id="none" hidden="hidden">No finding matches the filters.</p>
        </section>
        <section id="not-read" aria-labelledby="h-not-read">
        <h2 id="h-not-read">Not read</h2>
        <p class="lead">These resources could not be read. What they hold is not in the results.</p>
        <div class="panel wide">
        <table class="grid c4">
        <thead><tr><th scope="col">Reason</th><th scope="col">Error code</th><th scope="col">Resource type</th><th scope="col">Resource</th></tr></thead>
        <tbody>
        <tr><td>Forbidden</td><td><bdi>AuthorizationFailed</bdi></td><td><bdi>Microsoft.KeyVault/vaults</bdi></td><td><bdi>/skipped/1</bdi></td></tr>
        </tbody>
        </table>
        </div>
        </section>
        <section id="not-resolved" aria-labelledby="h-not-resolved">
        <h2 id="h-not-resolved">Not resolved</h2>
        <p class="lead">These targets of the scan could not be resolved, so nothing under them was read.</p>
        <div class="panel wide">
        <table class="grid c4">
        <thead><tr><th scope="col">Reason</th><th scope="col">Error code</th><th scope="col">Kind</th><th scope="col">Target</th></tr></thead>
        <tbody>
        <tr><td>Not found</td><td><bdi>SubscriptionNotFound</bdi></td><td><bdi>subscription</bdi></td><td><bdi>sub-1</bdi></td></tr>
        </tbody>
        </table>
        </div>
        </section>
        <section id="scopes" aria-labelledby="h-scopes">
        <h2 id="h-scopes">Scopes</h2>
        <div class="panel wide">
        <table class="grid c7">
        <thead><tr><th scope="col">Scope</th><th scope="col">Kind</th><th scope="col">Analyzer</th><th scope="col">Status</th><th scope="col" class="n">Examined</th><th scope="col" class="n">Skipped</th><th scope="col" class="n">Assets</th></tr></thead>
        <tbody>
        <tr><td><bdi>Production</bdi></td><td><bdi>subscription</bdi></td><td><bdi>azure.keyvault</bdi></td><td>Completed</td><td class="n">12</td><td class="n">1</td><td class="n">2</td></tr>
        </tbody>
        </table>
        </div>
        </section>
        <section aria-labelledby="h-rules">
        <h2 id="h-rules">What the findings mean</h2>
        <div class="rules">
        <div class="rule" id="rule-QDAY1001">
        <h3>Quantum-vulnerable certificate key <span class="id">QDAY1001</span></h3>
        <p>The public key of the certificate uses an algorithm that a large quantum computer can break. Whoever recovers the private key can impersonate the subject of the certificate.</p>
        <p><strong>What to do.</strong> Plan to replace the certificate with one whose key uses a post-quantum algorithm such as ML-DSA, or a hybrid of a classical and a post-quantum algorithm, once the certificate authority and the systems that validate the certificate support it. Until then, prefer short validity periods so that the replacement does not have to wait for an expiry date.</p>
        </div>
        <div class="rule" id="rule-QDAY1002">
        <h3>Quantum-vulnerable certificate signature <span class="id">QDAY1002</span></h3>
        <p>The issuer signed the certificate with an algorithm that a large quantum computer can break, while the key of the certificate itself was not found vulnerable. Whoever recovers the private key of the issuer can forge certificates that chain to the same issuer.</p>
        <p><strong>What to do.</strong> The signature comes from the issuing certificate authority. Ask the issuer for a certificate chain that is signed with a post-quantum or hybrid algorithm, or move to an issuer that offers one, and have the certificate reissued.</p>
        </div>
        <div class="rule" id="rule-QDAY1003">
        <h3>Unrecognised certificate algorithm <span class="id">QDAY1003</span></h3>
        <p>The public key or the signature of the certificate uses an algorithm that the scanner does not recognise, so its quantum safety is unknown.</p>
        <p><strong>What to do.</strong> Review the algorithm by hand. Treat it as vulnerable until it is shown to resist quantum attacks.</p>
        </div>
        </div>
        </section>
        <section aria-labelledby="h-read">
        <h2 id="h-read">How to read this report</h2>
        <p class="prose">QDay reads the configuration of cloud resources. It does not see which protocols are negotiated at run time or what cryptography an application uses in its own code. A report without findings does not mean an estate without quantum-vulnerable cryptography.</p>
        <p class="prose">A finding&#39;s score is the sum of its factors, kept between 0 and 100. This scan used these points:</p>
        <div class="panel">
        <table class="grid c2">
        <thead><tr><th scope="col">Factor</th><th scope="col" class="n">Points</th></tr></thead>
        <tbody>
        <tr><td>Quantum-vulnerable algorithm</td><td class="n">40</td></tr>
        <tr><td>Unrecognised algorithm</td><td class="n">20</td></tr>
        <tr><td>Weakened algorithm</td><td class="n">10</td></tr>
        <tr><td>Hybrid algorithm</td><td class="n">5</td></tr>
        <tr><td>Confidentiality exposure</td><td class="n">30</td></tr>
        <tr><td>Authentication exposure</td><td class="n">10</td></tr>
        <tr><td>Certificate authority</td><td class="n">15</td></tr>
        <tr><td>Valid beyond 2030</td><td class="n">15</td></tr>
        <tr><td>Expired</td><td class="n">-30</td></tr>
        </tbody>
        </table>
        </div>
        <p class="prose">Priorities start at these scores: critical 80, high 60, medium 40, low 20.</p>
        </section>
        </main>
        <script>
        """;

    /// <summary>From the end tag of the script element to the end, with the last line feed.</summary>
    public const string AfterScript = """
        </script>
        </body>
        </html>

        """;
}
