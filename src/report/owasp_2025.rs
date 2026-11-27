// SPDX-License-Identifier: AGPL-3.0-only
// Source: each category’s “List of Mapped CWEs” at https://owasp.org/Top10/2025/.
pub(super) const CATEGORIES: &[(&str, &[u32], &str)] = &[
    (
        "A01:2025 Broken Access Control",
        &[
            22, 23, 36, 59, 61, 65, 200, 201, 219, 276, 281, 282, 283, 284, 285, 352, 359, 377,
            379, 402, 424, 425, 441, 497, 538, 540, 548, 552, 566, 601, 615, 639, 668, 732, 749,
            862, 863, 918, 922, 1275,
        ],
        "Review the role and object access matrix against application policy.",
    ),
    (
        "A02:2025 Security Misconfiguration",
        &[
            5, 11, 13, 15, 16, 260, 315, 489, 526, 547, 611, 614, 776, 942, 1004, 1174,
        ],
        "Review deployed configuration and production defaults.",
    ),
    (
        "A03:2025 Software Supply Chain Failures",
        &[447, 1035, 1104, 1329, 1357, 1395],
        "Inspect the dependency inventory, build provenance and vendor advisories.",
    ),
    (
        "A04:2025 Cryptographic Failures",
        &[
            261, 296, 319, 320, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 332, 334,
            335, 336, 337, 338, 340, 342, 347, 523, 757, 759, 760, 780, 916, 1240, 1241,
        ],
        "Review transport settings, stored data protection and key handling.",
    ),
    (
        "A05:2025 Injection",
        &[
            20, 74, 76, 77, 78, 79, 80, 83, 86, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 103,
            104, 112, 113, 114, 115, 116, 129, 159, 470, 493, 500, 564, 610, 643, 644, 917,
        ],
        "Inspect input handling and parameter binding at interpreter boundaries.",
    ),
    (
        "A06:2025 Insecure Design",
        &[
            73, 183, 256, 266, 269, 286, 311, 312, 313, 316, 362, 382, 419, 434, 436, 444, 451,
            454, 472, 501, 522, 525, 539, 598, 602, 628, 642, 646, 653, 656, 657, 676, 693, 799,
            807, 841, 1021, 1022, 1125,
        ],
        "Review threat models and business workflow invariants.",
    ),
    (
        "A07:2025 Authentication Failures",
        &[
            258, 259, 287, 288, 289, 290, 291, 293, 294, 295, 297, 298, 299, 300, 302, 303, 304,
            305, 306, 307, 308, 309, 346, 350, 384, 521, 613, 620, 640, 798, 940, 941, 1390, 1391,
            1392, 1393,
        ],
        "Review authentication, recovery and session lifecycle evidence.",
    ),
    (
        "A08:2025 Software or Data Integrity Failures",
        &[
            345, 353, 426, 427, 494, 502, 506, 509, 565, 784, 829, 830, 915, 926,
        ],
        "Verify update signatures and integrity controls for trusted data.",
    ),
    (
        "A09:2025 Security Logging and Alerting Failures",
        &[117, 221, 223, 532, 778],
        "Trace representative security events through logging, alert delivery and response.",
    ),
    (
        "A10:2025 Mishandling of Exceptional Conditions",
        &[
            209, 215, 234, 235, 248, 252, 274, 280, 369, 390, 391, 394, 396, 397, 460, 476, 478,
            484, 550, 636, 703, 754, 755, 756,
        ],
        "Review error paths, rollback behavior and failure handling.",
    ),
];

pub(super) fn chapter(tasks: &[&super::Task]) -> String {
    let mut counts = [0usize; 10];
    let mut unmapped = 0usize;
    for task in tasks {
        for (finding, source) in super::web_report_findings(task) {
            if source != "Cumo" {
                continue;
            }
            let ids: Vec<u32> = super::cwe_ids(finding)
                .iter()
                .filter_map(|id| id.strip_prefix("CWE-")?.parse().ok())
                .collect();
            let mut mapped = false;
            for ((_, members, _), count) in CATEGORIES.iter().zip(&mut counts) {
                if ids.iter().any(|id| members.binary_search(id).is_ok()) {
                    *count += 1;
                    mapped = true;
                }
            }
            if !mapped {
                unmapped += 1;
            }
        }
    }
    let mut html = String::from(
        "<section class=\"chapter\"><h2>OWASP Top 10 (2025)</h2><p>Counts reflect native web findings with recorded CWE references in the selected tasks. An empty category requires independent assessment. Each finding retains its original confidence and review status.</p><table><thead><tr><th>Category</th><th>Mapped findings</th><th>Evidence to review</th></tr></thead><tbody>",
    );
    for ((name, _, guidance), count) in CATEGORIES.iter().zip(counts) {
        html.push_str(&format!(
            "<tr><td>{name}</td><td>{count}</td><td>{guidance}</td></tr>"
        ));
    }
    html.push_str(&format!(
        "</tbody></table><p>Native web findings without a mapped CWE: {unmapped}.</p></section>"
    ));
    html
}
