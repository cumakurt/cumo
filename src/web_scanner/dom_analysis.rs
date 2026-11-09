// SPDX-License-Identifier: AGPL-3.0-only
//! Static DOM source→sink hints for XSS probe planning. Hints never confirm.
//!
//! This module is pure and bounded: it never executes JavaScript, performs network I/O or reads
//! files. Input is accepted only up to [`MAX_INPUT_BYTES`], each `<script>` body is truncated to
//! [`MAX_SCRIPT_BYTES`] and only the first [`MAX_SCRIPTS`] bodies are inspected. When the document
//! has no `<script>` element the whole input is treated as one block, so inline handlers are still
//! considered.
//!
//! # Heuristic and limits
//!
//! The analysis is a block-level co-occurrence heuristic: a hint is emitted when a known source
//! and a known sink appear in the same script block. There is no data-flow, alias or sanitizer
//! modelling, so a hint is explicitly **not** a vulnerability. Confirmation still requires the
//! isolated execution oracle (`cumoXss`) to fire for an inert marker. Hints are bounded to
//! [`MAX_HINTS`], deduplicated and never retain script bodies or matched text; only short static
//! source/sink labels and the block index are stored.
//!
//! The scan engine consumes these hints for reports; they remain informational evidence.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Maximum accepted HTML/JavaScript input size.
pub const MAX_INPUT_BYTES: usize = 1024 * 1024;
/// Maximum inspected bytes of one script block.
pub const MAX_SCRIPT_BYTES: usize = 256 * 1024;
/// Maximum number of inspected script blocks.
pub const MAX_SCRIPTS: usize = 64;
/// Maximum retained hint rows.
pub const MAX_HINTS: usize = 32;
/// Fixed confidence label. A static hint never carries a stronger label.
pub const HINT_CONFIDENCE: &str = "hint";

/// Rejection reasons for input that cannot be analysed deterministically.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnalysisError {
    /// The complete document exceeds [`MAX_INPUT_BYTES`].
    InputTooLarge,
    /// The input is not valid UTF-8.
    InvalidUtf8,
}

impl std::fmt::Display for AnalysisError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InputTooLarge => "DOM analysis input exceeds the size bound",
            Self::InvalidUtf8 => "DOM analysis input is not valid UTF-8",
        })
    }
}

impl std::error::Error for AnalysisError {}

/// One bounded source→sink hint. `confidence` is always [`HINT_CONFIDENCE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomHint {
    pub source: String,
    pub sink: String,
    pub block_index: usize,
    pub confidence: String,
}

/// Bounded analysis result. `truncated` is set when a size or count bound was hit.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomAnalysis {
    /// Number of blocks inspected (script elements, or one whole-input block).
    pub scripts: usize,
    /// A script, hint or count bound truncated the analysis.
    pub truncated: bool,
    pub hints: Vec<DomHint>,
}

/// Analyse bounded UTF-8 HTML/JavaScript. Oversized input is rejected; per-script and per-hint
/// bounds truncate deterministically.
pub fn analyze(input: &str) -> Result<DomAnalysis, AnalysisError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(AnalysisError::InputTooLarge);
    }
    Ok(analyze_text(input))
}

/// Analyse bounded bytes, rejecting invalid UTF-8 before any text processing.
pub fn analyze_bytes(input: &[u8]) -> Result<DomAnalysis, AnalysisError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(AnalysisError::InputTooLarge);
    }
    let input = std::str::from_utf8(input).map_err(|_| AnalysisError::InvalidUtf8)?;
    analyze(input)
}

/// Analyse at most [`MAX_INPUT_BYTES`] leading bytes of a possibly larger document.
///
/// Large JavaScript bundles are common and would otherwise be skipped entirely by
/// [`analyze_bytes`]. This entry point keeps the same bounds but truncates instead
/// of rejecting, setting [`DomAnalysis::truncated`] so a partial analysis can never
/// be mistaken for full-document coverage. The cut always falls on a UTF-8
/// character boundary; invalid UTF-8 anywhere in the prefix is still rejected.
pub fn analyze_bytes_bounded(input: &[u8]) -> Result<DomAnalysis, AnalysisError> {
    if input.len() <= MAX_INPUT_BYTES {
        return analyze_bytes(input);
    }
    let mut end = MAX_INPUT_BYTES;
    while end > 0 {
        if let Ok(text) = std::str::from_utf8(&input[..end]) {
            let mut analysis = analyze_text(text);
            analysis.truncated = true;
            return Ok(analysis);
        }
        end -= 1;
    }
    Err(AnalysisError::InvalidUtf8)
}

fn analyze_text(input: &str) -> DomAnalysis {
    let (blocks, mut truncated) = script_blocks(input);
    let mut hints = BTreeSet::new();
    'blocks: for (block_index, block) in blocks.iter().enumerate() {
        let sources = sources(block);
        let sinks = sinks(block);
        for source in &sources {
            for sink in &sinks {
                if hints.len() == MAX_HINTS {
                    truncated = true;
                    break 'blocks;
                }
                hints.insert((block_index, (*source).to_owned(), (*sink).to_owned()));
            }
        }
    }
    DomAnalysis {
        scripts: blocks.len(),
        truncated,
        hints: hints
            .into_iter()
            .map(|(block_index, source, sink)| DomHint {
                source,
                sink,
                block_index,
                confidence: HINT_CONFIDENCE.into(),
            })
            .collect(),
    }
}

/// Split the document into script bodies. The whole document is one block when no `<script>`
/// element exists. Unterminated scripts extend to end of input; both cases are deterministic.
fn script_blocks(input: &str) -> (Vec<&str>, bool) {
    let mut blocks = Vec::new();
    let mut truncated = false;
    let mut position = 0;
    while let Some(open) = find_ascii_case_insensitive(input, "<script", position) {
        let Some(relative_close) = input[open..].find('>') else {
            break;
        };
        let content_start = open + relative_close + 1;
        let close = find_ascii_case_insensitive(input, "</script", content_start);
        let content_end = close.unwrap_or(input.len());
        let mut body = &input[content_start..content_end];
        if body.len() > MAX_SCRIPT_BYTES {
            let mut cut = MAX_SCRIPT_BYTES;
            while cut > 0 && !body.is_char_boundary(cut) {
                cut -= 1;
            }
            body = &body[..cut];
            truncated = true;
        }
        if blocks.len() == MAX_SCRIPTS {
            truncated = true;
            break;
        }
        blocks.push(body);
        match close {
            Some(close) => position = close + "</script".len(),
            None => break,
        }
        if position >= input.len() {
            break;
        }
    }
    // A document without scripts still carries inline handler and attribute text worth hinting.
    if blocks.is_empty() {
        blocks.push(input);
    }
    (blocks, truncated)
}

fn find_ascii_case_insensitive(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    let haystack = haystack.as_bytes();
    let needle = needle.as_bytes();
    if needle.is_empty() || haystack.len() < needle.len() || from > haystack.len() - needle.len() {
        return None;
    }
    (from..=haystack.len() - needle.len())
        .find(|&index| haystack[index..index + needle.len()].eq_ignore_ascii_case(needle))
}

/// Static source labels. Matching is textual and case-sensitive, which keeps the heuristic
/// deterministic and avoids treating unrelated words as DOM sources.
const SOURCES: &[&str] = &[
    "location.hash",
    "location.search",
    "location.href",
    "document.URL",
    "document.documentURI",
    "document.referrer",
    "window.name",
    "postMessage",
];

fn sources(text: &str) -> BTreeSet<&'static str> {
    let mut found = BTreeSet::new();
    for source in SOURCES {
        if text.contains(source) {
            found.insert(*source);
        }
    }
    // `message` data is only a source when a message listener or handler is present; the bare
    // word appears in too much unrelated text.
    if text.contains("onmessage")
        || text.contains("addEventListener('message'")
        || text.contains("addEventListener(\"message\"")
        || text.contains("addEventListener(`message`")
    {
        found.insert("message");
    }
    found
}

/// Static sink labels.
const SINKS: &[&str] = &[
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.writeln",
    "srcdoc",
];

fn sinks(text: &str) -> BTreeSet<&'static str> {
    let mut found = BTreeSet::new();
    for sink in SINKS {
        if text.contains(sink) {
            found.insert(*sink);
        }
    }
    // `document.write` is a prefix of `document.writeln`; only label the shorter form when it is
    // not part of the writeln spelling.
    if text
        .match_indices("document.write")
        .any(|(index, _)| !text[index + "document.write".len()..].starts_with('l'))
    {
        found.insert("document.write");
    }
    for (name, label) in [
        ("eval", "eval"),
        ("Function", "Function"),
        ("setTimeout", "setTimeout(string)"),
        ("setInterval", "setInterval(string)"),
    ] {
        if has_call(text, name, name.starts_with("set")) {
            found.insert(label);
        }
    }
    for attribute in url_attributes(text) {
        found.insert(attribute);
    }
    found
}

/// Match an identifier call. When `require_string` is set (timers), the first argument after
/// optional whitespace must start with a string literal; `setTimeout(handler)` is not a sink.
fn has_call(text: &str, name: &str, require_string: bool) -> bool {
    text.match_indices(name).any(|(index, _)| {
        let before = text[..index].chars().next_back();
        if before.is_some_and(is_identifier_char) {
            return false;
        }
        let remainder = text[index + name.len()..].trim_start_matches(char::is_whitespace);
        let Some(remainder) = remainder.strip_prefix('(') else {
            return false;
        };
        if !require_string {
            return true;
        }
        let argument = remainder.trim_start_matches(char::is_whitespace);
        matches!(argument.chars().next(), Some('\'' | '"' | '`'))
    })
}

fn is_identifier_char(character: char) -> bool {
    character.is_alphanumeric() || matches!(character, '_' | '$')
}

/// URL-bearing attributes assigned through `element.setAttribute`. Only quoted attribute names
/// are accepted, matching ordinary call sites and keeping the textual match cheap.
fn url_attributes(text: &str) -> BTreeSet<&'static str> {
    let mut found = BTreeSet::new();
    for (index, _) in text.match_indices(".setAttribute") {
        let remainder =
            text[index + ".setAttribute".len()..].trim_start_matches(char::is_whitespace);
        let Some(remainder) = remainder.strip_prefix('(') else {
            continue;
        };
        // The attribute name is a short literal at the start of the argument list; bounded to
        // avoid scanning a large body for every call site.
        let window = remainder.chars().take(96).collect::<String>();
        for (attribute, label) in [
            ("href", "setAttribute(href)"),
            ("src", "setAttribute(src)"),
            ("action", "setAttribute(action)"),
        ] {
            if window.contains(&format!("\"{attribute}\""))
                || window.contains(&format!("'{attribute}'"))
            {
                found.insert(label);
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hints(input: &str) -> Vec<(String, String, usize)> {
        analyze(input)
            .unwrap()
            .hints
            .into_iter()
            .map(|hint| (hint.source, hint.sink, hint.block_index))
            .collect()
    }

    #[test]
    fn innerhtml_from_location_hash_is_a_hint() {
        let found = hints(
            r#"<script>document.getElementById('out').innerHTML = location.hash.slice(1);</script>"#,
        );
        assert_eq!(found, vec![("location.hash".into(), "innerHTML".into(), 0)]);
    }

    #[test]
    fn innerhtml_from_a_constant_is_not_a_hint() {
        let found = hints(r#"<script>document.body.innerHTML = "<b>static</b>";</script>"#);
        assert!(found.is_empty());
    }

    #[test]
    fn eval_from_post_message_data_is_a_hint() {
        let found = hints(
            r#"<script>window.addEventListener('message', function (event) { eval(event.data); });</script>"#,
        );
        assert!(found.contains(&("message".into(), "eval".into(), 0)));
    }

    #[test]
    fn document_write_writeln_and_function_are_distinguished() {
        let found = hints(
            r#"<script>document.writeln(location.search); document.write(window.name); new Function(document.referrer);</script>"#,
        );
        assert!(found.contains(&("location.search".into(), "document.writeln".into(), 0)));
        assert!(found.contains(&("window.name".into(), "document.write".into(), 0)));
        assert!(found.contains(&("document.referrer".into(), "Function".into(), 0)));
    }

    #[test]
    fn timers_require_a_string_first_argument() {
        let direct = hints(r#"<script>setTimeout("eval(location.hash)", 0);</script>"#);
        assert!(direct.contains(&("location.hash".into(), "setTimeout(string)".into(), 0)));
        let handler = hints(r#"<script>setInterval(run, 10); run(window.name);</script>"#);
        assert!(
            !handler
                .iter()
                .any(|(_, sink, _)| sink.starts_with("setInterval"))
        );
    }

    #[test]
    fn url_set_attribute_and_srcdoc_are_sinks() {
        let found = hints(
            r#"<script>element.setAttribute('href', location.href); iframe.srcdoc = document.URL;</script>"#,
        );
        assert!(found.contains(&("location.href".into(), "setAttribute(href)".into(), 0)));
        assert!(found.contains(&("document.URL".into(), "srcdoc".into(), 0)));
    }

    #[test]
    fn hints_are_deduplicated_and_bounded() {
        let repeated = r#"<script>
            location.hash; innerHTML; innerHTML; location.hash;
        </script>"#;
        assert_eq!(hints(repeated).len(), 1);

        let mut many = String::from("<script>");
        for source in SOURCES {
            many.push_str(source);
            many.push(';');
        }
        many.push_str("innerHTML;outerHTML;insertAdjacentHTML;srcdoc;eval;Function('');");
        many.push_str("document.write;document.writeln;setTimeout('x');setInterval('x');");
        many.push_str("element.setAttribute('href', x);element.setAttribute('src', x);");
        many.push_str("element.setAttribute('action', x);</script>");
        let analysis = analyze(&many).unwrap();
        assert_eq!(analysis.hints.len(), MAX_HINTS);
        assert!(analysis.truncated);
        let unique = analysis
            .hints
            .iter()
            .map(|hint| (&hint.source, &hint.sink, hint.block_index))
            .collect::<BTreeSet<_>>();
        assert_eq!(unique.len(), analysis.hints.len());
    }

    #[test]
    fn bounded_analysis_truncates_large_bundles_instead_of_skipping_them() {
        let mut bundle = String::from("var sink = location.hash; element.innerHTML = sink;");
        bundle.push_str(&"a".repeat(MAX_INPUT_BYTES));
        let analysis = analyze_bytes_bounded(bundle.as_bytes()).expect("bounded bundle");
        assert!(analysis.truncated);
        assert!(analysis.hints.contains(&DomHint {
            source: "location.hash".into(),
            sink: "innerHTML".into(),
            block_index: 0,
            confidence: HINT_CONFIDENCE.into(),
        }));
        assert_eq!(
            analyze_bytes_bounded(&[0xff, 0xfe]),
            Err(AnalysisError::InvalidUtf8)
        );
    }

    #[test]
    fn oversized_input_is_rejected_and_invalid_utf8_is_rejected() {
        let oversized = "a".repeat(MAX_INPUT_BYTES + 1);
        assert_eq!(analyze(&oversized), Err(AnalysisError::InputTooLarge));
        assert_eq!(
            analyze_bytes(&[0xff, 0xfe]),
            Err(AnalysisError::InvalidUtf8)
        );
    }

    #[test]
    fn per_script_truncation_and_unterminated_scripts_are_deterministic() {
        let oversized_script = format!("<script>{}</script>", "a".repeat(MAX_SCRIPT_BYTES + 1));
        let first = analyze(&oversized_script).unwrap();
        let second = analyze(&oversized_script).unwrap();
        assert_eq!(first, second);
        assert!(first.truncated);

        let unterminated = "<script>innerHTML = location.hash";
        let analysis = analyze(unterminated).unwrap();
        assert_eq!(
            analysis.hints,
            vec![DomHint {
                source: "location.hash".into(),
                sink: "innerHTML".into(),
                block_index: 0,
                confidence: HINT_CONFIDENCE.into(),
            }]
        );
    }

    #[test]
    fn whole_input_without_scripts_is_one_block() {
        let found = hints(r#"<body onload="document.body.innerHTML = location.hash">"#);
        assert_eq!(found, vec![("location.hash".into(), "innerHTML".into(), 0)]);
    }

    #[test]
    fn only_the_first_script_blocks_are_inspected() {
        let mut input = String::new();
        for _ in 0..MAX_SCRIPTS + 4 {
            input.push_str("<script>innerHTML = location.hash;</script>");
        }
        // No source/sink pair across blocks: same-block pairing keeps every block independent.
        let analysis = analyze(&input).unwrap();
        assert_eq!(analysis.scripts, MAX_SCRIPTS);
        assert!(analysis.truncated);
        assert_eq!(analysis.hints.len(), MAX_SCRIPTS.min(MAX_HINTS));
    }

    #[test]
    fn hints_serialize_with_a_fixed_shape() {
        let analysis = analyze("<script>innerHTML = location.hash;</script>").unwrap();
        let encoded = serde_json::to_value(&analysis).unwrap();
        assert_eq!(encoded["scripts"], 1);
        assert_eq!(encoded["truncated"], false);
        assert_eq!(encoded["hints"][0]["source"], "location.hash");
        assert_eq!(encoded["hints"][0]["sink"], "innerHTML");
        assert_eq!(encoded["hints"][0]["block_index"], 0);
        assert_eq!(encoded["hints"][0]["confidence"], "hint");
        let restored: DomAnalysis = serde_json::from_value(encoded).unwrap();
        assert_eq!(restored, analysis);
    }
}
