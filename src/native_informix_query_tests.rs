// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

#[test]
fn redact_keeps_safe_metadata_columns() {
    assert_eq!(redact("hostname", "dbhost1"), "dbhost1");
    assert_eq!(
        redact("version", "IBM Informix 11.50"),
        "IBM Informix 11.50"
    );
}

#[test]
fn redact_masks_arbitrary_cells() {
    assert_eq!(redact("ssn", "123-45-6789"), REDACTED);
    assert_eq!(redact("email", "user@example.test"), REDACTED);
}

#[test]
fn validate_query_allows_empty_for_default() {
    assert!(validate_query("").is_ok());
}

#[test]
fn validate_query_rejects_insert() {
    assert!(validate_query("INSERT INTO t VALUES (1)").is_err());
}
