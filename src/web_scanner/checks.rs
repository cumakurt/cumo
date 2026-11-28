// SPDX-License-Identifier: AGPL-3.0-only
//! Typed request insertion points derived from observed surfaces. No request is sent here.
use serde::{Deserialize, Serialize};

/// Where an observed name is inserted. Only placements with a concrete observed surface
/// are produced today; API contract placements remain declarations, not execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Placement {
    Query,
    Form,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Insertion {
    pub name: String,
    pub placement: Placement,
}

/// Names a GET probe can carry in its query string: observed query parameters, plus the
/// fields of a GET form, which browsers submit as query parameters. Password forms stay
/// excluded so login fields are never replayed with probe values.
pub fn get_query_names(surface: &super::Surface) -> impl Iterator<Item = &str> {
    let get_form = surface.source == "form" && !surface.password;
    surface
        .insertions
        .iter()
        .filter(move |row| {
            surface.method == "GET"
                && match row.placement {
                    Placement::Query => surface.source != "form" || get_form,
                    Placement::Form => get_form,
                }
        })
        .map(|row| row.name.as_str())
}

/// Build the bounded input-name list and its typed placements from one observed surface.
/// Both lists share the same 64-entry ceiling so a typed row can never name an input that
/// the retained, deduplicated surface does not contain.
pub fn inventory_for_coverage<I, S>(pairs: I, full_site: bool) -> (Vec<String>, Vec<Insertion>)
where
    I: IntoIterator<Item = (S, Placement)>,
    S: AsRef<str>,
{
    let pairs = pairs
        .into_iter()
        .map(|(name, placement)| (name.as_ref().to_string(), placement))
        .filter(|(name, _)| super::scope::valid_name(name))
        .collect::<Vec<_>>();
    let mut inputs = pairs
        .iter()
        .map(|(name, _)| name.clone())
        .collect::<Vec<_>>();
    inputs.sort();
    inputs.dedup();
    if !full_site {
        inputs.truncate(64);
    }
    let insertions = typed_for_coverage(
        pairs
            .iter()
            .filter(|(name, _)| inputs.contains(name))
            .map(|(name, placement)| (name.as_str(), *placement)),
        full_site,
    );
    (inputs, insertions)
}

/// Bound the typed rows derived from a retained surface: valid names only, sorted, unique.
#[cfg(test)]
pub fn typed<I, S>(pairs: I) -> Vec<Insertion>
where
    I: IntoIterator<Item = (S, Placement)>,
    S: AsRef<str>,
{
    typed_for_coverage(pairs, false)
}
fn typed_for_coverage<I, S>(pairs: I, full_site: bool) -> Vec<Insertion>
where
    I: IntoIterator<Item = (S, Placement)>,
    S: AsRef<str>,
{
    let mut rows = pairs
        .into_iter()
        .map(|(name, placement)| Insertion {
            name: name.as_ref().to_string(),
            placement,
        })
        .filter(|row| super::scope::valid_name(&row.name) && row.name.len() <= 64)
        .collect::<Vec<_>>();
    rows.sort();
    rows.dedup();
    if !full_site {
        rows.truncate(64);
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_insertions_are_valid_sorted_unique_and_bounded() {
        let rows = typed([
            ("b", Placement::Query),
            ("a", Placement::Form),
            ("a", Placement::Form),
            ("bad name", Placement::Query),
            ("", Placement::Query),
        ]);
        assert_eq!(
            rows,
            vec![
                Insertion {
                    name: "a".into(),
                    placement: Placement::Form
                },
                Insertion {
                    name: "b".into(),
                    placement: Placement::Query
                },
            ]
        );
        let many = (0..100)
            .map(|index| (format!("p{index}"), Placement::Query))
            .collect::<Vec<_>>();
        assert_eq!(typed(many).len(), 64);
    }

    #[test]
    fn get_forms_expose_their_fields_as_query_names_but_post_and_password_forms_do_not() {
        let surface = |source: &str, method: &str, password| super::super::Surface {
            path: "/find".into(),
            source: source.into(),
            method: method.into(),
            inputs: vec!["q".into(), "term".into()],
            insertions: typed([("q", Placement::Query), ("term", Placement::Form)]),
            password,
        };
        let names = |surface: super::super::Surface| {
            get_query_names(&surface)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(names(surface("form", "GET", false)), ["q", "term"]);
        assert_eq!(names(surface("link", "GET", false)), ["q"]);
        assert!(names(surface("form", "POST", false)).is_empty());
        assert!(names(surface("form", "GET", true)).is_empty());
    }

    #[test]
    fn insertion_serialization_round_trips_and_rejects_unknown_fields() {
        let rows = typed([("q", Placement::Query), ("f", Placement::Form)]);
        let encoded = serde_json::to_string(&rows).unwrap();
        assert_eq!(
            encoded,
            r#"[{"name":"f","placement":"form"},{"name":"q","placement":"query"}]"#
        );
        assert_eq!(
            serde_json::from_str::<Vec<Insertion>>(&encoded).unwrap(),
            rows
        );
        assert!(
            serde_json::from_str::<Insertion>(r#"{"name":"q","placement":"query","extra":1}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<Insertion>(r#"{"name":"q","placement":"header"}"#).is_err());
    }
}
