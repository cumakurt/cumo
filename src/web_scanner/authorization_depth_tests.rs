// SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic unit tests for the authorization-depth ledger. No network.
use super::*;

fn hash(label: &str) -> String {
    crate::operations::hash(label.as_bytes())
}

fn complete_observation(marker_present: bool) -> Observation {
    Observation {
        status: 200,
        body_hash: Some(hash("body")),
        length: 4,
        complete: true,
        login_form: false,
        marker_present,
    }
}

fn complete_observation_with_hash(body: &str, marker_present: bool) -> Observation {
    Observation {
        status: 200,
        body_hash: Some(hash(body)),
        length: body.len(),
        complete: true,
        login_form: false,
        marker_present,
    }
}

fn login_observation() -> Observation {
    Observation {
        status: 200,
        body_hash: Some(hash("login")),
        length: 32,
        complete: true,
        login_form: true,
        marker_present: false,
    }
}

fn incomplete_observation() -> Observation {
    Observation {
        status: 200,
        body_hash: None,
        length: 0,
        complete: false,
        login_form: false,
        marker_present: false,
    }
}

fn roles<'a>(names: &[&'a str]) -> BTreeSet<&'a str> {
    names.iter().copied().collect()
}

fn get_permit(path: &str) -> BflaMethod {
    BflaMethod::Post {
        permit: Permit {
            path: path.into(),
            encoding: Encoding::Form,
            fields: Some(
                [("action".to_string(), Some("confirm".to_string()))]
                    .into_iter()
                    .collect(),
            ),
            body: None,
        },
    }
}

fn form_permit(path: &str, field: &str, value: &str) -> Permit {
    Permit {
        path: path.into(),
        encoding: Encoding::Form,
        fields: Some(
            [(field.to_string(), Some(value.to_string()))]
                .into_iter()
                .collect(),
        ),
        body: None,
    }
}

fn json_permit(path: &str, field: &str, value: &str) -> Permit {
    Permit {
        path: path.into(),
        encoding: Encoding::Json,
        fields: None,
        body: Some(
            [(field.to_string(), value.to_string())]
                .into_iter()
                .collect(),
        ),
    }
}

fn restore_program() -> RestoreProgram {
    RestoreProgram {
        start: "/app/reset".into(),
        steps: vec![RestoreStep::Navigate {
            path: "/app/reset".into(),
        }],
    }
}

fn bfla_expectation() -> BflaExpectation {
    BflaExpectation {
        path: "/app/admin/export".into(),
        allowed_roles: vec!["admin".into()],
        denied_role: "user".into(),
        method: BflaMethod::Get,
        markers: [
            ("admin".to_string(), "marker-admin-ok".to_string()),
            ("user".to_string(), "marker-user-ok".to_string()),
        ]
        .into_iter()
        .collect(),
    }
}

fn mass_expectation() -> MassAssignmentExpectation {
    MassAssignmentExpectation {
        id: "mass-role".into(),
        field: "role".into(),
        fixture: form_permit("/app/profile", "role", "marker-role-elevated"),
        pre_state: "member".into(),
        post_marker: "marker-role-elevated".into(),
        readback_path: "/app/profile".into(),
        restore: restore_program(),
    }
}

fn workflow_expectation() -> WorkflowOrderExpectation {
    WorkflowOrderExpectation {
        id: "checkout".into(),
        steps: vec![
            WorkflowStep {
                path: "/app/step1".into(),
                method: BflaMethod::Get,
                success_marker: "marker-step-1".into(),
                replay: Replay::Undeclared,
                restore: None,
            },
            WorkflowStep {
                path: "/app/step2".into(),
                method: BflaMethod::Post {
                    permit: form_permit("/app/step2", "go", "yes"),
                },
                success_marker: "marker-step-2".into(),
                replay: Replay::Idempotent,
                restore: Some(Restore::RevertWith(restore_program())),
            },
            WorkflowStep {
                path: "/app/step3".into(),
                method: BflaMethod::Get,
                success_marker: "marker-step-3".into(),
                replay: Replay::Undeclared,
                restore: None,
            },
        ],
    }
}

fn bfla_row(
    declaration: RoleDeclaration,
    observation: &Observation,
    allowed_proven: bool,
) -> BflaRow {
    BflaRow::assess(
        "/app/admin/export",
        if declaration == RoleDeclaration::Denied {
            "user"
        } else {
            "admin"
        },
        declaration,
        Method::Get,
        observation,
        Some(&hash("anon")),
        Some(&hash("login")),
        allowed_proven,
        true,
    )
}

// -------------------------------------------------------------------------
// Declaration validation
// -------------------------------------------------------------------------

#[test]
fn bfla_requires_markers_for_every_role() {
    let mut expectation = bfla_expectation();
    expectation.markers.remove("user");
    assert!(expectation.validate(&roles(&["admin", "user"])).is_err());
}

#[test]
fn bfla_rejects_duplicate_markers() {
    let mut expectation = bfla_expectation();
    expectation
        .markers
        .insert("user".into(), "marker-admin-ok".into());
    assert!(expectation.validate(&roles(&["admin", "user"])).is_err());
}

#[test]
fn bfla_rejects_query_path_and_unknown_role() {
    let mut expectation = bfla_expectation();
    expectation.path = "/app/admin/export?x=1".into();
    assert!(expectation.validate(&roles(&["admin", "user"])).is_err());
    let expectation = bfla_expectation();
    assert!(expectation.validate(&roles(&["admin"])).is_err());
}

#[test]
fn bfla_rejects_denied_role_in_allowed_list() {
    let mut expectation = bfla_expectation();
    expectation.allowed_roles.push("user".into());
    assert!(expectation.validate(&roles(&["admin", "user"])).is_err());
}

#[test]
fn bfla_rejects_oversize_marker_and_unknown_fields() {
    let mut expectation = bfla_expectation();
    expectation
        .markers
        .insert("user".into(), "x".repeat(MAX_MARKER_LEN + 1));
    assert!(expectation.validate(&roles(&["admin", "user"])).is_err());
    let value = serde_json::to_value(bfla_expectation()).unwrap();
    let mut object = value.as_object().unwrap().clone();
    object.insert("extra".into(), serde_json::json!(1));
    assert!(serde_json::from_value::<BflaExpectation>(serde_json::Value::Object(object)).is_err());
}

#[test]
fn bfla_post_requires_valid_permit() {
    let mut expectation = bfla_expectation();
    expectation.method = BflaMethod::Post {
        permit: Permit {
            path: "/app/admin/export".into(),
            encoding: Encoding::Form,
            fields: None,
            body: None,
        },
    };
    assert!(expectation.validate(&roles(&["admin", "user"])).is_err());
    expectation.method = get_permit("/app/admin/export");
    assert!(expectation.validate(&roles(&["admin", "user"])).is_ok());
}

#[test]
fn mass_requires_fixture_assignment_and_restore() {
    let mut expectation = mass_expectation();
    expectation.fixture = form_permit("/app/profile", "role", "member");
    assert!(expectation.validate().is_err());
    expectation = mass_expectation();
    expectation.restore.steps.clear();
    assert!(expectation.validate().is_err());
    expectation = mass_expectation();
    assert!(expectation.validate().is_ok());
}

#[test]
fn mass_rejects_oversize_and_unknown_fields() {
    let mut expectation = mass_expectation();
    expectation.post_marker = "x".repeat(MAX_MARKER_LEN + 1);
    assert!(expectation.validate().is_err());
    let value = serde_json::to_value(mass_expectation()).unwrap();
    let mut object = value.as_object().unwrap().clone();
    object.insert("retry".into(), serde_json::json!(true));
    assert!(
        serde_json::from_value::<MassAssignmentExpectation>(serde_json::Value::Object(object))
            .is_err()
    );
}

#[test]
fn mass_json_fixture_is_accepted() {
    let mut expectation = mass_expectation();
    expectation.fixture = json_permit("/app/profile", "role", "marker-role-elevated");
    assert!(expectation.validate().is_ok());
}

#[test]
fn permit_requires_exactly_one_body_shape() {
    let both = Permit {
        path: "/app/x".into(),
        encoding: Encoding::Json,
        fields: Some(
            [("a".to_string(), Some("1".to_string()))]
                .into_iter()
                .collect(),
        ),
        body: Some([("b".to_string(), "2".to_string())].into_iter().collect()),
    };
    assert!(both.validate().is_err());
    let neither = Permit {
        path: "/app/x".into(),
        encoding: Encoding::Form,
        fields: None,
        body: None,
    };
    assert!(neither.validate().is_err());
}

#[test]
fn workflow_rejects_restore_on_non_mutation() {
    let mut expectation = workflow_expectation();
    expectation.steps[0].restore = Some(Restore::ReplaySafe);
    assert!(expectation.validate().is_err());
}

#[test]
fn workflow_requires_replay_and_restore_on_mutation() {
    let mut expectation = workflow_expectation();
    expectation.steps[1].replay = Replay::Undeclared;
    assert!(expectation.validate().is_err());
    expectation = workflow_expectation();
    expectation.steps[1].restore = None;
    assert!(expectation.validate().is_err());
}

#[test]
fn workflow_rejects_duplicate_markers_oversize_and_unknown_fields() {
    let mut expectation = workflow_expectation();
    expectation.steps[2].success_marker = "marker-step-1".into();
    assert!(expectation.validate().is_err());
    expectation = workflow_expectation();
    expectation.steps[0].success_marker = "x".repeat(MAX_MARKER_LEN + 1);
    assert!(expectation.validate().is_err());
    let value = serde_json::to_value(workflow_expectation()).unwrap();
    let mut object = value.as_object().unwrap().clone();
    object.insert("retries".into(), serde_json::json!(3));
    assert!(
        serde_json::from_value::<WorkflowOrderExpectation>(serde_json::Value::Object(object))
            .is_err()
    );
}

#[test]
fn workflow_bounds_step_count() {
    let mut expectation = workflow_expectation();
    while expectation.steps.len() < MAX_WORKFLOW_STEPS {
        let index = expectation.steps.len();
        expectation.steps.push(WorkflowStep {
            path: format!("/app/step{index}"),
            method: BflaMethod::Get,
            success_marker: format!("marker-step-extra-{index}"),
            replay: Replay::Undeclared,
            restore: None,
        });
    }
    assert!(expectation.validate().is_ok());
    expectation.steps.push(WorkflowStep {
        path: "/app/step-overflow".into(),
        method: BflaMethod::Get,
        success_marker: "marker-step-overflow".into(),
        replay: Replay::Undeclared,
        restore: None,
    });
    assert!(expectation.validate().is_err());
}

#[test]
fn restore_program_bounds_steps() {
    let mut program = restore_program();
    program.steps = vec![
        RestoreStep::Navigate {
            path: "/app/a".into(),
        },
        RestoreStep::Navigate {
            path: "/app/b".into(),
        },
        RestoreStep::Navigate {
            path: "/app/c".into(),
        },
        RestoreStep::Navigate {
            path: "/app/d".into(),
        },
        RestoreStep::Navigate {
            path: "/app/e".into(),
        },
    ];
    assert!(program.validate().is_err());
}

// -------------------------------------------------------------------------
// BFLA confirmation conditions
// -------------------------------------------------------------------------

#[test]
fn bfla_denied_role_with_own_marker_and_allowed_proof_confirms() {
    let row = bfla_row(
        RoleDeclaration::Denied,
        &complete_observation_with_hash("export-for-user", true),
        true,
    );
    assert_eq!(row.outcome, Outcome::UnexpectedlyAllowed);
    assert_eq!(row.confidence, Confidence::Confirmed);
}

#[test]
fn bfla_missing_allowed_role_proof_never_confirms() {
    let row = bfla_row(
        RoleDeclaration::Denied,
        &complete_observation_with_hash("export-for-user", true),
        false,
    );
    assert_eq!(row.outcome, Outcome::Unassessed);
    assert_eq!(row.confidence, Confidence::Unassessed);
}

#[test]
fn bfla_identical_login_or_error_baseline_never_confirms() {
    let mut observation = complete_observation_with_hash("login", true);
    // Body hash equals the login baseline hash stored on the row.
    observation.body_hash = Some(hash("login"));
    let row = bfla_row(RoleDeclaration::Denied, &observation, true);
    assert_eq!(row.outcome, Outcome::Inconclusive);
    assert_eq!(row.confidence, Confidence::Inconclusive);

    let mut observation = complete_observation_with_hash("login", true);
    observation.body_hash = Some(hash("anon"));
    let row = bfla_row(RoleDeclaration::Denied, &observation, true);
    assert_eq!(row.outcome, Outcome::Inconclusive);
    assert_eq!(row.confidence, Confidence::Inconclusive);
}

#[test]
fn bfla_missing_marker_stays_unassessed() {
    let row = bfla_row(
        RoleDeclaration::Denied,
        &complete_observation_with_hash("export-for-user", false),
        true,
    );
    assert_eq!(row.outcome, Outcome::Unassessed);
    assert_eq!(row.confidence, Confidence::Unassessed);
}

#[test]
fn bfla_denied_login_form_is_denied_observed() {
    let row = bfla_row(RoleDeclaration::Denied, &login_observation(), true);
    assert_eq!(row.outcome, Outcome::DeniedObserved);
    assert_eq!(row.confidence, Confidence::Unconfirmed);
}

#[test]
fn bfla_allowed_role_marker_proves_endpoint_without_violation() {
    let row = bfla_row(
        RoleDeclaration::Allowed,
        &complete_observation_with_hash("export-for-admin", true),
        true,
    );
    assert_eq!(row.outcome, Outcome::AllowedObserved);
    assert_eq!(row.confidence, Confidence::Unconfirmed);
}

#[test]
fn bfla_incomplete_observation_is_unassessed() {
    let row = bfla_row(RoleDeclaration::Denied, &incomplete_observation(), true);
    assert_eq!(row.outcome, Outcome::Unassessed);
    assert_eq!(row.confidence, Confidence::Unassessed);
}

// -------------------------------------------------------------------------
// Mass-assignment confirmation conditions
// -------------------------------------------------------------------------

#[test]
fn mass_marker_and_successful_restoration_confirms() {
    let row = MassAssignmentRow::assess(
        "mass-role",
        "/app/profile",
        "role",
        &complete_observation(true),
        &complete_observation_with_hash("profile-updated", true),
        true,
        true,
    );
    assert_eq!(row.outcome, Outcome::MassAssignmentObserved);
    assert_eq!(row.confidence, Confidence::Confirmed);
}

#[test]
fn mass_failed_restoration_is_never_confirmed() {
    let row = MassAssignmentRow::assess(
        "mass-role",
        "/app/profile",
        "role",
        &complete_observation(true),
        &complete_observation_with_hash("profile-updated", true),
        false,
        true,
    );
    assert_eq!(row.outcome, Outcome::RestorationRequired);
    assert_eq!(row.confidence, Confidence::Unconfirmed);
    assert_ne!(row.confidence, Confidence::Confirmed);
}

#[test]
fn mass_missing_post_marker_stays_unassessed() {
    let row = MassAssignmentRow::assess(
        "mass-role",
        "/app/profile",
        "role",
        &complete_observation(true),
        &complete_observation_with_hash("profile-updated", false),
        true,
        true,
    );
    assert_eq!(row.outcome, Outcome::Unassessed);
    assert_eq!(row.confidence, Confidence::Unassessed);
}

#[test]
fn mass_credential_field_name_is_masked() {
    let row = MassAssignmentRow::assess(
        "mass-token",
        "/app/profile",
        "api_token",
        &complete_observation(true),
        &complete_observation_with_hash("profile-updated", true),
        true,
        true,
    );
    assert_eq!(row.field, MASKED_FIELD_NAME);
    let row = MassAssignmentRow::assess(
        "mass-role",
        "/app/profile",
        "role",
        &complete_observation(true),
        &complete_observation_with_hash("profile-updated", true),
        true,
        true,
    );
    assert!(row.field.starts_with(HASHED_FIELD_NAME_PREFIX));
    assert_ne!(row.field, "role");
}

#[test]
fn mass_mutation_failure_is_inconclusive() {
    let mutation = Observation {
        status: 403,
        ..complete_observation(false)
    };
    let row = MassAssignmentRow::assess(
        "mass-role",
        "/app/profile",
        "role",
        &mutation,
        &complete_observation_with_hash("profile-updated", true),
        true,
        true,
    );
    assert_eq!(row.outcome, Outcome::Inconclusive);
    assert_eq!(row.confidence, Confidence::Inconclusive);
}

// -------------------------------------------------------------------------
// Workflow-order confirmation conditions
// -------------------------------------------------------------------------

fn workflow_observations(markers: &[bool]) -> Vec<Observation> {
    markers
        .iter()
        .map(|present| complete_observation_with_hash("step", *present))
        .collect()
}

#[test]
fn workflow_out_of_order_unreachable_state_confirms() {
    // In-order: every step succeeds. Out-of-order (2,0,1): step 3 marker present while
    // step 1 marker is absent — a state in-order cannot reach.
    let row = WorkflowRow::assess(
        "checkout",
        &workflow_observations(&[true, true, true]),
        &workflow_observations(&[false, false, true]),
        &[2, 0, 1],
        true,
    );
    assert_eq!(row.outcome, Outcome::UnexpectedOrder);
    assert_eq!(row.confidence, Confidence::Confirmed);
}

#[test]
fn workflow_in_order_equivalent_run_is_inconclusive() {
    let row = WorkflowRow::assess(
        "checkout",
        &workflow_observations(&[true, true, true]),
        &workflow_observations(&[true, true, true]),
        &[0, 1, 2],
        true,
    );
    assert_eq!(row.outcome, Outcome::Inconclusive);
    assert_eq!(row.confidence, Confidence::Inconclusive);

    // A non-identity permutation that merely repeats the in-order result is still
    // inconclusive: no unreachable marker state.
    let row = WorkflowRow::assess(
        "checkout",
        &workflow_observations(&[true, true, true]),
        &workflow_observations(&[true, true, true]),
        &[1, 0, 2],
        true,
    );
    assert_eq!(row.outcome, Outcome::Inconclusive);
    assert_eq!(row.confidence, Confidence::Inconclusive);
}

#[test]
fn workflow_failed_restoration_is_never_confirmed() {
    let row = WorkflowRow::assess(
        "checkout",
        &workflow_observations(&[true, true, true]),
        &workflow_observations(&[false, false, true]),
        &[2, 0, 1],
        false,
    );
    assert_eq!(row.outcome, Outcome::RestorationRequired);
    assert_eq!(row.confidence, Confidence::Unconfirmed);
}

#[test]
fn workflow_incomplete_or_partial_in_order_stays_unassessed() {
    let row = WorkflowRow::assess(
        "checkout",
        &workflow_observations(&[true, false, true]),
        &workflow_observations(&[false, false, true]),
        &[2, 0, 1],
        true,
    );
    assert_eq!(row.outcome, Outcome::Unassessed);
    assert_eq!(row.confidence, Confidence::Unassessed);
}

#[test]
fn workflow_out_of_order_subset_without_unreachable_pattern_is_inconclusive() {
    // Later markers all absent: no unreachable-by-in-order state.
    let row = WorkflowRow::assess(
        "checkout",
        &workflow_observations(&[true, true, true]),
        &workflow_observations(&[true, false, false]),
        &[1, 2, 0],
        true,
    );
    assert_eq!(row.outcome, Outcome::Inconclusive);
    assert_eq!(row.confidence, Confidence::Inconclusive);
}

// -------------------------------------------------------------------------
// Strict validate(): recomputation and forged-row rejection
// -------------------------------------------------------------------------

fn bfla_ledger(rows: Vec<BflaRow>) -> Bfla {
    let evaluated = rows.iter().filter(|row| row.observation.complete).count();
    let violations = rows
        .iter()
        .filter(|row| row.confidence == Confidence::Confirmed)
        .count();
    Bfla {
        candidates: rows.len(),
        evaluated,
        omitted: 0,
        violations,
        rows,
    }
}

fn mass_ledger(rows: Vec<MassAssignmentRow>) -> MassAssignment {
    let evaluated = rows
        .iter()
        .filter(|row| row.mutation.complete && row.readback.complete)
        .count();
    let violations = rows
        .iter()
        .filter(|row| row.confidence == Confidence::Confirmed)
        .count();
    MassAssignment {
        candidates: rows.len(),
        evaluated,
        omitted: 0,
        violations,
        rows,
    }
}

fn workflow_ledger(rows: Vec<WorkflowRow>) -> WorkflowOrder {
    let evaluated = rows
        .iter()
        .filter(|row| {
            row.in_order
                .iter()
                .chain(&row.out_of_order)
                .all(|o| o.complete)
        })
        .count();
    let violations = rows
        .iter()
        .filter(|row| row.confidence == Confidence::Confirmed)
        .count();
    WorkflowOrder {
        candidates: rows.len(),
        evaluated,
        omitted: 0,
        violations,
        rows,
    }
}

#[test]
fn forged_bfla_confirmed_row_is_rejected() {
    let row = bfla_row(
        RoleDeclaration::Denied,
        &complete_observation_with_hash("export-for-user", true),
        true,
    );
    assert!(bfla_ledger(vec![row.clone()]).validate(|_| true).is_ok());

    // A row whose observations cannot prove the violation must not claim Confirmed.
    let mut forged = bfla_row(
        RoleDeclaration::Denied,
        &complete_observation_with_hash("export-for-user", false),
        true,
    );
    forged.outcome = Outcome::UnexpectedlyAllowed;
    forged.confidence = Confidence::Confirmed;
    forged.evidence_hash = bfla_evidence(
        &forged.path,
        &forged.role,
        forged.declaration,
        forged.method,
        &forged.observation,
        forged.anonymous_baseline_hash.as_deref(),
        forged.login_baseline_hash.as_deref(),
        forged.allowed_proven,
        forged.marker_declared,
        Assessment {
            outcome: Outcome::UnexpectedlyAllowed,
            confidence: Confidence::Confirmed,
        },
    );
    // Recompute from observations yields Unassessed, so the forged confirmed pair fails.
    assert!(bfla_ledger(vec![forged]).validate(|_| true).is_err());

    // A confirmed row without allowed-role proof is rejected even if recomputed.
    let mut forged = row.clone();
    forged.allowed_proven = false;
    forged.outcome = Outcome::UnexpectedlyAllowed;
    forged.confidence = Confidence::Confirmed;
    forged.evidence_hash = bfla_evidence(
        &forged.path,
        &forged.role,
        forged.declaration,
        forged.method,
        &forged.observation,
        forged.anonymous_baseline_hash.as_deref(),
        forged.login_baseline_hash.as_deref(),
        forged.allowed_proven,
        forged.marker_declared,
        Assessment {
            outcome: Outcome::UnexpectedlyAllowed,
            confidence: Confidence::Confirmed,
        },
    );
    // Recompute from observations yields Unassessed, so the forged confirmed pair fails.
    assert!(bfla_ledger(vec![forged]).validate(|_| true).is_err());
}

#[test]
fn forged_mass_confirmed_row_without_restoration_is_rejected() {
    let row = MassAssignmentRow::assess(
        "mass-role",
        "/app/profile",
        "role",
        &complete_observation(true),
        &complete_observation_with_hash("profile-updated", true),
        true,
        true,
    );
    assert!(mass_ledger(vec![row.clone()]).validate(|_| true).is_ok());

    let mut forged = row.clone();
    forged.restored = false;
    forged.outcome = Outcome::MassAssignmentObserved;
    forged.confidence = Confidence::Confirmed;
    forged.evidence_hash = mass_evidence(
        &forged.id,
        &forged.path,
        &forged.field,
        &forged.mutation,
        &forged.readback,
        forged.restored,
        forged.post_marker_declared,
        Assessment {
            outcome: Outcome::MassAssignmentObserved,
            confidence: Confidence::Confirmed,
        },
    );
    assert!(mass_ledger(vec![forged]).validate(|_| true).is_err());
}

#[test]
fn forged_workflow_confirmed_row_is_rejected() {
    let row = WorkflowRow::assess(
        "checkout",
        &workflow_observations(&[true, true, true]),
        &workflow_observations(&[false, false, true]),
        &[2, 0, 1],
        true,
    );
    assert!(workflow_ledger(vec![row.clone()]).validate().is_ok());

    let mut forged = row.clone();
    forged.outcome = Outcome::UnexpectedOrder;
    forged.confidence = Confidence::Confirmed;
    forged.restored = false;
    forged.evidence_hash = workflow_evidence(
        &forged.id,
        &forged.in_order,
        &forged.out_of_order,
        &forged.executed_order,
        forged.restored,
        Assessment {
            outcome: Outcome::UnexpectedOrder,
            confidence: Confidence::Confirmed,
        },
    );
    assert!(workflow_ledger(vec![forged]).validate().is_err());

    // Same observations but outcome claimed as Confirmed with an in-order-equivalent run.
    let equivalent = WorkflowRow::assess(
        "checkout",
        &workflow_observations(&[true, true, true]),
        &workflow_observations(&[true, true, true]),
        &[1, 0, 2],
        true,
    );
    assert_eq!(equivalent.confidence, Confidence::Inconclusive);
    let mut forged = equivalent.clone();
    forged.outcome = Outcome::UnexpectedOrder;
    forged.confidence = Confidence::Confirmed;
    assert!(workflow_ledger(vec![forged]).validate().is_err());
}

#[test]
fn forged_evidence_hash_is_rejected() {
    let mut row = bfla_row(
        RoleDeclaration::Denied,
        &complete_observation_with_hash("export-for-user", true),
        true,
    );
    row.evidence_hash = "not-a-digest".into();
    assert!(bfla_ledger(vec![row]).validate(|_| true).is_err());

    let mut row = mass_ledger(vec![MassAssignmentRow::assess(
        "mass-role",
        "/app/profile",
        "role",
        &complete_observation(true),
        &complete_observation_with_hash("profile-updated", true),
        true,
        true,
    )])
    .rows
    .remove(0);
    row.evidence_hash = "short".into();
    assert!(mass_ledger(vec![row]).validate(|_| true).is_err());
}

#[test]
fn ledger_counters_must_match_rows() {
    let mut ledger = bfla_ledger(vec![bfla_row(
        RoleDeclaration::Denied,
        &complete_observation_with_hash("export-for-user", true),
        true,
    )]);
    ledger.violations = 0;
    assert!(ledger.validate(|_| true).is_err());
}

#[test]
fn bounded_row_counts_are_enforced() {
    let mut ledger = bfla_ledger(Vec::new());
    ledger.rows = Vec::new();
    ledger.candidates = MAX_BFLA_ROWS * 4;
    ledger.evaluated = 0;
    ledger.violations = 0;
    ledger.omitted = ledger.candidates;
    assert!(ledger.validate(|_| true).is_err());

    let mut rows = Vec::new();
    for index in 0..=MAX_MASS_ROWS {
        rows.push(MassAssignmentRow::assess(
            &format!("mass-{index}"),
            "/app/profile",
            "role",
            &complete_observation(true),
            &complete_observation_with_hash("profile-updated", true),
            true,
            true,
        ));
    }
    assert!(mass_ledger(rows).validate(|_| true).is_err());
}

#[test]
fn rows_are_recomputable_from_observations() {
    let observation = complete_observation_with_hash("export-for-user", true);
    let row = bfla_row(RoleDeclaration::Denied, &observation, true);
    let expected = evaluate_bfla(
        RoleDeclaration::Denied,
        &observation,
        Some(&hash("anon")),
        Some(&hash("login")),
        true,
        true,
    );
    assert_eq!(row.outcome, expected.outcome);
    assert_eq!(row.confidence, expected.confidence);
    assert_eq!(
        row.evidence_hash,
        bfla_evidence(
            &row.path,
            &row.role,
            row.declaration,
            row.method,
            &observation,
            Some(&hash("anon")),
            Some(&hash("login")),
            true,
            true,
            expected,
        )
    );
}

#[test]
fn config_validation_bounds() {
    assert!(
        validate_bfla_config(true, 2, &[bfla_expectation()], &roles(&["admin", "user"])).is_ok()
    );
    assert!(validate_bfla_config(true, 0, &[], &roles(&["admin", "user"])).is_err());
    assert!(validate_bfla_config(true, 9, &[], &roles(&["admin", "user"])).is_err());
    assert!(validate_mass_config(true, 2, &[mass_expectation()]).is_ok());
    assert!(validate_mass_config(true, 5, &[]).is_err());
    assert!(validate_workflow_config(true, 2, &[workflow_expectation()]).is_ok());
    assert!(validate_workflow_config(true, 5, &[]).is_err());
}

#[test]
fn config_rejects_duplicate_ids_and_markers() {
    let mut second = mass_expectation();
    second.id = "mass-role".into();
    assert!(validate_mass_config(true, 2, &[mass_expectation(), second]).is_err());

    let mut second = mass_expectation();
    second.id = "mass-other".into();
    assert!(validate_mass_config(true, 2, &[mass_expectation(), second]).is_err());

    let mut second = bfla_expectation();
    second.path = "/app/admin/other".into();
    second
        .markers
        .insert("admin".into(), "marker-admin-ok".into());
    second
        .markers
        .insert("user".into(), "marker-user-alt".into());
    assert!(
        validate_bfla_config(
            true,
            2,
            &[bfla_expectation(), second],
            &roles(&["admin", "user"])
        )
        .is_err()
    );
}

#[test]
fn no_serialized_markers_or_bodies_on_rows() {
    let row = bfla_row(
        RoleDeclaration::Denied,
        &complete_observation_with_hash("export-for-user", true),
        true,
    );
    let value = serde_json::to_value(&row).unwrap();
    let text = serde_json::to_string(&value).unwrap();
    assert!(!text.contains("marker-user-ok"));
    assert!(!text.contains("export-for-user"));
    assert!(!text.contains("TOKEN"));

    let row = MassAssignmentRow::assess(
        "mass-role",
        "/app/profile",
        "role",
        &complete_observation(true),
        &complete_observation_with_hash("profile-updated", true),
        true,
        true,
    );
    let text = serde_json::to_string(&row).unwrap();
    assert!(!text.contains("marker-role-elevated"));
    assert!(!text.contains("profile-updated"));
}
