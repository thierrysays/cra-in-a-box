# Control map

Obligation → implementation → the test that proves it. Deleting a test deletes
the claim in the row above it.

`python -m pytest` re-establishes every row.

## Article 14 — reporting

| # | Behaviour | Refuses / records | Provision | Test |
|---|---|---|---|---|
| R1 | Early-warning clock | 24 hours from awareness | Art. 14(1)(a) | `test_the_two_early_clocks_run_from_awareness` |
| R2 | Notification clock | 72 hours from awareness | Art. 14(1)(b) | `test_the_two_early_clocks_run_from_awareness` |
| R3 | Vulnerability final clock | 14 days from the corrective measure becoming available | Art. 14(1)(c) | `test_vulnerability_final_clock_runs_from_the_corrective_measure` |
| R4 | Incident final clock | one **calendar** month from the 72-hour notification, per Reg. 1182/71 Art. 3(2)(c) — not thirty days | Art. 14(4)(c) | `test_incident_final_clock_runs_from_the_notification`, `test_H1`–`test_H4` |
| R5 | Awareness must be attributed | an unnamed or "unknown" source | Art. 14(1) | `test_awareness_must_be_attributed` |
| R6 | Awareness cannot be future-dated | a timestamp after now | — | `test_awareness_cannot_be_in_the_future` |
| R7 | **Awareness is immutable once filed** | backdating after a filing exists | — | `test_awareness_cannot_be_amended_once_anything_is_filed` |
| R8 | Correction before filing needs a reason | a silent amendment | — | `test_amending_awareness_needs_a_written_reason` |
| R9 | Stages are cumulative | filing a notification with no early warning | Art. 14(1) | `test_stages_are_cumulative` |
| R10 | Stages are single-use | overwriting a filed stage | — | `test_a_stage_cannot_be_filed_twice` |
| R11 | Final report cannot precede its clock | filing before a corrective measure exists | Art. 14(1)(c) | `test_final_report_refuses_to_file_before_its_clock_starts` |
| R12 | Early-warning content | any of the four mandatory fields empty | Art. 14(1)(a) | `test_early_warning_content_is_mandatory` |
| R13 | Incident-specific content | the malice question omitted on an incident | Art. 14(4)(a) | `test_incident_early_warning_needs_the_malice_question` |
| R14 | Whitespace is not content | `"title": "   "` | — | `test_blank_strings_do_not_satisfy_a_required_field` |
| R15 | Final-report content | availability date omitted on a vulnerability final | Art. 14(1)(c) | `test_vulnerability_final_requires_the_availability_date` |
| R16 | Lateness is recorded, not absorbed | a late filing counted as on time | — | `test_a_late_filing_is_accepted_and_stamped` |
| R17 | Breach visible before filing | a missed deadline showing as merely pending | — | `test_status_reports_a_breach_before_anything_is_filed` |
| R18 | Duty-officer view | a dashboard that buries the next thing to go wrong | — | `test_dashboard_sorts_imminent_by_time_remaining` |
| R19 | Recipients | filing to one authority instead of both | Art. 14(1) | `RECIPIENTS`, surfaced by `crab deadlines` |

## Annex I Part II — vulnerability handling

| # | Behaviour | Refuses / records | Provision | Test |
|---|---|---|---|---|
| V1 | SBOM in a machine-readable format | an SBOM with no components | Part II(1) | `test_empty_sbom_is_refused` |
| V2 | Reproducible SBOM | a document that differs between identical builds | — | `test_sbom_is_reproducible` |
| V3 | Content-derived serial | a serial that fails to change with content | — | `test_serial_number_changes_with_content` |
| V4 | Identity excludes the version | every upgrade reading as add + remove | — | `test_diff_reports_the_version_change` |
| V5 | Matchability score | an SBOM whose entries cannot be matched | Part II(1) purpose | `test_coverage_names_the_component_that_cannot_be_matched` |
| V6 | Depth is visible | an SBOM that silently stops at the Annex floor | Part II(1) | `test_coverage_flags_an_sbom_that_stops_at_the_annex_floor` |
| V7 | No silent matching without a PURL | a component matched on its name alone | — | `test_components_without_a_purl_are_not_silently_matched` |
| V8 | Dismissals need a justification | `not_affected` with free text | OpenVEX | `test_not_affected_requires_a_justification_from_the_closed_list` |
| V9 | Execute-path claims need evidence | an unsupported reachability claim | OpenVEX | `test_execute_path_claims_need_an_impact_statement` |
| V10 | Exposure needs an action | telling a user they are exposed and nothing else | Part II(2), Annex II | `test_affected_requires_an_action_statement` |
| V11 | Dismissals are owned | an unsigned dismissal | Part II(2) | `test_every_statement_needs_an_author` |
| V12 | Newest statement wins | two live contradictory statements | OpenVEX | `test_later_statements_supersede_earlier_ones` |
| V13 | Staleness audit | `under_investigation` for ninety days | Part II(2) "without delay" | `test_audit_finds_the_statement_that_rotted` |
| V14 | Investigation does not suppress | an open question counted as closed | — | `test_under_investigation_does_not_suppress` |
| V15 | Dismissal cannot remove a deadline | VEX suppressing a reportable finding | Art. 14 | `test_vex_reduces_the_work_queue_without_touching_the_deadline` |
| V16 | Unorderable versions are actionable | a version comparison silently excluding a match | — | `test_unorderable_version_counts_as_actionable_and_is_flagged` |
| V17 | Ordering is correct | `2.0` ≠ `2.0.0`, `1.0.0-rc1` ≥ `1.0.0` | — | `test_version_comparison` |

## Annex I Part II(8) — secure updates

| # | Behaviour | Refuses | Test |
|---|---|---|---|
| U1 | Signature required | an unsigned or foreign-signed manifest | `test_a_manifest_signed_by_an_unknown_key_is_refused` |
| U2 | Signature binds content | an edited manifest | `test_a_tampered_manifest_fails_the_signature` |
| U3 | **Anti-rollback** | a validly signed older build | `test_rollback_is_refused_even_though_the_signature_is_valid` |
| U4 | Re-flash permitted | blocking a legitimate recovery | `test_reflashing_the_same_security_version_is_allowed` |
| U5 | Product binding | a manifest for another product | `test_wrong_product_is_refused` |
| U6 | Artefact binding | an image that is not the image described | `test_artefact_mismatch_is_refused` |
| U7 | Unchecked is not passed | an artefact that was never verified | `test_an_unchecked_artefact_is_a_failure_not_a_skip` |
| U8 | SBOM bound to the update | an update whose contents are unknown until after an incident | `test_a_manifest_without_an_sbom_is_refused` |
| U9 | Reviewable by an operator | an update with no changelog | `test_an_update_without_a_changelog_cannot_be_built` |
| U10 | Rollback is its own event | a downgrade attack indistinguishable from a corrupt download | `RollbackAttempt` in `test_rollback_is_refused_…` |

## Article 13(8) / Article 31 — support and retention

| # | Behaviour | Refuses | Test |
|---|---|---|---|
| S1 | Five-year floor | a shorter period with no justification | `test_five_years_is_the_floor` |
| S2 | Shorter period allowed when justified | blocking a genuine consumable | `test_a_shorter_period_is_allowed_when_justified` |
| S3 | Leap years handled | a crash or a day-early expiry on 29 February | `test_exactly_five_calendar_years_is_accepted` |
| S4 | Retention computed | a ten-year duty nobody dated | `test_retention_is_ten_years_or_the_support_period` |
| S5 | Conformity route follows the class | self-assessing an important-class-II product | `test_conformity_route_follows_the_class` |
| S6 | Devices are attributable | a device whose product is unknown | `test_a_device_without_a_known_product_is_refused` |
| S7 | Device count behind the date | a support cliff with no exposure figure | `test_support_report_counts_devices_behind_the_date` |
| S8 | Intended purpose is substantive | a one-line purpose that cannot ground a risk assessment | `test_intended_purpose_must_be_substantive` |

## Annex VII — technical documentation

| # | Behaviour | Refuses | Test |
|---|---|---|---|
| T1 | Gaps are listed | a complete-looking file full of TBD | `test_pack_lists_its_gaps_rather_than_papering_over_them` |
| T2 | SBOM quality is a gap | an SBOM present but unmatchable | `test_a_present_but_unmatchable_sbom_is_still_a_gap` |
| T3 | Completeness is earned | claiming complete with evidence missing | `test_a_complete_pack_reports_complete` |
| T4 | Gaps come first | burying the holes below the headings | `test_markdown_puts_the_gaps_first` |

## Claims deliberately **not** made

| Not claimed | Why |
|---|---|
| Conformity assessment | The pack is a position at a date; assessment is a human and, above `default`, often a notified-body act |
| A live vulnerability feed | Offline by design — see ADR 0003 |
| Complete version-range semantics | `compare_versions` raises rather than guessing; findings become `needs_manual_review` |
| Hardware root of trust | Signing keys sit in the clear — ADR 0004 |
| CSAF advisory output | Out of scope for v0.1; the reporting payloads are structured for it |
| Real CVEs | Every advisory in the demonstration is fictional |
