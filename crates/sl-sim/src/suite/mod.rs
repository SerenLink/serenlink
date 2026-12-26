//! What every server must do, as tests any server can run: `suite_on!(MyServer)` in a test file
//! makes one `#[test]` of each. The reference server, the gateway on `MemStore` and servers
//! outside this repository run the same ones.
pub mod a_day;
pub mod accept;
pub mod binding;
pub mod chaos;
pub mod common;
pub mod control;
pub mod delivery;
pub mod identity;
pub mod opening;
pub mod refserver;

/// Every test of the suite, by module, given to the macro `$then`.
#[doc(hidden)]
#[macro_export]
macro_rules! suite_list {
    ($then:ident $($args:tt)*) => {
        $crate::$then! { { $($args)* }
            a_day {
                a_day_is_stored_whole,
            }
            accept {
                a_frame_is_stored_acknowledged_and_its_credit_returned,
                a_malformed_frame_closes_and_leaves_no_trace,
                damage_in_transit_closes_without_an_ack,
                a_frame_without_credit_closes,
                a_frame_that_overtook_another_closes,
                a_jump_with_the_right_cursor_is_stored,
                a_resend_is_acknowledged_and_not_stored_twice,
                a_resend_grouped_differently_is_not_a_conflict,
                a_resend_ending_at_the_mark_with_another_chain_is_a_conflict,
                a_frame_across_the_mark_is_a_conflict,
                a_continuation_that_does_not_chain_is_a_conflict,
                a_frame_that_cannot_be_opened_is_kept_as_it_came_and_the_next_one_follows,
                each_outer_field_that_disagrees_with_the_header_is_quarantined,
                a_frame_of_another_device_or_epoch_is_quarantined,
                an_unknown_codec_is_quarantined,
                a_quarantined_frame_with_a_wrong_chain_brings_a_fresh_epoch_at_the_next,
                a_full_quarantine_costs_the_class_its_credit_and_nothing_else,
                a_small_frame_costs_the_least_and_a_large_one_its_length,
                what_small_frames_are_charged_is_what_a_release_gives_back,
                no_class_stalls_over_a_day_of_small_frames,
            }
            binding {
                an_auth_for_another_channel_is_refused,
            }
            chaos {
                nothing_is_lost_or_duplicated_under_random_faults,
                the_faults_actually_happen,
            }
            control {
                a_cleared_pin_offers_nothing_older_than_what_was_applied,
                a_rotation_offered_at_once_lands_in_one_session,
                a_reboot_forgets_a_deferral,
                the_offer_after_the_welcome_skips_what_runs,
                a_fleet_change_and_a_pin_reoffer_mid_session,
                a_boat_downloads_applies_and_reports,
                a_download_survives_a_cut_at_every_chunk_boundary,
                a_trust_store_arrives_and_its_new_key_signs_the_next_artifact,
                a_pinned_configuration_reaches_only_its_device,
                a_stale_fetch_gets_an_empty_chunk,
                a_fetch_before_active_closes,
                a_fetch_or_a_report_ends_the_resync_window,
                a_refusal_is_recorded_and_alerted,
                a_default_for_other_hardware_is_not_offered,
                a_default_configuration_reaches_every_boat_of_its_hardware,
                a_boat_refuses_what_is_for_other_hardware,
                a_reason_is_kept_as_the_device_sent_it,
                a_stale_refusal_during_a_download_is_kept_and_the_session_goes_on,
                a_big_download_leaves_the_durable_lane_alone,
                a_deferred_apply_reports_later,
            }
            delivery {
                everything_recorded_arrives_once,
                after_an_outage_the_track_uploads_before_everything_else,
                power_cuts_lose_only_what_was_not_yet_sealed,
                a_device_keeps_data_until_it_is_backed_up,
                a_server_restore_loses_nothing,
                on_hold_everything_waits_on_the_boat,
                a_frame_the_server_cannot_open_does_not_wedge_the_cursor,
                a_frame_damaged_on_its_way_is_not_acknowledged_and_comes_again,
                a_cloned_device_raises_an_alert_and_neither_copy_loses_data,
                marks_belong_to_the_epoch_they_were_made_in,
                the_marks_are_taken_for_every_class_or_for_none,
                a_full_buffer_gives_up_raw_capture_first_and_says_so,
                clones_whose_counters_match_but_whose_content_differs_both_arrive,
                a_hold_applied_while_connected_loses_nothing,
                a_loss_is_declared_before_the_upload_passes_it,
                the_upload_goes_on_once_a_loss_is_declared,
                a_loss_holds_no_class_past_the_end_of_a_session_or_a_restart,
                a_rotted_newest_record_after_upload_costs_nothing,
                a_boat_within_its_credit_is_never_closed_while_credit_is_on_the_wire,
            }
            identity {
                the_welcome_anchors_the_boat,
            }
            opening {
                an_unknown_device_is_challenged_and_refused_only_at_auth,
                a_revoked_device_is_named_only_after_its_signature_holds,
                other_hardware_than_the_certificates_is_alerted_and_refused,
                the_hardware_is_the_certificates_and_not_the_registrys,
                the_first_finding_of_an_auth_decides,
                a_malformed_hello_closes,
                a_device_with_no_version_in_common_can_still_update,
                a_version_below_the_oldest_still_served_can_only_update,
                an_update_only_session_is_served_a_failed_update_again,
                an_update_only_session_is_always_sent_an_offer,
                an_update_only_session_settles_no_epoch_and_takes_no_data,
                a_welcome_names_the_highest_shared_version_and_lists_the_servers,
                on_hold_nothing_is_uploaded_and_the_control_lane_works,
                an_unclaimed_device_has_the_control_lane_alone,
                active_and_stolen_devices_upload,
                a_message_from_a_later_protocol_is_skipped_once_a_session_is_open,
                a_report_from_a_later_protocol_is_skipped,
            }
            refserver {
                every_welcome_and_ack_carries_its_check,
                a_first_connection_gets_an_epoch_marks_and_credit,
                a_bad_signature_closes_the_session,
                an_unknown_device_is_challenged_and_refused_like_a_bad_signature,
                hold_grants_no_credit_and_takes_no_frame,
                changing_a_devices_state_ends_its_session,
                an_unclaimed_device_gets_no_credit_and_nothing_is_stored,
                the_same_sequence_with_different_content_is_a_conflict,
                a_cursor_below_the_mark_gets_a_fresh_epoch,
                an_epoch_the_server_does_not_hold_is_replaced,
                a_frame_that_does_not_continue_from_the_mark_ends_the_session,
                a_jump_is_taken_only_from_a_cursor_at_the_mark,
                a_direct_continuation_must_state_the_mark_too,
                a_frame_changed_on_the_way_ends_the_session_and_nothing_is_believed,
                a_frame_of_no_records_is_malformed,
                a_resend_is_acknowledged_whatever_cursor_it_states,
                a_quarantined_frame_moves_the_mark_the_next_one_continues_from,
                a_fresh_epoch_starts_every_cursor_from_nothing,
                backup_advances_the_second_mark_and_tells_active_sessions,
                a_restore_forgets_what_was_not_backed_up,
                a_new_session_evicts_the_old_one,
                the_welcome_carries_the_chain_of_the_last_commit,
                after_a_gap_the_chain_is_taken_from_the_device,
                a_resync_starts_a_fresh_epoch_in_the_same_session,
                a_resync_is_an_answer_to_the_welcome_and_nothing_else,
                a_hello_is_bounded_before_the_device_has_proved_anything,
                a_frame_larger_than_the_allowance_does_not_enlarge_it,
                small_frames_are_charged_the_least_a_frame_costs,
            }
        }
    };
}

/// One `#[test]` per test of the suite, on `$server`.
#[macro_export]
macro_rules! suite_on {
    ($server:ty) => {
        $crate::suite_list! { suite_tests $server }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! suite_tests {
    ({ $server:ty } $($module:ident { $($name:ident),* $(,)? })*) => {
        $crate::suite_tests! { @modules { $server } $($module { $($name),* })* }
    };
    (@modules $server:tt $($module:ident { $($name:ident),* })*) => {
        $(mod $module {
            #[allow(unused_imports)]
            use super::*;
            $crate::suite_tests! { @tests $server $module $($name)* }
        })*
    };
    (@tests { $server:ty } $module:ident $($name:ident)*) => {
        $(#[test] fn $name() { $crate::suite::$module::$name::<$server>(); })*
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! suite_names {
    ({} $($module:ident { $($name:ident),* $(,)? })*) => {
        &[$((stringify!($module), include_str!(concat!(stringify!($module), ".rs")),
             &[$(stringify!($name)),*])),*]
    };
}

#[cfg(test)]
mod tests {
    /// (module, its source, the names the list gives it)
    const LISTED: &[(&str, &str, &[&str])] = crate::suite_list!(suite_names);

    #[test]
    fn the_list_names_every_test_of_the_suite() {
        for (module, source, listed) in LISTED {
            let mut written: Vec<&str> = source
                .lines()
                .filter_map(|l| {
                    l.strip_prefix("pub fn ")?
                        .strip_suffix("<S: NewServer>() {")
                })
                .collect();
            let mut listed = listed.to_vec();
            written.sort_unstable();
            listed.sort_unstable();
            assert_eq!(written, listed, "{module}");
        }
    }
}
