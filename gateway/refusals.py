CODES = (
    "access_denied", "denied", "no_rule", "approval_required", "approval_declined",
    "invalid_argument", "unknown_tool", "invalid_path", "not_found", "not_a_file", "already_exists", "rejected_folder",
    "hidden", "name_collision", "case_only_rename", "unsyncable_name",
    "not_utf8", "invalid_base64", "too_large", "read_limit", "section_boundary",
    "stale_revision", "entry_id_in_use", "delete_unconfirmed", "restore_unavailable", "archive_full",
    "sync_conflict", "sync_changed", "sync_pending", "sync_refused", "sync_unavailable", "sync_needs_owner",
    "internal_error",
)


def refuse(code, message, kind=ValueError):
    error = kind(message)
    error.refusal_code = code
    return error
