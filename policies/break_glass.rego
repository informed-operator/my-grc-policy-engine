package compliance.iso27001.access

import rego.v1

# Helper: Ensure ticket ID matches expected incident format (e.g., INC-1234)
valid_ticket(ticket_id) if {
	is_string(ticket_id)
	regex.match(`^INC-\d{4,6}$`, ticket_id)
}

# Helper: Check whether an ISO-8601/RFC3339 expiry timestamp is in the future
not_expired(expires_at) if {
	is_string(expires_at)
	expires_at != ""
	now_ns := time.now_ns()
	exp_ns := time.parse_rfc3339_ns(expires_at)
	exp_ns > now_ns
}

# 1. Administrator access requires explicit break-glass activation
emergency_access_deny contains msg if {
	input.iam.requested_role == "Administrator"
	not input.environment.emergency_mode
	msg := "ISO 27001 A.9 Violation: Administrator access requires break-glass emergency activation."
}

# 2. Break-glass requests must carry a valid incident ticket
emergency_access_deny contains msg if {
	input.environment.emergency_mode == true
	not valid_ticket(object.get(input.emergency, "ticket_id", ""))
	msg := "ISO 27001 A.9 Violation: Break-glass requires a valid ticket ID (e.g., INC-1234)."
}

# 3. Break-glass duration must stay within the 2-hour window
emergency_access_deny contains msg if {
	input.environment.emergency_mode == true
	input.emergency.duration_hours > 2
	msg := sprintf(
		"ISO 27001 A.9 Violation: Break-glass duration (%v hrs) exceeds the 2-hour maximum.",
		[input.emergency.duration_hours],
	)
}

# 4. Break-glass exception must include owner, reason, and a non-expired timestamp
emergency_access_deny contains msg if {
	input.environment.emergency_mode == true
	owner := object.get(input.emergency, "owner", "")
	reason := object.get(input.emergency, "reason", "")
	expires_at := object.get(input.emergency, "expires_at", "")
	not_valid_exception(owner, reason, expires_at)
	msg := "ISO 27001 A.9 Violation: Break-glass exception requires an owner, reason, and future expires_at timestamp."
}

not_valid_exception(owner, reason, expires_at) if {
	owner == ""
}

not_valid_exception(owner, reason, expires_at) if {
	reason == ""
}

not_valid_exception(owner, reason, expires_at) if {
	not not_expired(expires_at)
}