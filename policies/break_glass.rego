package compliance.iso27001.access

import rego.v1

# Helper: Ensure ticket ID matches expected incident format (e.g., INC-1234)
valid_ticket(ticket_id) if {
	is_string(ticket_id)
	regex.match(`^INC-\d{4,6}$`, ticket_id)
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
