package compliance.iso27001.access_test

import data.compliance.iso27001.access
import rego.v1

valid_breakglass_input := {
	"iam": {"requested_role": "Administrator"},
	"environment": {"emergency_mode": true},
	"emergency": {
		"ticket_id": "INC-1042",
		"duration_hours": 1,
	},
}

test_non_admin_allowed_without_breakglass if {
	denials := access.emergency_access_deny with input as {
		"iam": {"requested_role": "ReadOnly"},
		"environment": {"emergency_mode": false},
		"emergency": {"ticket_id": "", "duration_hours": 0},
	}
	count(denials) == 0
}

test_admin_without_emergency_mode_denied if {
	denials := access.emergency_access_deny with input as {
		"iam": {"requested_role": "Administrator"},
		"environment": {"emergency_mode": false},
		"emergency": {"ticket_id": "", "duration_hours": 0},
	}
	count(denials) == 1
	some msg in denials
	contains(msg, "requires break-glass emergency activation")
}

test_valid_breakglass_allowed if {
	denials := access.emergency_access_deny with input as valid_breakglass_input
	count(denials) == 0
}

test_invalid_ticket_denied if {
	bad_input := object.union(valid_breakglass_input, {
		"emergency": {"ticket_id": "BAD-12", "duration_hours": 1},
	})
	denials := access.emergency_access_deny with input as bad_input
	count(denials) == 1
	some msg in denials
	contains(msg, "valid ticket ID")
}

test_duration_over_two_hours_denied if {
	over_limit := object.union(valid_breakglass_input, {
		"emergency": {"ticket_id": "INC-1042", "duration_hours": 4},
	})
	denials := access.emergency_access_deny with input as over_limit
	count(denials) == 1
	some msg in denials
	contains(msg, "exceeds the 2-hour maximum")
}

test_duration_exactly_two_hours_allowed if {
	exact_limit := object.union(valid_breakglass_input, {
		"emergency": {"ticket_id": "INC-1042", "duration_hours": 2},
	})
	count(access.emergency_access_deny) == 0 with input as exact_limit
}