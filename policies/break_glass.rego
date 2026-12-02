package compliance.iso27001.access

import rego.v1

default allow_emergency_access := false

# Rule: Break-glass must have an associated ticket and a valid time box (max 2 hours)
allow_emergency_access if {
    input.environment.emergency_mode == true
    is_valid_ticket(input.emergency.ticket_id)
    input.emergency.duration_hours <= 2
}

# Helper: Ensure ticket format is valid (e.g., INC-XXXX)
is_valid_ticket(ticket_id) if {
    regex.match(`^INC-\d{4,6}$`, ticket_id)
}

# Main compliance check: Deny access if admin rights are requested without break-glass validation
deny contains msg if {
    input.iam.requested_role == "Administrator"
    not input.environment.emergency_mode
    msg := "ISO 27001 A.9 Violation: Administrator access requires explicit break-glass emergency activation and a valid incident ticket."
}

deny contains msg if {
    input.environment.emergency_mode == true
    input.emergency.duration_hours > 2
    msg := "ISO 27001 A.9 Violation: Break-glass emergency window exceeded. Maximum allowed duration is 2 hours."
}