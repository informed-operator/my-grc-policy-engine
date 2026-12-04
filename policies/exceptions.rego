package compliance.exceptions

import rego.v1

has_valid_exception(rule_id, resource) if {
    some ex in object.get(data, "exceptions", [])
    ex.rule_id == rule_id
    ex.resource == resource
    ex.owner != ""
    ex.reason != ""
    time.parse_rfc3339_ns(ex.expires_at) > time.now_ns()
}