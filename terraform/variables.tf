variable "emergency_override" {
  type = object({
    enabled       = bool
    ticket_id     = string
    duration_hours = number
  })
  default = {
    enabled        = false
    ticket_id      = ""
    duration_hours = 0
  }
  description = "Break-glass emergency override parameters for ISO 27001 exception handling."
}
