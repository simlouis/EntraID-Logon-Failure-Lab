variable "users_csv_path" {
  description = "Path to a CSV with user_principal_name, display_name, mail_nickname (optional: force_password_change). Defaults to users.csv in the module folder."
  type        = string
  default     = null
}

variable "default_role_name" {
  description = "Default Azure built-in or custom RBAC role name for users without a role_name column value."
  type        = string
  default     = "Reader"
}

variable "default_role_scope" {
  description = "Default Azure resource scope for RBAC role assignments. Set per user with the optional scope CSV column."
  type        = string
  default     = null
}

locals {
  users_csv_path = coalesce(var.users_csv_path, "${path.module}/../data/users.csv")
  users_from_csv = csvdecode(file(local.users_csv_path))
  users = {
    for user in local.users_from_csv : user.user_principal_name => user
  }

  rbac_assignments = {
    for upn, user in local.users : upn => {
      role_name = try(trimspace(user.role_name), "") != "" ? user.role_name : var.default_role_name
      scope     = try(trimspace(user.scope), "") != "" ? user.scope : var.default_role_scope
    }
  }
}

# Generate random passwords for each user
resource "random_password" "password" {
  for_each = local.users

  length      = 20
  min_upper   = 1
  min_lower   = 1
  min_numeric = 1
  min_special = 1
}

# Create users in Azure AD
resource "azuread_user" "csv_users" {
  for_each = local.users

  user_principal_name   = each.value.user_principal_name
  display_name          = each.value.display_name
  mail_nickname         = each.value.mail_nickname
  password              = random_password.password[each.key].result
  force_password_change = try(tobool(each.value.force_password_change), true)
}

resource "azurerm_role_assignment" "csv_users" {
  for_each = {
    for upn, assignment in local.rbac_assignments : upn => assignment
    if assignment.scope != null
  }

  scope                = each.value.scope
  role_definition_name = each.value.role_name
  principal_id         = azuread_user.csv_users[each.key].object_id
}

output "initial_passwords" {
  description = "Initial password for each user"
  value       = { for upn, p in random_password.password : upn => p.result }
  sensitive   = true
}