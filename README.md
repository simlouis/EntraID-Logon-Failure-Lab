# Azure Failed Sign-In Monitor

A lab project that detects bursts of failed Microsoft Entra ID sign-ins and sends a push notification to my phone. Test users are provisioned with Terraform, sign-in logs are queried with KQL, and a Python script runs on a schedule to raise alerts.

## What it demonstrates

- **Detection engineering:** a KQL query over `SigninLogs` with thresholds and time binning
- **Infrastructure as code:** bulk user creation and RBAC assignment from a CSV with Terraform
- **Automation:** Python with the Azure Monitor Query SDK, run by Windows Task Scheduler
- **Operational thinking:** duplicate suppression, failure notifications and cost control

## How it works

```mermaid
flowchart LR
    A[Terraform + CSV] --> B[Entra ID test users]
    B --> C[Sign-in logs]
    C --> D[Log Analytics]
    E[Task Scheduler, every 5 min] --> F[Python script]
    F -->|KQL query| D
    F -->|New matches or failure| G[ntfy push notification]
```

## Detection logic

```kql
SigninLogs
| where TimeGenerated > ago(15m) and ResultType != "0"
| summarize
    FailureCount = count(),
    FirstAttempt = min(TimeGenerated),
    LastAttempt = max(TimeGenerated),
    IPAddresses = make_set(IPAddress),
    Apps = make_set(AppDisplayName),
    ResultTypes = make_set(ResultType)
    by UserPrincipalName, bin(TimeGenerated, 5m)
| where FailureCount > 5
| sort by LastAttempt desc
```

It flags any user with **6 or more** failed sign-ins in a 5-minute block.

## Why a script instead of Azure alert rules?

Azure Monitor log search alert rules (or Microsoft Sentinel analytics rules) could do this natively, and would be my choice in production. They run in the cloud, keep alert history and need no local machine.

I used a script to avoid the alert rule charge in a personal lab and to practice querying Azure programmatically. The trade-off is that monitoring only happens while my PC is on.

## Dependencies

**Azure**

- Microsoft Entra ID tenant and an Azure subscription
- Log Analytics workspace receiving `SigninLogs` through Entra diagnostic settings
- An Entra ID license that permits sign-in log export (P1 or P2)
- Read access to the workspace (for example, Log Analytics Reader)

**Local**

- Python 3 with `azure-identity` and `azure-monitor-query`
- Azure CLI, signed in with `az login`
- Terraform with the `azuread`, `azurerm` and `random` providers
- The [ntfy](https://ntfy.sh) mobile app
- Windows Task Scheduler

## Setup

### 1. Create test users

The Terraform configuration reads `../data/users.csv` by default (override with `users_csv_path`).

| Column | Required | Purpose |
|---|---|---|
| `user_principal_name` | Yes | Sign-in name, unique per row |
| `display_name` | Yes | Display name |
| `mail_nickname` | Yes | Mail alias |
| `force_password_change` | No | Defaults to `true` |
| `role_name` | No | RBAC role, defaults to `Reader` |
| `scope` | No | Azure scope for the role |

A role is assigned only when a scope is set in the CSV or in `default_role_scope`. The account running Terraform needs permission to create users and, if used, role assignments.

**Note:** `providers.tf` is not included in this repo because it holds my subscription ID. To replicate the project, create your own next to the other `.tf` file:

```hcl
terraform {
  required_providers {
    azurerm = { source = "hashicorp/azurerm" }
    azuread = { source = "hashicorp/azuread" }
    random  = { source = "hashicorp/random" }
  }
}

provider "azurerm" {
  features {}
  subscription_id = "<YOUR_SUBSCRIPTION_ID>"
}

provider "azuread" {}
```

```bash
terraform init
terraform plan
terraform apply
```

A random 20-character password is generated for each user.

### 2. Run the monitor

```bash
python -m pip install azure-identity azure-monitor-query
az login
python check_signin_failures.py --workspace-id <ID> --topic <TOPIC> --test
python check_signin_failures.py --workspace-id <ID> --topic <TOPIC>
```

The first run of the script only tests the notification. The second queries Azure.

| Exit code | Meaning |
|---|---|
| `0` | No matches |
| `1` | Matches found |
| `2` | Error |

### 3. Schedule it (PowerShell)

```powershell
$dir = "<path to script folder>"
$py = python -c "import sys; print(sys.executable.replace('python.exe','pythonw.exe'))"
$action = New-ScheduledTaskAction -Execute $py -Argument "check_signin_failures.py --workspace-id <ID> --topic <TOPIC>" -WorkingDirectory $dir
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5)
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskName "SigninMonitor" -Action $action -Trigger $trigger -Settings $settings
```

## Security considerations

- Terraform state contains the generated passwords in plain text. Never commit it.
- ntfy.sh topics are readable by anyone who knows the name, so alerts contain no usernames or IP addresses.
- Workspace IDs, topic names and user data stay out of the repository.

Suggested `.gitignore`:

```gitignore
*.tfstate
*.tfstate.*
*.tfvars
providers.tf
.terraform/
data/users.csv
alert_state.json
```

## Limitations and variables to consider

- **Log delay:** sign-in logs can arrive minutes late. Events delayed beyond the 15-minute lookback are missed.
- **Fixed time bins:** a burst split across two 5-minute blocks may not cross the threshold.
- **Password spraying:** grouping by user misses a few attempts against many accounts.
- **Noise:** not every non-zero `ResultType` is a bad password. Some are MFA prompts or other interruptions.
- **Success after failures:** the query does not check whether an attacker eventually got in.
- **Availability:** the PC must be on and logged in, and the Azure CLI session must stay valid.
- **Silent data loss:** if log export stops (for example, a license expires), the script reports no matches.
- **Cost:** log ingestion beyond free allowances and license trials can incur charges.

## Possible improvements

- Add password spray detection grouped by IP address
- Alert on a successful sign-in that follows repeated failures
- Filter `ResultType` to credential failures
- Move to Sentinel analytics rules or a cloud-hosted scheduler
- Pin Terraform provider and Python package versions
