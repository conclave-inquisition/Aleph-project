# Registers VMGuard to start at Windows logon. Use -Remove to unregister.
param([switch]$Remove, [string]$Python)
$ErrorActionPreference = 'Stop'
$name = 'VMGuard'
if ($Remove) {
    Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $name -Confirm:$false
    "Removed scheduled task: $name"
    return
}
if (-not $Python) { $Python = & python -c "import sys, os; print(os.path.join(sys.base_prefix, 'pythonw.exe'))" }
if (-not (Test-Path $python)) { throw "pythonw.exe not found: $python" }
$user = "$env:USERDOMAIN\$env:USERNAME"
$action = New-ScheduledTaskAction -Execute $python -Argument "`"$PSScriptRoot\vmguard.py`" run" -WorkingDirectory $PSScriptRoot
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive
Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName $name
"Registered and started: $name (log: $PSScriptRoot\data\vmguard.log)"
