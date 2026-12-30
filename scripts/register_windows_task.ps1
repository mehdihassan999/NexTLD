param(
    [ValidateSet("Daily", "Weekly", "Monthly")]
    [string]$Schedule = "Daily",
    [string]$Time = "02:00"
)

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$PythonExe = Join-Path $ProjectRoot "venv\Scripts\python.exe"
$ScriptArg = "`"$(Join-Path $ProjectRoot 'main.py')`" scan --all"
$TaskName = "NexTLD-Scheduled-Scan"

$Action = New-ScheduledTaskAction -Execute $PythonExe -Argument $ScriptArg -WorkingDirectory $ProjectRoot

switch ($Schedule) {
    "Daily"   { $Trigger = New-ScheduledTaskTrigger -Daily -At $Time }
    "Weekly"  { $Trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday -At $Time }
    "Monthly" { $Trigger = New-ScheduledTaskTrigger -Daily -At $Time }
}

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Description "NexTLD automated domain intelligence scan" -Force
Write-Host "Registered Windows Scheduled Task '$TaskName' ($Schedule at $Time)."
