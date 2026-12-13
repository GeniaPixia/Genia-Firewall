[CmdletBinding(DefaultParameterSetName = 'Interactive')]
param(
    [Parameter(Mandatory, ParameterSetName = 'SelfTest')]
    [switch] $SelfTest,
    [Parameter(Mandatory, ParameterSetName = 'RoundTrip')]
    [switch] $SchedulerRoundTrip
)
$ErrorActionPreference = 'Stop'

if ($SelfTest -or $SchedulerRoundTrip) {
    # Compile the actual production XML builder/comparer, not a copied implementation.
    $source = Join-Path $PSScriptRoot '../GeniaFirewall/Services/AutostartTaskDefinition.cs'
    Add-Type -Path $source
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $command = $env:ComSpec
    $arguments = '/d /c exit 0'
    $expected = [GeniaFirewall.Services.AutostartTaskDefinition]::BuildTaskXml($sid, $command, $arguments, $command)

    function Assert-Match([string] $Label, [string] $Actual, [bool] $ShouldMatch) {
        $matchesDefinition = [GeniaFirewall.Services.AutostartTaskDefinition]::Matches($Actual, $expected)
        if ($matchesDefinition -ne $ShouldMatch) { throw "$Label failed" }
        Write-Output "$Label=PASS"
    }

    # Only for the synthetic CI fixture: expose structural differences without
    # logging account names, SIDs, executable paths, arguments or descriptors.
    function Write-DefinitionDifference([string] $Actual, [string] $Expected) {
        $flags = [Reflection.BindingFlags]'Static, NonPublic'
        $normalize = [GeniaFirewall.Services.AutostartTaskDefinition].GetMethod('Normalize', $flags)
        if ($null -eq $normalize) { throw 'Production normalizer not found' }
        $actualRoot = $normalize.Invoke($null, @($Actual))
        $expectedRoot = $normalize.Invoke($null, @($Expected))

        function Get-Structure([System.Xml.Linq.XElement] $Node, [string] $Prefix, [hashtable] $Map) {
            $path = "$Prefix/$($Node.Name.LocalName)"
            $Map["$path/#namespace"] = $Node.Name.NamespaceName
            foreach ($attr in $Node.Attributes()) {
                $Map["$path/@$($attr.Name)"] = $attr.Value
            }
            $children = @($Node.Elements())
            if ($children.Count -eq 0) { $Map["$path/#value"] = $Node.Value }
            else {
                $Map["$path/#order"] = ($children | ForEach-Object { $_.Name.LocalName }) -join ','
                $counts = @{}
                foreach ($child in $children) {
                    $key = $child.Name.LocalName
                    if (-not $counts.ContainsKey($key)) { $counts[$key] = 0 }
                    $counts[$key]++
                    Get-Structure $child "$path/[$($counts[$key])]" $Map
                }
            }
        }

        $actualMap = @{}; $expectedMap = @{}
        Get-Structure $actualRoot '' $actualMap
        Get-Structure $expectedRoot '' $expectedMap
        $safeValue = '^(?:true|false|[0-9]+(?:\.[0-9]+)?|P[T0-9DHMS]+|IgnoreNew|Parallel|Queue|StopExisting|HighestAvailable|LeastPrivilege|InteractiveToken|Password|S4U|Author|GeniaFirewall)?
        Assert-Match 'IDENTICAL' $expected $true
        $dateChanged = [regex]::Replace($expected, '<Date>[^<]+</Date>', '<Date>2000-01-01T00:00:00</Date>')
        Assert-Match 'REGISTRATION_DATE_IGNORED' $dateChanged $true
        Assert-Match 'URI_IGNORED' ($expected.Replace('</RegistrationInfo>', '<URI>\Fixture</URI></RegistrationInfo>')) $true
        $mutations = [ordered]@{
            ACTION_CHANGED = $expected.Replace($arguments, '/d /c exit 1')
            COMMAND_CHANGED = $expected.Replace("<Command>$([Security.SecurityElement]::Escape($command))</Command>", '<Command>C:\Different.exe</Command>')
            WORKDIR_CHANGED = $expected.Replace('</WorkingDirectory>', '\different</WorkingDirectory>')
            EXTRA_ACTION = $expected.Replace('</Actions>', '<Exec><Command>other.exe</Command></Exec></Actions>')
            EXTRA_TRIGGER = $expected.Replace('</Triggers>', '<BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>')
            USER_CHANGED = $expected.Replace($sid, 'S-1-5-18')
            RUNLEVEL_CHANGED = $expected.Replace('HighestAvailable', 'LeastPrivilege')
            LOGON_TYPE_CHANGED = $expected.Replace('InteractiveToken', 'Password')
            DELAY_CHANGED = $expected.Replace('PT10S', 'PT20S')
            DISABLED = $expected.Replace('<Enabled>true</Enabled>', '<Enabled>false</Enabled>')
            INSTANCE_POLICY_CHANGED = $expected.Replace('IgnoreNew', 'Parallel')
            BATTERY_POLICY_CHANGED = $expected.Replace('<DisallowStartIfOnBatteries>false', '<DisallowStartIfOnBatteries>true')
            LIMIT_CHANGED = $expected.Replace('PT0S', 'PT1H')
            UNKNOWN_SETTING = $expected.Replace('</Settings>', '<Unknown>true</Unknown></Settings>')
            ACTION_CONTEXT_CHANGED = $expected.Replace('Context="Author"', 'Context="Other"')
            MALFORMED = '<Task'
        }
        foreach ($entry in $mutations.GetEnumerator()) {
            if ($entry.Value -ceq $expected) { throw "Mutation did not change fixture: $($entry.Key)" }
            Assert-Match $entry.Key $entry.Value $false
        }
        Write-Output 'AUTOSTART_TASK_DEFINITION_SELFTEST=PASS'
        return
    }

    # CI-only live scheduler round trip. A unique temporary task with a harmless
    # exit-0 command, no manual task run, no GeniaFirewall or firewall writes.
    $name = 'GeniaFirewall-QA-' + [guid]::NewGuid().ToString('N')
    $temp = Join-Path ([IO.Path]::GetTempPath()) ($name + '.xml')
    $created = $false
    $svc = $null; $folder = $null; $registered = $null; $a = $null; $e = $null
    try {
        [IO.File]::WriteAllText($temp, $expected, [Text.Encoding]::Unicode)
        & schtasks.exe /Create /TN $name /XML $temp
        if ($LASTEXITCODE -ne 0) { throw 'Fixture task creation failed' }
        $created = $true
        $svc = New-Object -ComObject 'Schedule.Service'
        $svc.Connect()
        $folder = $svc.GetFolder('\')
        $registered = $folder.GetTask($name)
        $a = $svc.NewTask(0); $a.XmlText = $registered.Xml
        $e = $svc.NewTask(0); $e.XmlText = $expected
        if (-not [GeniaFirewall.Services.AutostartTaskDefinition]::Matches($a.XmlText, $e.XmlText)) {
            Write-DefinitionDifference $a.XmlText $e.XmlText
            throw 'Registered scheduler XML differs from the intended canonical definition.'
        }
        Write-Output 'AUTOSTART_TASK_SCHEDULER_ROUNDTRIP=PASS'
    } finally {
        foreach ($obj in @($e, $a, $registered, $folder, $svc)) {
            if ($null -ne $obj) { [Runtime.InteropServices.Marshal]::FinalReleaseComObject($obj) | Out-Null }
        }
        if ($created) {
            & schtasks.exe /Delete /TN $name /F
            if ($LASTEXITCODE -ne 0) { throw 'Fixture task cleanup failed' }
        }
        Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
    }
    return
}

# Field regression: only reads the real task and asks the operator to save twice.
# No task registration, execution, or repair is performed by this mode.
$name = 'GeniaFirewall Portable Autostart'
function Get-TaskState {
    $task = Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction Stop
    $info = $task | Get-ScheduledTaskInfo
    $xml = Export-ScheduledTask -TaskName $name -TaskPath '\'
    $xmlHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($xml)))
    [PSCustomObject]@{
        RegistrationDate = $task.Date
        LastRunTime = $info.LastRunTime
        LastTaskResult = $info.LastTaskResult
        MissedRuns = $info.NumberOfMissedRuns
        State = $task.State
        Enabled = $task.Settings.Enabled
        DefinitionSHA256 = $xmlHash
    }
}
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
$before = Get-TaskState
if (-not $before.Enabled -or $before.State -ne 'Ready') { throw 'Expected an enabled, ready task.' }
if ($before.LastTaskResult -ne 0 -or $before.LastRunTime -lt $boot) {
    throw 'Real successful post-boot execution required before this test. Reboot normally; do not manually run the task.'
}
$before | Format-List RegistrationDate,LastRunTime,LastTaskResult,MissedRuns,State,Enabled
for ($i = 1; $i -le 2; $i++) {
    Start-Sleep -Seconds 2
    Read-Host "Save GeniaFirewall settings WITHOUT changes ($i/2), then press Enter" | Out-Null
    $after = Get-TaskState
    $after | Format-List RegistrationDate,LastRunTime,LastTaskResult,MissedRuns,State,Enabled
    $properties = @('RegistrationDate','LastRunTime','LastTaskResult','MissedRuns','State','Enabled','DefinitionSHA256')
    $diff = @(Compare-Object $before $after -Property $properties)
    if ($diff.Count -ne 0) { throw "Unexpected task or history change after unchanged save $i." }
    Write-Output "UNCHANGED_SAVE_$($i)=PASS"
}
Write-Output 'AUTOSTART_UNCHANGED_SAVE_REGRESSION=PASS'

        $keys = @($actualMap.Keys) + @($expectedMap.Keys) | Sort-Object -Unique
        foreach ($key in $keys) {
            $hasA = $actualMap.ContainsKey($key); $hasE = $expectedMap.ContainsKey($key)
            if ($hasA -and $hasE -and $actualMap[$key] -ceq $expectedMap[$key]) { continue }
            $av = if (-not $hasA) { '<missing>' } elseif ($key.EndsWith('/#order') -or $actualMap[$key] -cmatch $safeValue) { $actualMap[$key] } else { '<redacted>' }
            $ev = if (-not $hasE) { '<missing>' } elseif ($key.EndsWith('/#order') -or $expectedMap[$key] -cmatch $safeValue) { $expectedMap[$key] } else { '<redacted>' }
            Write-Output "DEFINITION_DIFF $key ACTUAL=$av EXPECTED=$ev"
        }
    }

    if ($SelfTest) {
        Assert-Match 'IDENTICAL' $expected $true
        $dateChanged = [regex]::Replace($expected, '<Date>[^<]+</Date>', '<Date>2000-01-01T00:00:00</Date>')
        Assert-Match 'REGISTRATION_DATE_IGNORED' $dateChanged $true
        Assert-Match 'URI_IGNORED' ($expected.Replace('</RegistrationInfo>', '<URI>\Fixture</URI></RegistrationInfo>')) $true
        $mutations = [ordered]@{
            ACTION_CHANGED = $expected.Replace($arguments, '/d /c exit 1')
            COMMAND_CHANGED = $expected.Replace("<Command>$([Security.SecurityElement]::Escape($command))</Command>", '<Command>C:\Different.exe</Command>')
            WORKDIR_CHANGED = $expected.Replace('</WorkingDirectory>', '\different</WorkingDirectory>')
            EXTRA_ACTION = $expected.Replace('</Actions>', '<Exec><Command>other.exe</Command></Exec></Actions>')
            EXTRA_TRIGGER = $expected.Replace('</Triggers>', '<BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>')
            USER_CHANGED = $expected.Replace($sid, 'S-1-5-18')
            RUNLEVEL_CHANGED = $expected.Replace('HighestAvailable', 'LeastPrivilege')
            LOGON_TYPE_CHANGED = $expected.Replace('InteractiveToken', 'Password')
            DELAY_CHANGED = $expected.Replace('PT10S', 'PT20S')
            DISABLED = $expected.Replace('<Enabled>true</Enabled>', '<Enabled>false</Enabled>')
            INSTANCE_POLICY_CHANGED = $expected.Replace('IgnoreNew', 'Parallel')
            BATTERY_POLICY_CHANGED = $expected.Replace('<DisallowStartIfOnBatteries>false', '<DisallowStartIfOnBatteries>true')
            LIMIT_CHANGED = $expected.Replace('PT0S', 'PT1H')
            UNKNOWN_SETTING = $expected.Replace('</Settings>', '<Unknown>true</Unknown></Settings>')
            ACTION_CONTEXT_CHANGED = $expected.Replace('Context="Author"', 'Context="Other"')
            MALFORMED = '<Task'
        }
        foreach ($entry in $mutations.GetEnumerator()) {
            if ($entry.Value -ceq $expected) { throw "Mutation did not change fixture: $($entry.Key)" }
            Assert-Match $entry.Key $entry.Value $false
        }
        Write-Output 'AUTOSTART_TASK_DEFINITION_SELFTEST=PASS'
        return
    }

    # CI-only live scheduler round trip. A unique temporary task with a harmless
    # exit-0 command, no manual task run, no GeniaFirewall or firewall writes.
    $name = 'GeniaFirewall-QA-' + [guid]::NewGuid().ToString('N')
    $temp = Join-Path ([IO.Path]::GetTempPath()) ($name + '.xml')
    $created = $false
    $svc = $null; $folder = $null; $registered = $null; $a = $null; $e = $null
    try {
        [IO.File]::WriteAllText($temp, $expected, [Text.Encoding]::Unicode)
        & schtasks.exe /Create /TN $name /XML $temp
        if ($LASTEXITCODE -ne 0) { throw 'Fixture task creation failed' }
        $created = $true
        $svc = New-Object -ComObject 'Schedule.Service'
        $svc.Connect()
        $folder = $svc.GetFolder('\')
        $registered = $folder.GetTask($name)
        $a = $svc.NewTask(0); $a.XmlText = $registered.Xml
        $e = $svc.NewTask(0); $e.XmlText = $expected
        if (-not [GeniaFirewall.Services.AutostartTaskDefinition]::Matches($a.XmlText, $e.XmlText)) {
            throw 'Registered scheduler XML differs from the intended canonical definition.'
        }
        Write-Output 'AUTOSTART_TASK_SCHEDULER_ROUNDTRIP=PASS'
    } finally {
        foreach ($obj in @($e, $a, $registered, $folder, $svc)) {
            if ($null -ne $obj) { [Runtime.InteropServices.Marshal]::FinalReleaseComObject($obj) | Out-Null }
        }
        if ($created) {
            & schtasks.exe /Delete /TN $name /F
            if ($LASTEXITCODE -ne 0) { throw 'Fixture task cleanup failed' }
        }
        Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
    }
    return
}

# Field regression: only reads the real task and asks the operator to save twice.
# No task registration, execution, or repair is performed by this mode.
$name = 'GeniaFirewall Portable Autostart'
function Get-TaskState {
    $task = Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction Stop
    $info = $task | Get-ScheduledTaskInfo
    $xml = Export-ScheduledTask -TaskName $name -TaskPath '\'
    $xmlHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($xml)))
    [PSCustomObject]@{
        RegistrationDate = $task.Date
        LastRunTime = $info.LastRunTime
        LastTaskResult = $info.LastTaskResult
        MissedRuns = $info.NumberOfMissedRuns
        State = $task.State
        Enabled = $task.Settings.Enabled
        DefinitionSHA256 = $xmlHash
    }
}
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
$before = Get-TaskState
if (-not $before.Enabled -or $before.State -ne 'Ready') { throw 'Expected an enabled, ready task.' }
if ($before.LastTaskResult -ne 0 -or $before.LastRunTime -lt $boot) {
    throw 'Real successful post-boot execution required before this test. Reboot normally; do not manually run the task.'
}
$before | Format-List RegistrationDate,LastRunTime,LastTaskResult,MissedRuns,State,Enabled
for ($i = 1; $i -le 2; $i++) {
    Start-Sleep -Seconds 2
    Read-Host "Save GeniaFirewall settings WITHOUT changes ($i/2), then press Enter" | Out-Null
    $after = Get-TaskState
    $after | Format-List RegistrationDate,LastRunTime,LastTaskResult,MissedRuns,State,Enabled
    $properties = @('RegistrationDate','LastRunTime','LastTaskResult','MissedRuns','State','Enabled','DefinitionSHA256')
    $diff = @(Compare-Object $before $after -Property $properties)
    if ($diff.Count -ne 0) { throw "Unexpected task or history change after unchanged save $i." }
    Write-Output "UNCHANGED_SAVE_$($i)=PASS"
}
Write-Output 'AUTOSTART_UNCHANGED_SAVE_REGRESSION=PASS'
