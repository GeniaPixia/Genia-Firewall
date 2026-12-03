#Requires -Version 7.0
<#
GeniaFirewall integrated release acceptance, v1.0.
No automatic firewall/service/task/registry changes, no automatic reboot.
Manual mode asks the operator to perform tests explicitly and restore settings.
Only local status IPC is sent. No automatic external network probes.
Report contains selected counts/statuses, no local paths, IPs, rule names or hashes.
Run in elevated PowerShell 7 while the integrated firewall is already running.
#>
[CmdletBinding()]
param(
    [switch]$SelfTest,
    [switch]$AutomaticOnly,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedExeSha256,
    [string]$ExpectedVersion = '0.7.4.0'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Provider = [guid]'A6EE1C6D-0D49-4B3F-B240-98ED3FFBB1C3'
$SubLayer = [guid]'DC5AE30A-AC35-4A21-A730-340BC721A3A9'

function Get-Digest([string]$Text) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData(
        [Text.Encoding]::UTF8.GetBytes($Text)))
}

function Get-SetDigest([System.Collections.Generic.List[string]]$Hashes) {
    $a = $Hashes.ToArray()
    [Array]::Sort($a, [StringComparer]::Ordinal)
    Get-Digest ($a -join "\n")
}

function Get-Inventory([System.Xml.XmlDocument]$Document) {
    $root = $Document.SelectSingleNode("/*[local-name()='wfpdiag']/*[local-name()='filters']")
    if ($null -eq $root) { throw 'Unrecognized WFP filters XML layout' }
    $items = $root.SelectNodes("./*[local-name()='item']")
    if ($items.Count -eq 0) { throw 'Empty WFP export: cannot establish a baseline' }
    if ($root.HasAttribute('numItems')) {
        $declared = 0
        if (-not [int]::TryParse($root.GetAttribute('numItems'), [ref]$declared) -or $declared -ne $items.Count) {
            throw 'Export count mismatch'
        }
    }
    $all = [System.Collections.Generic.List[string]]::new()
    $owned = [System.Collections.Generic.List[string]]::new()
    $ids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $items) {
        $id = $item.SelectSingleNode("./*[local-name()='filterId']")
        $layer = $item.SelectSingleNode("./*[local-name()='layerKey']")
        $sub = $item.SelectSingleNode("./*[local-name()='subLayerKey']")
        $action = $item.SelectSingleNode("./*[local-name()='action']")
        if ($null -eq $id -or $null -eq $layer -or $null -eq $sub -or $null -eq $action -or
            [string]::IsNullOrWhiteSpace($id.InnerText) -or
            -not $ids.Add($id.InnerText.Trim())) {
            throw 'Invalid or duplicate WFP filter record'
        }
        $providerNode = $item.SelectSingleNode("./*[local-name()='providerKey']")
        $p = [guid]::Empty
        $s = [guid]::Empty
        $byProvider = $null -ne $providerNode -and
            [guid]::TryParse($providerNode.InnerText.Trim(), [ref]$p) -and $p -eq $Provider
        $bySubLayer = [guid]::TryParse($sub.InnerText.Trim(), [ref]$s) -and $s -eq $SubLayer
        # Hash the complete exported filter record, including IDs, conditions,
        # weights, flags and action. Reordering whole filter records is ignored.
        $hash = Get-Digest $item.OuterXml
        $all.Add($hash)
        if ($byProvider -or $bySubLayer) { $owned.Add($hash) }
    }
    [pscustomobject]@{
        AllCount = $all.Count
        AllSha256 = Get-SetDigest $all
        OwnedCount = $owned.Count
        OwnedSha256 = Get-SetDigest $owned
    }
}

function Read-Inventory {
    $directory = [IO.Directory]::CreateTempSubdirectory('GeniaWfpAudit-')
    $path = Join-Path $directory.FullName 'filters.xml'
    try {
        $netsh = Join-Path ([Environment]::SystemDirectory) 'netsh.exe'
        & $netsh wfp show filters "file=$path" verbose=on | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "netsh WFP filter export failed (exit $LASTEXITCODE)"
        }
        $settings = [Xml.XmlReaderSettings]::new()
        $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
        $settings.XmlResolver = $null
        $settings.MaxCharactersInDocument = 128MB
        $reader = [Xml.XmlReader]::Create($path, $settings)
        try {
            $doc = [Xml.XmlDocument]::new()
            $doc.XmlResolver = $null
            $doc.PreserveWhitespace = $false
            $doc.Load($reader)
        }
        finally { $reader.Dispose() }
        Get-Inventory $doc
    }
    finally {
        # Delete only the exact file and uniquely allocated directory.
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            Remove-Item -LiteralPath $path -Force
        }
        [IO.Directory]::Delete($directory.FullName, $false)
    }
}

function Show-Inventory([string]$Phase, $Inventory) {
    Write-Host ("{0} ALL_FILTERS={1} SHA256={2}" -f $Phase, $Inventory.AllCount, $Inventory.AllSha256)
    Write-Host ("{0} GENIA_FILTERS={1} SHA256={2}" -f $Phase, $Inventory.OwnedCount, $Inventory.OwnedSha256)
}

function Test-Equal($A, $B, [switch]$Owned) {
    if ($Owned) {
        return $A.OwnedCount -eq $B.OwnedCount -and $A.OwnedSha256 -eq $B.OwnedSha256
    }
    return $A.AllCount -eq $B.AllCount -and $A.AllSha256 -eq $B.AllSha256
}

function Invoke-SelfTest {
    $one = "<item><filterId>1</filterId><providerKey>{$Provider}</providerKey><layerKey>L</layerKey><subLayerKey>{$SubLayer}</subLayerKey><action><type>BLOCK</type></action></item>"
    $two = '<item><filterId>2</filterId><providerKey/><layerKey>L</layerKey><subLayerKey>Other</subLayerKey><action><type>PERMIT</type></action></item>'
    $a = Get-Inventory ([xml]"<wfpdiag><filters numItems='2'>$one$two</filters></wfpdiag>")
    $b = Get-Inventory ([xml]"<wfpdiag><filters numItems='2'>$two$one</filters></wfpdiag>")
    if ($a.AllCount -ne 2 -or $a.OwnedCount -ne 1 -or
        -not (Test-Equal $a $b) -or -not (Test-Equal $a $b -Owned)) { throw 'Reordering self-test failed' }
    $changed = $one.Replace('BLOCK','PERMIT')
    $c = Get-Inventory ([xml]"<wfpdiag><filters numItems='2'>$changed$two</filters></wfpdiag>")
    if ((Test-Equal $a $c) -or (Test-Equal $a $c -Owned)) { throw 'Mutation detection self-test failed' }
    $d = Get-Inventory ([xml]"<wfpdiag><filters numItems='1'>$two</filters></wfpdiag>")
    if ($d.OwnedCount -ne 0 -or (Test-Equal $a $d -Owned)) { throw 'Missing owner self-test failed' }
    foreach ($invalid in @('<wfpdiag/>', '<wfpdiag><filters/></wfpdiag>',
        "<wfpdiag><filters numItems='3'>$one$two</filters></wfpdiag>",
        "<wfpdiag><filters>$one$one</filters></wfpdiag>")) {
        $rejected = $false
        try { $null = Get-Inventory ([xml]$invalid) } catch { $rejected = $true }
        if (-not $rejected) { throw 'Malformed/empty/duplicate input accepted' }
    }
    Write-Host 'WFP_AUDIT_SELFTEST=PASS'
}

function Get-RuleFingerprint {
    param([Parameter(Mandatory)][string]$Store)

    $rules = @(Get-NetFirewallRule -PolicyStore $Store -ErrorAction Stop |
        Sort-Object -Property Name, PolicyStoreSource, DisplayName |
        ForEach-Object {
            [pscustomobject]@{
                Name = [string]$_.Name
                DisplayName = [string]$_.DisplayName
                Enabled = [string]$_.Enabled
                Direction = [string]$_.Direction
                Action = [string]$_.Action
                Profile = [string]$_.Profile
                PolicyStoreSource = [string]$_.PolicyStoreSource
                PolicyStoreSourceType = [string]$_.PolicyStoreSourceType
            }
        })

    $json = ConvertTo-Json -InputObject $rules -Depth 3 -Compress
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
    $digest = [Convert]::ToHexString(
        [System.Security.Cryptography.SHA256]::HashData($bytes))

    return [pscustomobject]@{ Store = $Store; Count = $rules.Count; Sha256 = $digest }
}


$results = [Collections.Generic.List[object]]::new()

function Add-Result([string]$Id,[string]$Status,[string]$Detail,[string]$Evidence = 'AUTO') {
    if ($Status -notin @('PASS','FAIL','HOLD')) { throw 'Invalid result status' }
    $results.Add([pscustomobject]@{ Id=$Id; Status=$Status; Evidence=$Evidence; Detail=$Detail })
    $color = switch ($Status) { PASS {'Green'} FAIL {'Red'} default {'Yellow'} }
    Write-Host ("[{0}] {1} — {2}" -f $Status,$Id,$Detail) -ForegroundColor $color
}

function Get-Gate($Rows) {
    if (@($Rows | Where-Object Status -EQ 'FAIL').Count -gt 0) { return 'FAIL' }
    if (@($Rows | Where-Object Status -NE 'PASS').Count -gt 0 -or @($Rows).Count -eq 0) { return 'HOLD' }
    return 'PASS'
}

function Check([string]$Id,[scriptblock]$Body) {
    try { & $Body }
    catch { Add-Result $Id 'HOLD' ('Проверка недоступна: ' + $_.Exception.GetType().Name) }
}

function Confirm-Step([string]$Id,[string]$Instruction) {
    Write-Host ""
    Write-Host $Instruction -ForegroundColor Cyan
    if ($AutomaticOnly) { Add-Result $Id 'HOLD' 'Ручной тест не выполнялся' 'MANUAL'; return }
    do { $answer = (Read-Host 'P = проверено успешно; F = ошибка; S = пропуск/нет доказательств').Trim().ToUpperInvariant() }
    until ($answer -in @('P','F','S'))
    switch ($answer) {
        P { Add-Result $Id 'PASS' 'Подтверждено оператором' 'MANUAL' }
        F { Add-Result $Id 'FAIL' 'Оператор сообщил об ошибке' 'MANUAL' }
        S { Add-Result $Id 'HOLD' 'Не проверено' 'MANUAL' }
    }
}

function Read-ServiceStatus {
    # Use identification-level impersonation, not an elevated impersonation token.
    # This is the documented status-only request from the current service source.
    $pipe = [IO.Pipes.NamedPipeClientStream]::new(
        '.', 'GeniaFirewall.Service.v13', [IO.Pipes.PipeDirection]::InOut,
        [IO.Pipes.PipeOptions]::Asynchronous,
        [Security.Principal.TokenImpersonationLevel]::Identification)
    $reader = $null
    $writer = $null
    $cts = [Threading.CancellationTokenSource]::new(3000)
    try {
        $pipe.Connect(3000)
        $reader = [IO.StreamReader]::new($pipe,[Text.Encoding]::UTF8,$false,1024,$true)
        $writer = [IO.StreamWriter]::new($pipe,[Text.UTF8Encoding]::new($false),1024,$true)
        $writer.AutoFlush = $true
        $writer.WriteLine('status')
        $task = $reader.ReadLineAsync($cts.Token).AsTask()
        $line = $task.GetAwaiter().GetResult()
        if ([string]::IsNullOrWhiteSpace($line) -or $line.Length -gt 131072) { throw 'Invalid IPC reply' }
        $reply = ConvertFrom-Json -InputObject $line -AsHashtable
        if ($reply.Success -ne $true -or $null -eq $reply.Status) { throw 'Status unavailable' }
        return $reply.Status
    }
    finally {
        $pipe.Dispose()
        if ($null -ne $reader) { $reader.Dispose() }
        if ($null -ne $writer) { try { $writer.Dispose() } catch {} }
        $cts.Dispose()
    }
}

function Test-Status($s,[string]$Version) {
    $required = @('Running','WfpEngineOpen','DynamicSession','ProviderRegistered',
        'SubLayerRegistered','WfpBackendActive','ProtectionEnabled',
        'RuntimeFilterCleanupVerified','FilterWeightPlanValid')
    foreach ($key in $required) {
        if (-not $s.Contains($key) -or $s[$key] -isnot [bool] -or -not $s[$key]) { return $false }
    }
    foreach ($key in @('ProtocolVersion','ProductVersion','ServiceName','PolicyMode','ActiveFilterCount','ResidualRuntimeFilterCount')) {
        if (-not $s.Contains($key) -or $null -eq $s[$key]) { return $false }
    }
    return ($s.ProtocolVersion -eq '13' -and $s.ProductVersion -eq $Version -and
        $s.ServiceName -eq 'GeniaFirewallService' -and
        [int]$s.PolicyMode -eq 0 -and [int]$s.ActiveFilterCount -gt 0 -and
        [int]$s.ResidualRuntimeFilterCount -eq 0)
}

function Get-CombinedSnapshot {
    $w = Read-Inventory
    $m = @(Get-RuleFingerprint -Store 'ActiveStore'; Get-RuleFingerprint -Store 'PersistentStore')
    if ($m.Count -ne 2) { throw 'Missing metadata snapshot' }
    [pscustomobject]@{ Wfp=$w; Metadata=$m }
}

function Test-MetadataEqual($A,$B) {
    if ($A.Count -ne 2 -or $B.Count -ne 2) { return $false }
    foreach ($old in $A) {
        $new = @($B | Where-Object Store -EQ $old.Store)
        if ($new.Count -ne 1 -or $old.Count -ne $new[0].Count -or $old.Sha256 -ne $new[0].Sha256) { return $false }
    }
    return $true
}

function Test-AutostartPin([string]$Arguments,[string]$Target,[string]$Hash) {
    $m = [regex]::Match($Arguments,'\A--sha256 ([0-9a-fA-F]{64}) --target "([^"]+)"\z')
    return ($m.Success -and $m.Groups[1].Value -eq $Hash -and
        [string]::Equals($m.Groups[2].Value,$Target,[StringComparison]::OrdinalIgnoreCase))
}

function Invoke-AcceptanceSelfTest {
    Invoke-SelfTest
    $a = @([pscustomobject]@{Store='ActiveStore';Count=2;Sha256='A'},
           [pscustomobject]@{Store='PersistentStore';Count=1;Sha256='B'})
    $b = @($a[1],$a[0])
    if (-not (Test-MetadataEqual $a $b)) { throw 'Metadata order test failed' }
    $c = @($a[0],[pscustomobject]@{Store='PersistentStore';Count=1;Sha256='C'})
    if (Test-MetadataEqual $a $c) { throw 'Metadata mutation test failed' }
    if ((Get-Gate @([pscustomobject]@{Status='PASS'})) -ne 'PASS' -or
        (Get-Gate @([pscustomobject]@{Status='PASS'},[pscustomobject]@{Status='HOLD'})) -ne 'HOLD' -or
        (Get-Gate @([pscustomobject]@{Status='HOLD'},[pscustomobject]@{Status='FAIL'})) -ne 'FAIL' -or
        (Get-Gate @()) -ne 'HOLD') { throw 'Gate test failed' }
    $hash = 'A' * 64
    $target = 'C:\Test Folder\GeniaFirewall.exe'
    $arg = '--sha256 ' + $hash + ' --target "' + $target + '"'
    if (-not (Test-AutostartPin $arg $target $hash) -or
        (Test-AutostartPin ($arg + ' --extra') $target $hash) -or
        (Test-AutostartPin $arg $target ('B' * 64))) { throw 'Pin test failed' }
    $s = @{ProtocolVersion='13';ProductVersion='0.7.4.0';ServiceName='GeniaFirewallService';
        PolicyMode=0;ActiveFilterCount=1;ResidualRuntimeFilterCount=0}
    foreach ($k in @('Running','WfpEngineOpen','DynamicSession','ProviderRegistered','SubLayerRegistered',
        'WfpBackendActive','ProtectionEnabled','RuntimeFilterCleanupVerified','FilterWeightPlanValid')) { $s[$k]=$true }
    if (-not (Test-Status $s '0.7.4.0')) { throw 'Status positive test failed' }
    $s.ProtectionEnabled=$false
    if (Test-Status $s '0.7.4.0') { throw 'Status false-positive test failed' }
    $s.ProtectionEnabled=$true
    $s.Remove('ResidualRuntimeFilterCount')
    if (Test-Status $s '0.7.4.0') { throw 'Missing status field accepted' }
    Write-Host 'GENIAFIREWALL_ACCEPTANCE_SELFTEST=PASS' -ForegroundColor Green
}

if ($SelfTest) { Invoke-AcceptanceSelfTest; exit 0 }
if (-not $IsWindows) { throw 'Windows required' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    if (-not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated PowerShell 7' }
} finally { $identity.Dispose() }

Write-Host '=== GeniaFirewall — Integrated Stable Acceptance v1.0 ===' -ForegroundColor Cyan
Write-Host 'Скрипт не меняет правила, режим защиты, службы или автозапуск.'
Write-Host 'Ручные тесты выполняйте только с локальным доступом и резервной копией. P ставьте только по факту испытания.'
$uiPath = $null
$uiHash = $null
$uiPid = $null
$os = Get-CimInstance Win32_OperatingSystem
Write-Host ("Windows build {0} | PowerShell {1}" -f $os.BuildNumber,$PSVersionTable.PSVersion)
try {
    $processes = @(Get-Process -Name GeniaFirewall -ErrorAction SilentlyContinue)
    if ($processes.Count -ne 1) { Add-Result 'A01_UI_PROCESS' 'FAIL' ("Ожидался один процесс, найдено " + $processes.Count) }
    else {
        $uiPath = $processes[0].Path
        $uiPid = $processes[0].Id
        if ([string]::IsNullOrWhiteSpace($uiPath)) { throw 'Missing executable path' }
        $uiHash = (Get-FileHash -LiteralPath $uiPath -Algorithm SHA256).Hash
        $actualVersion = (Get-Item -LiteralPath $uiPath).VersionInfo.FileVersion
        if ($actualVersion -eq $ExpectedVersion) { Add-Result 'A01_UI_PROCESS' 'PASS' "Один процесс; FileVersion=$actualVersion" }
        else { Add-Result 'A01_UI_PROCESS' 'FAIL' 'Версия EXE отличается от ожидаемой' }
    }
} catch { Add-Result 'A01_UI_PROCESS' 'HOLD' 'Не удалось прочитать идентичность EXE' }
if (-not $ExpectedExeSha256) { Add-Result 'A02_BUILD_IDENTITY' 'HOLD' 'Не указан доверенный SHA-256 распакованного EXE' }
elseif ($uiHash -and $uiHash -eq $ExpectedExeSha256) { Add-Result 'A02_BUILD_IDENTITY' 'PASS' 'EXE совпадает с заданным эталоном' }
elseif ($uiHash) { Add-Result 'A02_BUILD_IDENTITY' 'FAIL' 'EXE не совпадает с заданным эталоном' }
else { Add-Result 'A02_BUILD_IDENTITY' 'HOLD' 'Хеш EXE недоступен' }

Check 'A03_SERVICES' {
    $names=@('BFE','MpsSvc','GeniaFirewallService')
    $services=@(Get-Service -Name $names -ErrorAction Stop)
    if ($services.Count -eq 3 -and @($services | Where-Object Status -NE 'Running').Count -eq 0) {
        Add-Result 'A03_SERVICES' 'PASS' 'BFE, MpsSvc и GeniaFirewallService запущены'
    } else { Add-Result 'A03_SERVICES' 'FAIL' 'Не все необходимые службы запущены' }
}
Check 'A04_IPC_WFP' {
    $s=Read-ServiceStatus
    if (Test-Status $s $ExpectedVersion) {
        Add-Result 'A04_IPC_WFP' 'PASS' ("Служба сообщает WFP active, Normal, защита ON, фильтры=" + $s.ActiveFilterCount + ', остаток=0')
    } else { Add-Result 'A04_IPC_WFP' 'FAIL' 'Состояние IPC/WFP не соответствует ожидаемому' }
}
Check 'A05_DEFENDER_PROFILES' {
    $profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
    if ($profiles.Count -eq 3 -and @($profiles | Where-Object { "$($_.Enabled)" -ne 'True' }).Count -eq 0) {
        Add-Result 'A05_DEFENDER_PROFILES' 'PASS' 'Все 3 профиля Windows Firewall включены'
    } else { Add-Result 'A05_DEFENDER_PROFILES' 'FAIL' 'Не все профили Windows Firewall включены' }
}
Check 'A06_DATA' {
    if (-not $uiPath) { throw 'UI path unavailable' }
    $data=Join-Path (Split-Path -Parent $uiPath) 'Data'
    $settings=Get-Content -LiteralPath (Join-Path $data 'settings.json') -Raw | ConvertFrom-Json -AsHashtable
    $apps=Get-Content -LiteralPath (Join-Path $data 'apps.json') -Raw | ConvertFrom-Json -NoEnumerate
    if ($null -eq $settings -or $apps -isnot [array] -or $apps.Count -eq 0) { throw 'Missing/invalid data' }
    Add-Result 'A06_DATA' 'PASS' ("JSON читается; приложений=" + $apps.Count + '; сохранность прежних правил проверяется отдельно')
}
Check 'A07_AUTOSTART_PIN' {
    if (-not $uiPath -or -not $uiHash) { throw 'UI identity unavailable' }
    $task=Get-ScheduledTask -TaskPath '\' -TaskName 'GeniaFirewall Portable Autostart' -ErrorAction Stop
    $info=$task | Get-ScheduledTaskInfo
    $launcher=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'GeniaFirewall\Autostart\GeniaFirewall.Autostart.exe'
    $actions=@($task.Actions)
    if ($task.State -ne 'Disabled' -and $actions.Count -eq 1 -and
        [string]::Equals([string]$actions[0].Execute,$launcher,[StringComparison]::OrdinalIgnoreCase) -and
        (Test-Path -LiteralPath $launcher -PathType Leaf) -and
        (Test-AutostartPin $actions[0].Arguments $uiPath $uiHash)) {
        Add-Result 'A07_AUTOSTART_PIN' 'PASS' 'Путь launcher и SHA-256 pin совпадают с текущим EXE'
    } else { Add-Result 'A07_AUTOSTART_PIN' 'FAIL' 'Задача отсутствует, отключена или не совпадает с EXE' }
    if ($info.LastRunTime -ge $os.LastBootUpTime -and $info.LastTaskResult -eq 0 -and $info.NumberOfMissedRuns -eq 0) {
        Add-Result 'A08_AUTOSTART_LAST_RUN' 'PASS' 'Последний запуск задачи после загрузки успешен'
    } else { Add-Result 'A08_AUTOSTART_LAST_RUN' 'HOLD' 'Нет подтверждения успешного запуска после загрузки' }
}
if (-not @($results | Where-Object Id -EQ 'A08_AUTOSTART_LAST_RUN').Count) {
    Add-Result 'A08_AUTOSTART_LAST_RUN' 'HOLD' 'Сведения задачи недоступны'
}
Check 'A09_SIGNATURES' {
    if (-not $uiPath) { throw 'UI path unavailable' }
    $root=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'GeniaFirewall'
    $files=@($uiPath,(Join-Path $root 'Service\GeniaFirewall.Service.exe'),
        (Join-Path $root 'Autostart\GeniaFirewall.Autostart.exe'))
    $statuses=@(foreach($file in $files){ (Get-AuthenticodeSignature -LiteralPath $file -ErrorAction Stop).Status.ToString() })
    if (@($statuses | Where-Object { $_ -ne 'Valid' }).Count -eq 0) {
        Add-Result 'A09_SIGNATURES' 'PASS' 'Authenticode Valid для трёх файлов; издатель и упаковка требуют отдельного ревью'
    } else { Add-Result 'A09_SIGNATURES' 'HOLD' ('UI/Service/Launcher: ' + ($statuses -join '/')) }
}

$preflightOk = @($results | Where-Object { $_.Id -in @('A01_UI_PROCESS','A03_SERVICES','A04_IPC_WFP','A05_DEFENDER_PROFILES') -and $_.Status -eq 'PASS' }).Count -eq 4
if ($AutomaticOnly -or -not $preflightOk) {
    Add-Result 'B01_WFP_SNAPSHOTS' 'HOLD' 'Интерактивное сравнение не выполнено'
    Add-Result 'B02_WF_METADATA' 'HOLD' 'Интерактивное сравнение не выполнено'
} else {
    Write-Host ""
    Write-Host 'Закройте только окно Анализ сети. Основной файрвол должен работать. Не меняйте VPN и правила.' -ForegroundColor Cyan
    if ((Read-Host 'Enter для начала; S для пропуска') -eq 'S') {
        Add-Result 'B01_WFP_SNAPSHOTS' 'HOLD' 'Пропущено'
        Add-Result 'B02_WF_METADATA' 'HOLD' 'Пропущено'
    } else {
        try {
            $before=Get-CombinedSnapshot
            Write-Host ("BEFORE: все WFP=" + $before.Wfp.AllCount + '; Genia=' + $before.Wfp.OwnedCount)
            Read-Host 'Откройте встроенный Анализ сети, нажмите Обновить, оставьте окно открытым, Enter' | Out-Null
            $during=Get-CombinedSnapshot
            Write-Host ("DURING: все WFP=" + $during.Wfp.AllCount + '; Genia=' + $during.Wfp.OwnedCount)
            Read-Host 'Закройте только Анализ сети, Enter' | Out-Null
            $after=Get-CombinedSnapshot
            Write-Host ("AFTER: все WFP=" + $after.Wfp.AllCount + '; Genia=' + $after.Wfp.OwnedCount)
            $sameUi=@(Get-Process -Name GeniaFirewall -ErrorAction SilentlyContinue)
            $sameUi=$sameUi.Count -eq 1 -and $sameUi[0].Id -eq $uiPid
            if ($sameUi -and $before.Wfp.OwnedCount -gt 0 -and
                (Test-Equal $before.Wfp $during.Wfp) -and (Test-Equal $before.Wfp $after.Wfp) -and
                (Test-Equal $before.Wfp $during.Wfp -Owned) -and (Test-Equal $before.Wfp $after.Wfp -Owned)) {
                Add-Result 'B01_WFP_SNAPSHOTS' 'PASS' 'Три экспортированных снимка совпали (не непрерывный аудит)' 'ASSISTED'
            } else { Add-Result 'B01_WFP_SNAPSHOTS' 'HOLD' 'Изменение снимков/процесса или нет базовых Genia-фильтров; требуется разбор' }
            if ($sameUi -and (Test-MetadataEqual $before.Metadata $during.Metadata) -and
                (Test-MetadataEqual $before.Metadata $after.Metadata)) {
                Add-Result 'B02_WF_METADATA' 'PASS' 'ActiveStore и PersistentStore: метаданные совпали в трёх снимках' 'ASSISTED'
            } else { Add-Result 'B02_WF_METADATA' 'HOLD' 'Изменение метаданных или процесса; требуется разбор' }
        } catch {
            foreach($id in @('B01_WFP_SNAPSHOTS','B02_WF_METADATA')){
                if (-not @($results | Where-Object Id -EQ $id).Count) { Add-Result $id 'HOLD' 'Сравнение не завершено' }
            }
        }
    }
}

if (-not $preflightOk) { $AutomaticOnly=$true; Write-Host 'Базовые проверки не пройдены: ручные сетевые испытания пропущены.' -ForegroundColor Yellow }
Confirm-Step 'C01_BACKUP_RULES' 'Сравните текущие правила и режим с резервной копией до обновления. Убедитесь, что предыдущий EXE и Data сохранены.'
Confirm-Step 'C02_INTELLIGENCE_GUI' 'Откройте Анализ сети: Обновить, обе вкладки, фильтры, поиск, точный PID. Закройте и повторно откройте; новый снимок работает.'
Confirm-Step 'C03_ALLOW_BLOCK' 'Только отдельное тестовое приложение с известным доступным endpoint: проверьте Allow (новое соединение успешно), Block (новое соединение не проходит), повторный Allow (восстановление). Верните исходное правило. Не используйте основной браузер/системные процессы.'
Confirm-Step 'C04_DIRECTIONAL_RULES' 'На контролируемом LAN-клиенте/сервере проверьте новые входящие и исходящие TCP/UDP соединения для направленных правил IPv4/IPv6; сравните Allow/Block и верните исходные правила. Если нет стенда — S.'
Confirm-Step 'C05_BLOCKALL_RECOVERY' 'Только локальная консоль, резервная копия и возможность восстановления: при отдельном осознанном тесте BlockAll проверьте новые интернет/LAN/loopback соединения, затем верните Normal и подтвердите восстановление. Не делайте через RDP. При сомнении — S.'
Confirm-Step 'C06_PROXY_LOCAL' 'GeniaProxy Local Proxy: выполните обычный набор HTTPS-проверок, проверьте браузер и восстановление после остановки прокси.'
Confirm-Step 'C07_PROXY_TUN' 'GeniaProxy TUN: выполните штатные HTTPS, DNS/IPv6 leak и stop/recovery проверки. Не меняйте VPN во время WFP snapshot gate.'
Confirm-Step 'C08_GENIALINK' 'GeniaLink: передайте файл в обе стороны между двумя устройствами; сравните SHA-256 исходника и полученного файла.'
Confirm-Step 'C09_TRAY' 'Сверните в трей, восстановите окно, откройте настройки, проверьте Save/Cancel без нежелательных изменений.'
Confirm-Step 'C10_REBOOT' 'Если уже был отдельный reboot-тест именно этой сборки: защита, служба, правила и трей восстановились, доступ и блокировка повторно проверены. Если нет — S (скрипт не перезагружает ПК).'
Confirm-Step 'C11_ROLLBACK' 'Если уже проверен откат на стенде с резервной копией, включая службу, настройки, правила, автозапуск и восстановление сети — P. Иначе S.'
Confirm-Step 'C12_COMPAT_BACKEND' 'Если на отдельном стенде проверен Windows Firewall Compatibility и безопасное переключение обратно на WFP — P. Иначе S.'
Confirm-Step 'C13_WINDOWS_MATRIX' 'P только если имеются результаты аналогичных испытаний именно этой сборки на заявленных Windows 10 и 11. Иначе S.'
Check 'D01_FINAL_WFP' {
    if (Test-Status (Read-ServiceStatus) $ExpectedVersion) { Add-Result 'D01_FINAL_WFP' 'PASS' 'После испытаний Normal, WFP active, защита ON' }
    else { Add-Result 'D01_FINAL_WFP' 'FAIL' 'После испытаний штатное состояние не подтверждено' }
}
Check 'D02_FINAL_EXE' {
    $p=@(Get-Process -Name GeniaFirewall -ErrorAction SilentlyContinue)
    if ($p.Count -eq 1 -and $uiHash -and (Get-FileHash -LiteralPath $p[0].Path -Algorithm SHA256).Hash -eq $uiHash) {
        Add-Result 'D02_FINAL_EXE' 'PASS' 'По завершении запущен EXE с тем же SHA-256'
    } else { Add-Result 'D02_FINAL_EXE' 'FAIL' 'Идентичность запущенной сборки изменилась или недоступна' }
}
$gate=Get-Gate $results.ToArray()
$report=[ordered]@{
    Schema='GeniaFirewall.Acceptance/1'; TimestampUtc=[DateTime]::UtcNow.ToString('o')
    WindowsBuild=[string]$os.BuildNumber; PowerShell=$PSVersionTable.PSVersion.ToString()
    ExpectedVersion=$ExpectedVersion; Results=$results.ToArray()
    FieldTestGate=$gate; ProductionSecurityGate='HOLD'
    Limits='Manual attestations are not automated enforcement evidence; snapshot equality is not continuous monitoring; final provenance, signing review and release approval remain separate.'
}
$reportPath=Join-Path ([IO.Path]::GetTempPath()) ('GeniaFirewall-Acceptance-' + [guid]::NewGuid().ToString('N') + '.json')
$report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $reportPath -Encoding utf8NoBOM
Write-Host ''
$results | Format-Table Id,Status,Evidence,Detail -Wrap
Write-Host ("PASS={0} FAIL={1} HOLD={2}" -f @($results | Where-Object Status -EQ 'PASS').Count,@($results | Where-Object Status -EQ 'FAIL').Count,@($results | Where-Object Status -EQ 'HOLD').Count)
Write-Host "FIELD_TEST_GATE=$gate"
Write-Host 'PRODUCTION_SECURITY_GATE=HOLD'
Write-Host "REPORT=$reportPath"
switch ($gate) { PASS { exit 0 } FAIL { exit 1 } default { exit 2 } }
