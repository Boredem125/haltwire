# haltwire badge for the status line of Claude Code (Windows PowerShell 5.1, no Python).
#
#   "statusLine": {"type": "command", "refreshInterval": 5, "command":
#     "powershell -NoProfile -ExecutionPolicy Bypass -File \"<folder>/statusline.ps1\""}
#
# `haltwire badge on` writes this entry.
#
# It reads Claude's input from standard input and the status file that the haltwire hook
# wrote for this session. Whatever is missing, damaged or belongs to something else gives
# [FLINCH ?]. Only fixed words and numbers are printed, never text from a file.
$ErrorActionPreference = 'Stop'
$PSModuleAutoLoadingPreference = 'None'   # no cmdlets: loading them costs time

$esc = [string][char]27
$dot = " $([char]0xB7) "
$ordinal = [StringComparison]::Ordinal
$badge = "$esc[33m[FLINCH ?]$esc[0m"

function Stop-Here { throw [InvalidOperationException]::new('unknown') }

# JSON as an XML tree. .NET's reader accepts a missing end and a comma before a closing
# bracket, so both are checked here first: Claude would reject such a settings file.
function Read-Json([byte[]]$Bytes) {
    $text = [Text.UTF8Encoding]::new($false, $true).GetString($Bytes)
    $bare = [regex]::Replace($text, '"(?:[^"\\]|\\.)*"', '""')
    if ($bare -match ',\s*[}\]]') { Stop-Here }
    if ($bare.Split('{').Count -ne $bare.Split('}').Count -or $bare.Split('[').Count -ne $bare.Split(']').Count) { Stop-Here }
    $tree = [Xml.XmlDocument]::new()
    $tree.Load([Runtime.Serialization.Json.JsonReaderWriterFactory]::CreateJsonReader($Bytes, [Xml.XmlDictionaryReaderQuotas]::Max))
    $tree
}

function Read-File([string]$Path) {
    if ([IO.FileInfo]::new($Path).Length -gt 1MB) { Stop-Here }
    , [IO.File]::ReadAllBytes($Path)
}

# The one value at $Where, which must exist once and have this type.
function Get-Value($Tree, [string]$Where, [string]$Type) {
    $found = $Tree.SelectNodes("/root[@type='object']/$Where")
    if ($found.Count -ne 1 -or $found[0].GetAttribute('type') -cne $Type) { Stop-Here }
    $found[0].InnerText
}

function Get-Folder([string]$Path) {
    if ($Path -notmatch '\A(?:[A-Za-z]:[\\/]|\\\\)') { Stop-Here }
    [IO.Path]::GetFullPath($Path).TrimEnd('\') + '\'
}

try {
    $null = [Reflection.Assembly]::Load('System.Runtime.Serialization, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089')
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000

    $buffer = [IO.MemoryStream]::new()
    [Console]::OpenStandardInput().CopyTo($buffer)
    $call = Read-Json $buffer.ToArray()
    $session = Get-Value $call 'session_id' 'string'
    if ($session -cnotmatch '\A[A-Za-z0-9-]{8,80}\z') { Stop-Here }
    $project = Get-Folder (Get-Value $call 'workspace/project_dir' 'string')

    # The same place as key_home_root() in keyhome.py.
    $keys = [Environment]::GetEnvironmentVariable('SANDBOX_KEY_HOME')
    if (-not $keys) { $keys = (Get-Folder ([Environment]::GetEnvironmentVariable('LOCALAPPDATA'))) + 'agg\keys' }
    $keys = Get-Folder $keys

    $status = Read-Json (Read-File "${keys}status\$session.json")
    if ((Get-Value $status 'format' 'number') -cne '1') { Stop-Here }
    if ((Get-Value $status 'agent' 'string') -cne 'claude') { Stop-Here }
    if ((Get-Value $status 'session' 'string') -cne $session) { Stop-Here }
    # Claude may be started in a subfolder of the project.
    $root = Get-Folder (Get-Value $status 'root' 'string')
    if (-not $project.StartsWith($root, 'OrdinalIgnoreCase')) { Stop-Here }
    # A key home inside the project (or around it) could be the project's own invention.
    if ($keys.StartsWith($root, 'OrdinalIgnoreCase') -or $root.StartsWith($keys, 'OrdinalIgnoreCase')) { Stop-Here }
    $preset = switch -CaseSensitive (Get-Value $status 'preset' 'string') {
        'solo' { 'solo' } 'team' { 'team' } 'strict' { 'strict' }
        '' { 'custom' }   # the policy names no template, or one that haltwire doesn't know
        default { Stop-Here }
    }
    $blocked = Get-Value $status 'blocked' 'number'
    if ($blocked -cnotmatch '\A(?:0|[1-9][0-9]{0,5})\z') { Stop-Here }
    $limit = 55  # Older files lack the policy timeout.
    if ($status.SelectSingleNode('/root/wait_seconds')) {
        $limit = Get-Value $status 'wait_seconds' 'number'
        if ($limit -cnotmatch '\A(0|[1-9][0-9]?)\z' -or [int]$limit -gt 55) { Stop-Here }
        $limit = [int]$limit
    }
    $updated = Get-Value $status 'updated' 'number'
    if ($updated -cnotmatch '\A[0-9]{9,11}(?:\.[0-9]+)?\z' -or [double]$updated -gt $now + 300) { Stop-Here }
    $pendingDir = Get-Folder (Get-Value $status 'pending_dir' 'string')

    # Is the hook still in the settings file, and are hooks still on there?
    $marker = Get-Value $status 'hook_marker' 'string'
    if ($marker.Trim().Length -lt 8) { Stop-Here }
    $hookFile = Get-Value $status 'hook_file' 'string'
    $null = Get-Folder $hookFile
    $settings = Read-Json (Read-File $hookFile)
    foreach ($off in $settings.SelectNodes('/root/disableAllHooks')) {
        if ($off.InnerText -cne 'false') { Stop-Here }
    }
    $null = Get-Value $settings 'hooks' 'object'
    $null = Get-Value $settings 'hooks/PreToolUse' 'array'
    $hooked = $false
    foreach ($text in $settings.SelectNodes("/root/hooks/PreToolUse/item/hooks[@type='array']/item//*[@type='string']")) {
        if ($text.InnerText.IndexOf($marker, $ordinal) -ge 0) { $hooked = $true; break }
    }
    if (-not $hooked) { Stop-Here }

    # Frozen when any flag exists, whatever is in it.
    $null = Get-Value $status 'freeze_files' 'array'
    $flags = $status.SelectNodes('/root/freeze_files/item')
    if ($flags.Count -eq 0) { Stop-Here }
    $frozen = $false
    $unsure = $false
    foreach ($flag in $flags) {
        try {
            $null = Get-Folder $flag.InnerText
            $null = [IO.File]::GetAttributes($flag.InnerText)
            $frozen = $true
        }
        catch [IO.FileNotFoundException] { }
        catch [IO.DirectoryNotFoundException] { }
        catch { $unsure = $true }
    }
    if ($frozen) { $badge = "$esc[1;97;41m[FLINCH FROZEN]$esc[0m" }
    elseif (-not $unsure) {
        # Every file in pending\ is one question. A question answered while this runs is gone.
        $count = 0
        $oldest = $null
        foreach ($file in [IO.Directory]::GetFileSystemEntries($pendingDir, '*.json')) {
            try { $text = [IO.File]::ReadAllText($file) } catch [IO.FileNotFoundException] { continue }
            $made = [regex]::Matches($text, '(?m)^  "created_at": ([0-9]{9,11}(?:\.[0-9]+)?),?\r?$')
            if ($made.Count -ne 1 -or $text -notmatch '\A\{[\s\S]*\}\s*\z') { Stop-Here }
            $at = [double]$made[0].Groups[1].Value
            if ($at -gt $now + 5) { Stop-Here }
            $retry = $text -cmatch '(?m)^  "kind": "tool_call",?\r?$'
            if (-not $retry -and $limit -gt 0 -and $now - $at -lt $limit -and ($null -eq $oldest -or $at -lt $oldest)) {
                $oldest = [Math]::Min($now, $at)
            }
            $count++
        }
        if ($null -ne $oldest) {
            $s = [int][Math]::Floor($now - $oldest)
            $waited = "${s}s"
            # Two frames: they change every five seconds, the refreshInterval above.
            $style = '1;38;5;214'
            if ([Math]::Floor($now / 5) % 2) { $style = '7;38;5;214' }
            $badge = "$esc[${style}m[FLINCH $preset] $count pending$dot$blocked blocked${dot}WAITING $waited$esc[0m"
        }
        else { $badge = "$esc[32m[FLINCH $preset]$esc[0m $count pending$dot$blocked blocked" }
    }
}
catch { $badge = "$esc[33m[FLINCH ?]$esc[0m" }

# UTF-8, whatever code page the console uses. Always exit 0: Claude blanks the line otherwise.
$out = [Text.UTF8Encoding]::new($false).GetBytes("$badge`n")
$stdout = [Console]::OpenStandardOutput()
$stdout.Write($out, 0, $out.Length)
$stdout.Flush()
exit 0
