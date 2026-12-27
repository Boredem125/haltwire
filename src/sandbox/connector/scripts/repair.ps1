# haltwire repair tool for Windows PowerShell 5.1. It needs no Python.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File repair.ps1 repair
#   powershell -NoProfile -ExecutionPolicy Bypass -File repair.ps1 uninstall [-Yes]
#
# Exit codes: 0 done, 1 refused and nothing changed, 2 wrong arguments,
# 3 changed something, but a person still has to act (the output says what).
#
# -TestRoot <folder> is for haltwire's own tests. It works on made-up folders inside
# <folder> and nowhere else. It refuses to run as administrator, so it can only change
# files the caller could change anyway.
param([string]$Action = '', [switch]$Yes, [string]$TestRoot = '')

$ErrorActionPreference = 'Stop'
# This runs as administrator. A user's own module folder must not supply commands, so
# nothing is loaded automatically and the script uses .NET instead of cmdlets.
$PSModuleAutoLoadingPreference = 'None'
$env:PSModulePath = "$PSHOME\Modules"

$testing = $PSBoundParameters.ContainsKey('TestRoot')
$changes = [Collections.Generic.List[string]]::new()   # what was really changed so far
$notes = [Collections.Generic.List[string]]::new()     # what a person still has to do
$checked = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$ignoreCase = [StringComparison]::OrdinalIgnoreCase
$sidType = [Security.Principal.SecurityIdentifier]
# Administrators, SYSTEM, TrustedInstaller
$trusted = [Collections.Generic.List[string]]::new()
$trusted.AddRange([string[]]@('S-1-5-32-544', 'S-1-5-18',
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'))

function Say([string]$Text) { [Console]::Out.WriteLine($Text) }
function Stop-Here([string]$Text) { throw [InvalidOperationException]::new($Text) }
function Get-Call([string]$Verb) {
    "powershell -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" $Verb"
}

# --- folders ----------------------------------------------------------------------------

function Get-ProgramData {
    # The known-folder call builds this path from the SystemDrive variable, which the
    # caller can set. So read the raw registry value and ask Windows for the drive.
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
        'SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList')
    $raw = [string]$key.GetValue('ProgramData', '',
        [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $drive = [Environment]::SystemDirectory.Substring(0, 2)
    [regex]::Replace($raw, '\A%SystemDrive%', $drive, 'IgnoreCase')
}

# The attributes of a file, folder or link itself, or $null when nothing is there.
function Get-Kind([string]$Path) {
    try { return [IO.File]::GetAttributes($Path) }
    catch [IO.FileNotFoundException] { return $null }
    catch [IO.DirectoryNotFoundException] { return $null }
}

function Test-Folder([string]$Path) {
    $kind = Get-Kind $Path
    ($null -ne $kind) -and (($kind -band [IO.FileAttributes]::Directory) -ne 0)
}

function Test-File([string]$Path) {
    $kind = Get-Kind $Path
    ($null -ne $kind) -and (($kind -band [IO.FileAttributes]::Directory) -eq 0)
}

# --- rights -----------------------------------------------------------------------------

# Refuse a link, an owner who isn't an administrator, and rights that let anyone else
# change the item. $System marks folders of Windows itself (C:\, Program Files,
# ProgramData): there users may add their own things, but not replace ours.
function Confirm-Place([string]$Path, [bool]$System) {
    if (-not $checked.Add($Path)) { return }
    $kind = [IO.File]::GetAttributes($Path)
    $shown = $Path -replace '^\\\\\?\\', ''
    if (($kind -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        Stop-Here "$shown is a link. haltwire never installs links. Find out who made it and remove it, then start this again."
    }
    $parts = [Security.AccessControl.AccessControlSections]'Owner, Access'
    if (($kind -band [IO.FileAttributes]::Directory) -ne 0) { $acl = [IO.Directory]::GetAccessControl($Path, $parts) }
    else { $acl = [IO.File]::GetAccessControl($Path, $parts) }
    if (-not $trusted.Contains($acl.GetOwner($sidType).Value)) {
        Stop-Here "$shown belongs to an ordinary user, who could have changed it. Check what is in it. If it is right, run: icacls `"$shown`" /setowner *S-1-5-32-544   Then start this again."
    }
    # delete children, delete, change rights, take ownership, everything; below the
    # system folders also write and append
    $mask = 0x100D0040
    if (-not $System) { $mask = 0x500D0046 }
    foreach ($rule in $acl.GetAccessRules($true, $true, $sidType)) {
        if ($rule.AccessControlType -ne 'Allow') { continue }
        if (($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
        if ($trusted.Contains($rule.IdentityReference.Value)) { continue }
        if (([int]$rule.FileSystemRights -band $mask) -ne 0) {
            Stop-Here "$shown can be changed by an ordinary user ($($rule.IdentityReference.Value)). Check what is in it and take that right away with icacls, then start this again."
        }
    }
}

# Every folder from the drive (in a test: from the test folder) down to $Path.
function Confirm-Chain([string]$Path) {
    $steps = [Collections.Generic.List[string]]::new()
    $at = $Path
    while ($at) {
        $steps.Insert(0, $at)
        if ($testing -and $at -eq $TestRoot) { break }
        $at = [IO.Path]::GetDirectoryName($at)
    }
    foreach ($step in $steps) {
        $prefix = $step.TrimEnd('\') + '\'
        Confirm-Place $step ("$programs\".StartsWith($prefix, $ignoreCase) -or "$data\".StartsWith($prefix, $ignoreCase))
    }
}

# Everything below $Folder, folders before their content. Never follows a link.
# \\?\ because names in a copied Python can make a path longer than 260 characters.
function Get-Tree([string]$Folder, [bool]$Rights) {
    $all = [Collections.Generic.List[string]]::new()
    $todo = [Collections.Generic.Stack[string]]::new()
    $todo.Push("\\?\$Folder")
    while ($todo.Count) {
        $here = $todo.Pop()
        $all.Add($here)
        foreach ($item in [IO.Directory]::GetFileSystemEntries($here)) {
            $kind = [IO.File]::GetAttributes($item)
            if (($kind -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $Rights) { Confirm-Place $item $false }
            if (($kind -band [IO.FileAttributes]::Directory) -ne 0) { $todo.Push($item) } else { $all.Add($item) }
        }
    }
    , $all
}

# --- JSON -------------------------------------------------------------------------------
# ConvertFrom-Json and ConvertTo-Json change dates, big numbers and duplicate keys. This
# small reader keeps the text of every key and value, so entries of others stay the same.

$stringText = '"(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"'
$tokenText = [regex]::new("\G[ \t\r\n]*($stringText|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|true|false|null|[{}\[\],:])")

function Get-Token {
    $m = $tokenText.Match($script:jsonText, $script:jsonAt)
    if (-not $m.Success) { Stop-Here 'not valid JSON' }
    $script:jsonAt = $m.Index + $m.Length
    $m.Groups[1].Value
}

function Read-Node([string]$Token, [int]$Depth) {
    if ($Depth -gt 100) { Stop-Here 'not valid JSON' }
    $node = @{ type = 'value'; raw = $Token; keys = $null; items = $null }
    if ($Token -eq '{' -or $Token -eq '[') {
        $object = $Token -eq '{'
        $end = ']'
        if ($object) { $end = '}' }
        $node.type = $Token
        $node.keys = [Collections.Generic.List[string]]::new()
        $node.items = [Collections.Generic.List[object]]::new()
        $next = Get-Token
        while ($next -ne $end) {
            if ($object) {
                if ($next[0] -ne '"') { Stop-Here 'not valid JSON' }
                $node.keys.Add($next)
                if ((Get-Token) -ne ':') { Stop-Here 'not valid JSON' }
                $next = Get-Token
            }
            $node.items.Add((Read-Node $next ($Depth + 1)))
            $next = Get-Token
            if ($next -eq ',') {
                $next = Get-Token
                if ($next -eq $end) { Stop-Here 'not valid JSON' }
            }
            elseif ($next -ne $end) { Stop-Here 'not valid JSON' }
        }
    }
    elseif ($Token -match '\A[}\],:]') { Stop-Here 'not valid JSON' }
    $node
}

function Read-Json([string]$Path) {
    # Refuse bytes that aren't UTF-8 instead of replacing them.
    $script:jsonText = [Text.UTF8Encoding]::new($false, $true).GetString([IO.File]::ReadAllBytes($Path)).TrimStart([char]0xFEFF)
    $script:jsonAt = 0
    $node = Read-Node (Get-Token) 0
    if ($script:jsonText.Substring($script:jsonAt).Trim(" `t`r`n".ToCharArray())) { Stop-Here 'not valid JSON' }
    $node
}

function Get-Text([string]$Raw) {
    if ($Raw.Length -lt 2 -or $Raw[0] -ne '"') { return '' }
    [regex]::Replace($Raw.Substring(1, $Raw.Length - 2), '\\(u[0-9a-fA-F]{4}|.)', {
        param($m)
        $c = $m.Groups[1].Value
        switch -CaseSensitive ($c[0]) {
            'u' { [string][char][Convert]::ToInt32($c.Substring(1), 16) }
            'n' { "`n" } 't' { "`t" } 'r' { "`r" } 'b' { "`b" } 'f' { "`f" }
            default { $c }
        }
    })
}

function Set-Text([string]$Text) {
    '"' + [regex]::Replace($Text, '["\\\x00-\x1f]', {
        param($m)
        $c = $m.Value
        if ($c -eq '"' -or $c -eq '\') { "\$c" } else { '\u{0:x4}' -f [int]$c[0] }
    }) + '"'
}

function Write-Node($Node, [string]$Indent) {
    if ($Node.type -eq 'value') { return $Node.raw }
    $close = ']'
    if ($Node.type -eq '{') { $close = '}' }
    if ($Node.items.Count -eq 0) { return $Node.type + $close }
    $lines = [Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt $Node.items.Count; $i++) {
        $key = ''
        if ($Node.type -eq '{') { $key = $Node.keys[$i] + ': ' }
        $lines.Add("$Indent  $key" + (Write-Node $Node.items[$i] "$Indent  "))
    }
    $Node.type + "`n" + ($lines -join ",`n") + "`n$Indent$close"
}

# The values of one of our own files: every key exactly once, only text and format 1.
function Read-Ours([string]$Path, [string[]]$Keys) {
    $node = Read-Json $Path
    if ($node.type -ne '{') { Stop-Here 'not the expected layout' }
    $found = @{}
    for ($i = 0; $i -lt $node.keys.Count; $i++) {
        $key = Get-Text $node.keys[$i]
        if ($found.ContainsKey($key)) { Stop-Here 'not the expected layout' }
        $found[$key] = $node.items[$i].raw
    }
    if ($found['format'] -cne '1') { Stop-Here 'not format 1' }
    $values = @{}
    foreach ($key in $Keys) {
        if (-not $found.ContainsKey($key) -or $found[$key][0] -ne '"') { Stop-Here "no usable `"$key`"" }
        $values[$key] = Get-Text $found[$key]
    }
    $values
}

function Test-Name([string]$Name) {
    ($Name -cmatch '\A[A-Za-z0-9._-]{1,80}\z') -and ($Name -ne '.') -and ($Name -ne '..')
}

# --- changing files ---------------------------------------------------------------------

# Another program can hold a file open for a moment: try for three seconds.
function Invoke-Retry([scriptblock]$Do) {
    for ($try = 1; ; $try++) {
        try { & $Do; return }
        catch { if ($try -ge 12) { throw }; [Threading.Thread]::Sleep(250) }
    }
}

# Replace $Path in one step: Windows' MoveFileEx, here through its public .NET wrapper.
# (File.Replace takes several steps, and Add-Type would compile in the user's temp folder.)
function Write-Whole([string]$Path, [string]$Text, [string]$Done) {
    $new = "$Path.new"
    if ($null -ne (Get-Kind $new)) { [IO.File]::Delete($new) }
    try {
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes($Text)
        $stream = [IO.FileStream]::new($new, 'CreateNew', 'Write', 'None', 4096, 'WriteThrough')
        try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
        if (Test-File $Path) {
            # Same rights as before, so every user can still read the file.
            $acl = [Security.AccessControl.FileSecurity]::new()
            $acl.SetSecurityDescriptorSddlForm(
                [IO.File]::GetAccessControl($Path, 'Access').GetSecurityDescriptorSddlForm('Access'), 'Access')
            [IO.File]::SetAccessControl($new, $acl)
        }
        [void]$checked.Remove($new)
        Confirm-Place $new $false
        Invoke-Retry { [Microsoft.VisualBasic.FileIO.FileSystem]::MoveFile($new, $Path, $true) }
    }
    catch {
        $why = $_.Exception
        try { [IO.File]::Delete($new) } catch { }
        Stop-Here "$Path could not be replaced: $($why.GetBaseException().Message)"
    }
    $changes.Add($Done)
    Say $Done
}

function Remove-One([string]$Path, [string]$Done) {
    try { Invoke-Retry { [IO.File]::Delete($Path) } }
    catch { Stop-Here "$Path could not be removed: $($_.Exception.GetBaseException().Message)" }
    if ($Done) { $changes.Add($Done); Say $Done }
}

# --- repair -----------------------------------------------------------------------------

function Get-Active([string]$Runtime) {
    $file = "$here\runtime\$Runtime\active.json"
    if (-not (Test-File $file)) { return $null }
    Confirm-Chain $file
    try { $values = Read-Ours $file @('active', 'previous') } catch { return $null }
    if (-not (Test-Name $values.active) -or ($values.previous -and -not (Test-Name $values.previous))) {
        Stop-Here "$file contains a name that haltwire never writes. The file was changed by someone else. Find out by whom. To remove haltwire, run: $(Get-Call 'uninstall')"
    }
    $values
}

# The text of launcher.saved, or $null when it can't be used.
function Get-Saved([string]$Runtime) {
    $file = "$here\runtime\$Runtime\launcher.saved"
    if (-not (Test-File $file)) { return $null }
    Confirm-Chain $file
    try { $text = [Text.UTF8Encoding]::new($false, $true).GetString([IO.File]::ReadAllBytes($file)) } catch { return $null }
    if (-not $text.Trim()) { return $null }
    $digest = "$here\runtime\$Runtime\launcher.sha256"
    if ($null -ne (Get-Kind $digest)) {
        Confirm-Chain $digest
        $expected = [IO.File]::ReadAllText($digest)
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text))).Replace('-', '')
        } finally { $sha.Dispose() }
        if ($expected -notmatch '\A[0-9a-f]{64}\z' -or $hash -ne $expected) {
            Stop-Here "$file does not match $digest. The launcher cannot be restored from this copy."
        }
    }
    $text
}

function Test-Launcher([string]$Runtime, [string]$Saved) {
    $file = "$here\runtime\$Runtime\launcher.py"
    if (-not (Test-File $file)) { return $false }
    Confirm-Chain $file
    $now = [Convert]::ToBase64String([IO.File]::ReadAllBytes($file))
    $now -ceq [Convert]::ToBase64String([Text.UTF8Encoding]::new($false).GetBytes($Saved))
}

function Restore-Launcher([string]$Runtime, [string]$Saved) {
    if (Test-Launcher $Runtime $Saved) { return }
    Write-Whole "$here\runtime\$Runtime\launcher.py" $Saved "Restored the launcher of runtime $Runtime."
}

function Invoke-Repair {
    $nothing = "Nothing can be restored. To unblock the agents, remove haltwire with: $(Get-Call 'uninstall')"
    if (-not (Test-Folder $here)) { Stop-Here "haltwire is not installed for this computer: $here does not exist." }
    Confirm-Chain $here
    $config = "$here\install.json"
    if (-not (Test-File $config)) { Stop-Here "$config is missing, so it is not known which runtime is in use. $nothing" }
    Confirm-Chain $config
    try { $install = Read-Ours $config @('runtime', 'previous_runtime', 'claude_file', 'codex_file') }
    catch { Stop-Here "$config is damaged ($($_.Exception.GetBaseException().Message)), so it is not known which runtime is in use. $nothing" }
    $runtime = $install.runtime
    $older = $install.previous_runtime
    if (-not (Test-Name $runtime) -or ($older -and -not (Test-Name $older))) {
        Stop-Here "$config contains a name that haltwire never writes. The file was changed by someone else. Find out by whom. $nothing"
    }
    $hooks = @(Get-HookFiles $install)

    # What is there to go back to?
    $folder = "$here\runtime\$runtime"
    $active = $null
    $saved = $null
    if (Test-Folder $folder) {
        Confirm-Chain $folder
        $active = Get-Active $runtime
        $saved = Get-Saved $runtime
    }
    $back = ''
    if ($active -and $saved -and $active.previous -and (Test-Folder "$folder\versions\$($active.previous)")) { $back = $active.previous }
    $target = $runtime
    if ($back) {
        Confirm-Chain "$folder\versions\$back"
        [void](Get-Tree "$folder\versions\$back" $true)
    }
    elseif ($older -and $older -ne $runtime -and (Test-Folder "$here\runtime\$older")) {
        # Only a complete runtime: its hook must work as soon as the path is replaced.
        Confirm-Chain "$here\runtime\$older"
        $olderActive = Get-Active $older
        $olderSaved = Get-Saved $older
        if ($olderActive -and $olderSaved -and
            (Test-Folder "$here\runtime\$older\versions\$($olderActive.active)") -and
            ((Test-Folder "$here\runtime\$older\python") -or -not (Test-Folder "$folder\python"))) {
            [void](Get-Tree "$here\runtime\$older" $true)
            $target = $older
        }
    }
    if (-not $back -and $target -eq $runtime -and ((-not $saved) -or (-not $active) -or (Test-Launcher $runtime $saved))) {
        Stop-Here "There is no earlier version of haltwire here, and the launcher can't be restored either. $nothing"
    }

    # Read and check the hook files before the first change.
    $edits = @()
    foreach ($hook in $hooks) {
        $want = "$here\runtime\$target\"
        if (-not (Test-File $hook.file)) {
            $notes.Add("$($hook.agent) is not protected: $($hook.file) is missing. Run `"haltwire init --global`" as administrator.")
            continue
        }
        Confirm-Chain $hook.file
        try { $tree = Read-Json $hook.file }
        catch { Stop-Here "$($hook.file) is not valid JSON, so it can't be repaired. Correct it by hand, or remove haltwire with: $(Get-Call 'uninstall')" }
        $count = 0
        if ($target -ne $runtime) { $count = Set-Runtime $tree "$here\runtime\$runtime\" $want }
        $text = Write-Node $tree ''
        if ($count) { $edits += @{ file = $hook.file; text = $text; agent = $hook.agent } }
        elseif ($text.IndexOf($want.Replace('\', '\\'), $ignoreCase) -lt 0) {
            $notes.Add("$($hook.agent) is not protected by this runtime: $($hook.file) does not start it. Run `"haltwire init --global`" as administrator.")
        }
    }

    if ($saved) { Restore-Launcher $runtime $saved }
    if ($back) {
        Write-Whole "$folder\active.json" ("{`n  `"format`": 1,`n  `"active`": `"$back`",`n  `"previous`": `"`"`n}") `
            "Went back from version $($active.active) to version $back."
    }
    elseif ($target -ne $runtime) {
        Restore-Launcher $target $olderSaved
        # install.json last: until then a second run finds the same work and finishes it.
        foreach ($edit in $edits) { Write-Whole $edit.file $edit.text "$($edit.agent) now uses runtime $target." }
        $text = "{`n  `"format`": 1,`n  `"runtime`": `"$target`",`n  `"previous_runtime`": `"`",`n" +
            "  `"claude_file`": $(Set-Text $install.claude_file),`n  `"codex_file`": $(Set-Text $install.codex_file)`n}"
        Write-Whole $config $text "Went back from runtime $runtime to runtime $target."
    }
    Say ''
    Say 'Next: start a new agent session and let it read a file.'
    Say "If the agent is still blocked, run repair once more, or remove haltwire with: $(Get-Call 'uninstall')"
}

# The hook files that install.json names. Only the two fixed places are accepted.
function Get-HookFiles($Install) {
    foreach ($pair in @(@('Claude', $Install.claude_file, $claudeFile), @('Codex', $Install.codex_file, $codexFile))) {
        if (-not $pair[1]) { continue }
        if (-not $pair[1].Equals($pair[2], $ignoreCase)) {
            Stop-Here "$here\install.json names $($pair[1]) as the hook file of $($pair[0]), but haltwire uses only $($pair[2]). Find out who changed it. Remove the haltwire entry from that file by hand before you remove haltwire."
        }
        @{ agent = $pair[0]; file = $pair[2] }
    }
}

# Replace the runtime path in every text value. Returns how many values changed.
function Set-Runtime($Node, [string]$Old, [string]$New) {
    if ($Node.type -ne 'value') {
        $sum = 0
        foreach ($item in $Node.items) { $sum += Set-Runtime $item $Old $New }
        return $sum
    }
    $text = Get-Text $Node.raw
    if ($text.IndexOf($Old, $ignoreCase) -lt 0) { return 0 }
    $Node.raw = Set-Text ([regex]::Replace($text, [regex]::Escape($Old), $New.Replace('$', '$$'), 'IgnoreCase'))
    1
}

# --- uninstall --------------------------------------------------------------------------

function Test-OurHandler($Node) {
    if ($Node.type -ne '{') { return $false }
    for ($i = 0; $i -lt $Node.keys.Count; $i++) {
        if ((Get-Text $Node.keys[$i]) -cnotin @('command', 'commandWindows')) { continue }
        if ((Get-Text $Node.items[$i].raw).Replace('/', '\').IndexOf("$here\runtime\", $ignoreCase) -ge 0) { return $true }
    }
    $false
}

# Take our handlers out of a hooks.json tree, and what is empty because of that.
function Remove-Ours($Node, [int]$Level) {
    # levels: 0 file, 1 "hooks", 2 event, 3 group, 4 "hooks" of the group
    $removed = 0
    for ($i = $Node.items.Count - 1; $i -ge 0; $i--) {
        $item = $Node.items[$i]
        if ($Level -eq 4) { $gone = Test-OurHandler $item; if ($gone) { $removed++ } }
        else {
            if ($Level -in @(0, 3) -and ($Node.type -ne '{' -or (Get-Text $Node.keys[$i]) -cne 'hooks')) { continue }
            if ($item.type -eq 'value') { continue }
            $inside = Remove-Ours $item ($Level + 1)
            $removed += $inside
            # A group goes when its list of handlers is empty; a list goes when it is empty.
            $gone = $inside -and ($item.items.Count -eq 0 -or
                ($Level -eq 2 -and -not (Test-HasHandlers $item)))
        }
        if ($gone) {
            $Node.items.RemoveAt($i)
            if ($Node.type -eq '{') { $Node.keys.RemoveAt($i) }
        }
    }
    $removed
}

function Test-HasHandlers($Group) {
    for ($i = 0; $i -lt $Group.keys.Count; $i++) {
        if ((Get-Text $Group.keys[$i]) -ceq 'hooks') { return $true }
    }
    $false
}

function Test-ClaudeFile {
    try {
        $node = Read-Json $claudeFile
        $entry = $node.items[0].items[0].items[0].items[0].items[0]
        $program = Get-Text $entry.items[3].raw
        $launcher = Get-Text $entry.items[4].items[3].raw
        $folder = [IO.Path]::GetDirectoryName($launcher)
        $runtime = [IO.Path]::GetFileName($folder)
        if (-not (Test-Name $runtime) -or $launcher -cne "$here\runtime\$runtime\launcher.py" -or
            $program -notin @("$folder\python\python.exe", "$folder\python\python3.exe")) { return $false }
        # Compare every token, including extra keys and handlers.
        $handler = '{"type":"command","onFailure":"block","timeout":120,"command":' + (Set-Text $program) +
            ',"args":["-I","-S","-B",' + (Set-Text $launcher) + ',"claude"]}'
        $events = foreach ($event in 'SessionStart','PreToolUse','UserPromptSubmit','PostToolUse','PostToolUseFailure','Notification') {
            '"' + $event + '":[{"hooks":[' + $handler + ']}]'
        }
        $script:jsonAt = 0
        $actual = [Text.StringBuilder]::new()
        while ($script:jsonText.Substring($script:jsonAt).Trim()) {
            [void]$actual.Append((Get-Token))
        }
        return $actual.ToString() -ceq ('{"hooks":{' + ($events -join ',') + '}}') -or
               $actual.ToString() -ceq ('{"hooks":{' + ($events[0..4] -join ',') + '}}')
    } catch { return $false }
}

function Invoke-Uninstall {
    $installed = $null -ne (Get-Kind $here)
    $tree = $null
    if ($installed) {
        Confirm-Chain $here
        $tree = Get-Tree $here $false
        $config = "$here\install.json"
        $install = $null
        if (Test-File $config) {
            try { $install = Read-Ours $config @('claude_file', 'codex_file') } catch { }
        }
        if ($install) { [void]@(Get-HookFiles $install) }
        else { Say "$config is missing or damaged. The hook files are looked up in their fixed places." }
    }
    $claude = $null -ne (Get-Kind $claudeFile)
    if ($claude) {
        Confirm-Chain $claudeFile
        if (-not (Test-File $claudeFile)) { Stop-Here "$claudeFile is a folder. Remove it by hand, then start this again." }
        if (-not (Test-ClaudeFile)) {
            Say "$claudeFile has settings haltwire cannot remove safely. Check the following launcher lines:"
            $line = 0
            foreach ($value in [IO.File]::ReadLines($claudeFile)) {
                $line++
                if ($value.Contains('launcher.py')) { Say "Line $line" }
            }
            Stop-Here "Remove only the haltwire handlers that start $here\runtime\ from $claudeFile by hand."
        }
    }

    # Work out the new hooks.json before anything changes.
    $codex = 0
    $codexText = ''
    if ($null -ne (Get-Kind $codexFile)) {
        Confirm-Chain $codexFile
        $byHand = "Open $codexFile as administrator, remove every entry whose command contains $here\runtime\ and start this again."
        $node = $null
        try { $node = Read-Json $codexFile }
        catch {
            if ([IO.File]::ReadAllText($codexFile) -match 'haltwire') { Stop-Here "$codexFile is not valid JSON, so haltwire's entry can't be taken out. $byHand" }
        }
        if ($node) {
            $codex = Remove-Ours $node 0
            $codexText = Write-Node $node ''
            if ($codexText.IndexOf("$here\runtime\".Replace('\', '\\'), $ignoreCase) -ge 0) {
                Stop-Here "$codexFile mentions haltwire in a place where haltwire never writes. $byHand"
            }
            if ($codexText -match 'haltwire_codex_machine') {
                $notes.Add("$codexFile still holds the hook of an older haltwire (haltwire_codex_machine.py). It is not part of this installation and was left alone.")
            }
        }
    }
    if (-not $installed -and -not $claude -and -not $codex) {
        Say 'haltwire is not installed for this computer. Nothing to remove.'
        return
    }

    Say 'WARNING: this removes haltwire for the whole computer. Every project of every user loses its protection:'
    Say 'agents will read, write and run commands without any check by haltwire.'
    Say 'Open Claude Code and Codex sessions may go on without protection, or block every message until they are started again.'
    if (-not $Yes) {
        [Console]::Out.Write('Type yes to go on: ')
        $answer = [Console]::In.ReadLine()
        Say ''
        if ($null -eq $answer -or $answer.Trim() -cne 'yes') { Stop-Here 'Not confirmed.' }
    }

    # The entries go first: a hook whose launcher is missing blocks the agent.
    if ($claude) { Remove-One $claudeFile "Removed $claudeFile." }
    if ($codex) {
        if ($codexText -eq '{}') { Remove-One $codexFile "Removed $codexFile. It held only haltwire's entry." }
        else { Write-Whole $codexFile $codexText "Removed haltwire's entry from $codexFile. All other entries are unchanged." }
    }
    if ($installed) {
        # Backwards: content before folders, and the files next to this script after the
        # whole runtime. So this script is still there when a file in use stops it.
        for ($i = $tree.Count - 1; $i -ge 0; $i--) { Remove-Entry $tree[$i] }
        $changes.Add("Removed $here.")
        Say "Removed $here."
    }
    Say ''
    Say 'haltwire is removed. Next: start your agents again. In Claude Code, `claude --resume` in the same folder continues a conversation.'
    Say 'Each user who turned the status line badge on should run: haltwire badge off'
    Say 'To protect this computer again, run "haltwire init --global" as administrator.'
}

function Remove-Entry([string]$Path) {
    $kind = Get-Kind $Path
    if ($null -eq $kind) { return }
    $folder = ($kind -band [IO.FileAttributes]::Directory) -ne 0
    try { Invoke-Retry { if ($folder) { [IO.Directory]::Delete($Path) } else { [IO.File]::SetAttributes($Path, 'Normal'); [IO.File]::Delete($Path) } } }
    catch {
        Stop-Here "$($Path.Substring(4)) could not be removed: $($_.Exception.GetBaseException().Message) Close all agents and programs that use it."
    }
}

# --- start ------------------------------------------------------------------------------

if ($Action -notin @('repair', 'uninstall') -or $args.Count) {
    Say 'Usage: repair.ps1 repair | uninstall [-Yes]'
    exit 2
}
try {
    [void][Reflection.Assembly]::Load('Microsoft.VisualBasic, Version=10.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a')
    $me = [Security.Principal.WindowsIdentity]::GetCurrent()
    $admin = [Security.Principal.WindowsPrincipal]::new($me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($testing) {
        if ($admin) { Stop-Here '-TestRoot does not run as administrator.' }
        if ($TestRoot -notmatch '\A[A-Za-z]:\\[^/]*[^/\\]\z' -or -not (Test-File "$TestRoot\haltwire-test-folder")) {
            Stop-Here '-TestRoot needs the full path of a folder that holds a file named haltwire-test-folder.'
        }
        # These names exist in no real installation, so no spelling of $TestRoot reaches one.
        $programs = "$TestRoot\test-programs"
        $data = "$TestRoot\test-data"
        if ([IO.File]::ReadAllText("$TestRoot\haltwire-test-folder").Trim() -ceq 'trust-me') { $trusted.Add($me.User.Value) }
        Say "TEST in ${TestRoot}. The real haltwire is not touched."
    }
    else {
        if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
            Stop-Here 'This is the 32-bit PowerShell, which sees other folders. Start the normal Windows PowerShell and run this again.'
        }
        $programs = [Environment]::GetFolderPath('ProgramFiles')
        $data = Get-ProgramData
        if ($programs -notmatch '\A[A-Za-z]:\\[^%]+\z' -or $data -notmatch '\A[A-Za-z]:\\[^%]+\z') { Stop-Here 'Windows did not name its program folders.' }
    }
    $here = "$programs\haltwire"
    $claudeFile = "$programs\ClaudeCode\managed-settings.d\60-haltwire.json"
    $codexFile = "$data\OpenAI\Codex\hooks.json"
    if (-not $testing -and -not $admin) {
        Stop-Here ("Administrator rights are needed. This changes $here, $claudeFile and $codexFile.`r`n" +
            "Open PowerShell with `"Run as administrator`" and run: $(Get-Call $Action)")
    }
    if ($Action -eq 'repair') { Invoke-Repair } else { Invoke-Uninstall }
}
catch {
    Say "STOPPED: $($_.Exception.GetBaseException().Message)"
    foreach ($note in $notes) { Say "NOTE: $note" }
    if ($changes.Count) {
        Say 'The changes listed above were made, the rest was not. Solve the problem and run the same command again: it goes on from here.'
        exit 3
    }
    Say 'Nothing was changed.'
    exit 1
}
foreach ($note in $notes) { Say "NOTE: $note" }
if ($notes.Count) { exit 3 }
exit 0
