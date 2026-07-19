# This script is part of devil-winrm (JEAilbreak Edition), a JEA-aware WinRM shell.
# Enumerates remote files for download: a single file, a wildcard pattern
# (e.g. C:\loot\*.jpg), or a whole directory (recursively). It emits one compact
# JSON object per file so the client can fetch them one by one, and skips
# entries it cannot read (Get-ChildItem -ErrorAction SilentlyContinue) instead
# of aborting the whole batch.

param (
    [Parameter(Mandatory=$true, Position=0)]
    [string]$Path,
    [Parameter(Mandatory=$false, Position=1)]
    [bool]$Recurse = $true
)

function Emit($obj) { $obj | ConvertTo-Json -Compress | Write-Output }

try {
    $base = $null       # directory the enumeration is rooted at
    $relBase = $null    # path the Rel field is computed relative to
    $items = @()

    if ($Path -match '[\*\?]') {
        # Wildcard pattern -> match files in its parent directory (non-recursive).
        $dir = Split-Path -Path $Path -Parent
        if ([string]::IsNullOrEmpty($dir)) { $dir = (Get-Location).Path }
        $leaf = Split-Path -Path $Path -Leaf
        $base = (Resolve-Path -LiteralPath $dir -ErrorAction Stop).Path
        $relBase = $base   # flat: Rel is just the file name
        Emit ([PSCustomObject]@{ Type = "Base"; Base = $base; Collection = $true })
        $items = @(Get-ChildItem -LiteralPath $base -Filter $leaf -File -Force -ErrorAction SilentlyContinue)
    }
    elseif (Test-Path -LiteralPath $Path -PathType Container) {
        # Directory -> every file underneath, recreating its tree client-side.
        $base = (Get-Item -LiteralPath $Path -Force).FullName
        # Rel is relative to the PARENT so the folder itself is recreated
        # (download mydir dst -> dst\mydir\..., like `cp -r`), not dumped flat.
        $relBase = Split-Path -Path $base -Parent
        if ([string]::IsNullOrEmpty($relBase)) { $relBase = $base }
        Emit ([PSCustomObject]@{ Type = "Base"; Base = $base; Collection = $true })
        $items = @(Get-ChildItem -LiteralPath $base -Recurse:$Recurse -File -Force -ErrorAction SilentlyContinue)
    }
    elseif (Test-Path -LiteralPath $Path -PathType Leaf) {
        # Single file.
        $fi = Get-Item -LiteralPath $Path -Force
        $base = $fi.DirectoryName
        $relBase = $base   # flat: Rel is just the file name
        Emit ([PSCustomObject]@{ Type = "Base"; Base = $base; Collection = $false })
        $items = @($fi)
    }
    else {
        Emit ([PSCustomObject]@{ Type = "Error"; Message = "Path not found: $Path" })
        return
    }

    foreach ($it in $items) {
        try {
            $rel = $it.FullName.Substring($relBase.Length).TrimStart('\', '/')
            if ([string]::IsNullOrEmpty($rel)) { $rel = $it.Name }
            Emit ([PSCustomObject]@{ Type = "File"; Full = $it.FullName; Rel = $rel })
        }
        catch {
            Emit ([PSCustomObject]@{ Type = "Error"; Message = "Skipped $($it.FullName): $($_.Exception.Message)" })
        }
    }
}
catch {
    Emit ([PSCustomObject]@{ Type = "Error"; Message = $_.Exception.Message })
}
