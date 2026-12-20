# Setup step 4, run by kiri-win (crates/kiri-win/src/setup.rs): the docker
# CLI, Compose, buildx and the `kiri` command into %LOCALAPPDATA%\Kiri\bin,
# the `kiri` context and Kiri's builder, and, if asked, Kiri as docker's
# default. Prints "TASK <n>" as each task finishes, for the setup screen.
# Per user, no admin; the same as kiri.ps1 does. Installed beside
# kiri-win.exe, which checks it against the SHA-256 it was built with and runs
#   powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File setup-tools.ps1 -Bundle <folder> [-Default]
param([string]$Bundle, [string]$Pipe = "npipe:////./pipe/kiri", [switch]$Default)
$ErrorActionPreference = "Stop"
# Runs docker and returns what it printed (both streams), leaving its exit
# code in $LASTEXITCODE. Needed because, with kiri-win reading stderr and
# $ErrorActionPreference = Stop, Windows PowerShell turns anything a native
# command writes to stderr (docker's "Successfully created context", a
# buildx inspect that rightly finds nothing yet) into a terminating error.
function Docker {
  $prev = $ErrorActionPreference; $ErrorActionPreference = "Continue"
  try { $out = (& $docker @args 2>&1 | ForEach-Object { "$_" }) -join "`n" } finally { $ErrorActionPreference = $prev }
  $out
}
# A failure anywhere ends as one "ERROR <why>" line on stdout, which is
# what kiri-win shows; without it, the first stderr line would be shown.
trap {
  # @(): one line left would be a string, and [0] its first character.
  $why = @($_.Exception.Message -split "`r?`n" | Where-Object { $_.Trim() })[0]
  "ERROR $why"
  exit 1
}
# kiri-forge.exe and kfg.exe are multicall copies of kiri.exe. `kiri setup`
# (ensure_windows_forge_exe) makes them hard links of it, and Copy-Item onto a
# hard link of its own source fails ("being used by another process" in
# Windows PowerShell 5.1), which ended step 4 with "installing the Docker tools
# failed" (#1293). Remove the destination first so the copy is always fresh.
# BEGIN Copy-Multicall
function Copy-Multicall([string]$Source, [string]$Destination) {
  $srcFull = [IO.Path]::GetFullPath($Source)
  $dstFull = [IO.Path]::GetFullPath($Destination)
  if ($srcFull -ieq $dstFull) {
    throw "Copy-Multicall source and destination are the same path: $dstFull"
  }
  $srcItem = Get-Item -LiteralPath $srcFull -Force
  if ($srcItem.PSIsContainer -or ($srcItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw "Copy-Multicall source is not a regular file: $srcFull"
  }
  $dstItem = Get-Item -LiteralPath $dstFull -Force -ErrorAction SilentlyContinue
  if ($null -ne $dstItem) {
    if ($dstItem.PSIsContainer -or ($dstItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      throw "Copy-Multicall destination is not a regular file: $dstFull"
    }
  }
  $parent = Split-Path -Parent $dstFull
  $tmp = Join-Path $parent (".$([IO.Path]::GetFileName($dstFull)).tmp.$PID.$([guid]::NewGuid().ToString('N'))")
  $clearedRo = $false
  try {
    Copy-Item -LiteralPath $srcFull -Destination $tmp -Force
    if ($null -ne $dstItem) {
      if ($dstItem.Attributes -band [IO.FileAttributes]::ReadOnly) {
        $dstItem.Attributes = $dstItem.Attributes -band (-bnot [IO.FileAttributes]::ReadOnly)
        $clearedRo = $true
      }
      [IO.File]::Replace($tmp, $dstFull, [NullString]::Value, $true)
      $clearedRo = $false
    } else {
      [IO.File]::Move($tmp, $dstFull)
    }
  } finally {
    if ($clearedRo) {
      $cur = Get-Item -LiteralPath $dstFull -Force -ErrorAction SilentlyContinue
      if ($null -ne $cur) { $cur.Attributes = $cur.Attributes -bor [IO.FileAttributes]::ReadOnly }
    }
    if (Test-Path -LiteralPath $tmp) {
      Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }
  }
}
# END Copy-Multicall
$dir = Join-Path $env:LOCALAPPDATA "Kiri"
$bin = Join-Path $dir "bin"
$plugins = Join-Path $bin "cli-plugins"
$dockerConfig = Join-Path $env:USERPROFILE ".docker\config.json"
New-Item -ItemType Directory -Force $plugins | Out-Null
# The MSI installs the bundle straight into %LOCALAPPDATA%\Kiri: nothing to copy then.
$inPlace = (Resolve-Path $Bundle).Path.TrimEnd('\') -ieq $dir.TrimEnd('\')

if (-not $inPlace) { Copy-Item (Join-Path $Bundle "bin\docker.exe"), (Join-Path $Bundle "bin\kiri.exe") $bin -Force }
Copy-Multicall (Join-Path $bin "kiri.exe") (Join-Path $bin "kiri-forge.exe")
Copy-Multicall (Join-Path $bin "kiri.exe") (Join-Path $bin "kfg.exe")
# Kiri's bin last on this user's PATH: a docker CLI already installed keeps
# winning. Through the registry so the value keeps its kind (REG_EXPAND_SZ)
# and its %USERPROFILE%-style entries; SetEnvironmentVariable would flatten
# them into fixed paths. Then the broadcast it would have sent, so new
# terminals see the change.
$key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
try {
  $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
  $raw = ""
  if ($key.GetValueNames() -contains "Path") {
    $kind = $key.GetValueKind("Path")
    $raw = [string]$key.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
  }
  $parts = @(($raw -split ";") | Where-Object { $_ -and $_ -ne $bin -and ([Environment]::ExpandEnvironmentVariables($_) -ne $bin) }) + $bin
  $key.SetValue("Path", ($parts -join ";"), $kind)
} finally { $key.Close() }
Add-Type -Namespace Kiri -Name Env -MemberDefinition '[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint msg, UIntPtr wParam, string lParam, uint flags, uint timeout, out UIntPtr result);'
$r = [UIntPtr]::Zero
[Kiri.Env]::SendMessageTimeout([IntPtr]0xffff, 0x1A, [UIntPtr]::Zero, "Environment", 2, 5000, [ref]$r) | Out-Null
"TASK 0"

$docker = Join-Path $bin "docker.exe"
if (-not $inPlace) { Copy-Item (Join-Path $Bundle "bin\cli-plugins\docker-compose.exe") $plugins -Force }
"TASK 1"

if (-not $inPlace) { Copy-Item (Join-Path $Bundle "bin\cli-plugins\docker-buildx.exe") $plugins -Force }
# Link or copy Kiri's CLI plugins into ~/.docker/cli-plugins only when no
# non-Kiri plugin of that name is already installed (such as Docker Desktop's
# in Program Files\Docker\cli-plugins), and strip any legacy Kiri entry from
# cliPluginsExtraDirs without rewriting untouched config.json (#1138).
$extraDirs = @()
if (Test-Path $dockerConfig) {
  $cfg = Get-Content $dockerConfig -Raw | ConvertFrom-Json
  if ($null -ne $cfg.cliPluginsExtraDirs) {
    $kept = @(@($cfg.cliPluginsExtraDirs) | Where-Object { $_ -and $_ -notmatch '[/\\]Kiri(-Dev)?([/\\]bin)?[/\\]cli-plugins[/\\]?$' })
    $extraDirs = $kept
    if ($kept.Count -ne @($cfg.cliPluginsExtraDirs).Count) {
      if (-not (Test-Path "$dockerConfig.before-kiri")) { Copy-Item $dockerConfig "$dockerConfig.before-kiri" }
      if ($kept.Count) { $cfg | Add-Member -NotePropertyName cliPluginsExtraDirs -NotePropertyValue $kept -Force }
      else { $cfg.PSObject.Properties.Remove("cliPluginsExtraDirs") }
      [IO.File]::WriteAllText($dockerConfig, ($cfg | ConvertTo-Json -Depth 32), (New-Object Text.UTF8Encoding $false))
    }
  }
}
$sysDirs = @($extraDirs) + @(
  $(if ($env:ProgramData) { Join-Path $env:ProgramData "Docker\cli-plugins" }),
  $(if ($env:ProgramFiles) { Join-Path $env:ProgramFiles "Docker\cli-plugins" })
) | Where-Object { $_ }
$dockerDir = Split-Path $dockerConfig
$userPlugins = Join-Path $dockerDir "cli-plugins"
$stampsFile = Join-Path $dockerDir ".kiri-cli-plugins.json"
$epochTicks = 621355968000000000L
function Get-KiriPluginStamp([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
  $fi = Get-Item -LiteralPath $Path -Force
  $unixTicks = $fi.LastWriteTimeUtc.Ticks - $epochTicks
  if ($unixTicks -lt 0) { return $null }
  [ordered]@{
    size = [int64]$fi.Length
    mtime_sec = [int64]($unixTicks / 10000000L)
    mtime_nsec = [int64](($unixTicks % 10000000L) * 100L)
  }
}
function Test-KiriPluginOurs([string]$Dst, [string]$Src, $SavedStamp) {
  if (-not (Test-Path -LiteralPath $Dst -PathType Leaf)) { return $false }
  $cur = Get-KiriPluginStamp $Dst
  if ($null -ne $SavedStamp -and $null -ne $cur -and
      [int64]$SavedStamp.size -eq $cur.size -and
      [int64]$SavedStamp.mtime_sec -eq $cur.mtime_sec -and
      [int64]$SavedStamp.mtime_nsec -eq $cur.mtime_nsec) { return $true }
  if (-not (Test-Path -LiteralPath $Src -PathType Leaf)) { return $false }
  if ((Get-Item -LiteralPath $Dst -Force).Length -ne (Get-Item -LiteralPath $Src -Force).Length) { return $false }
  (Get-FileHash -LiteralPath $Dst -Algorithm SHA256).Hash -eq (Get-FileHash -LiteralPath $Src -Algorithm SHA256).Hash
}
$stamps = [ordered]@{}
if (Test-Path -LiteralPath $stampsFile -PathType Leaf) {
  try {
    $rawStamps = Get-Content -LiteralPath $stampsFile -Raw | ConvertFrom-Json
    foreach ($p in $rawStamps.PSObject.Properties) {
      if ($null -ne $p.Value.size -and $null -ne $p.Value.mtime_sec -and $null -ne $p.Value.mtime_nsec) {
        $stamps[$p.Name] = [ordered]@{
          size = [int64]$p.Value.size
          mtime_sec = [int64]$p.Value.mtime_sec
          mtime_nsec = [int64]$p.Value.mtime_nsec
        }
      }
    }
  } catch {}
}
$removedOurs = $false
foreach ($name in @("docker-compose.exe", "docker-buildx.exe")) {
  $src = Join-Path $plugins $name
  $dst = Join-Path $userPlugins $name
  $dstExists = Test-Path -LiteralPath $dst -PathType Leaf
  $dstOurs = $dstExists -and (Test-KiriPluginOurs $dst $src $stamps[$name])
  if ($dstExists -and -not $dstOurs) {
    $stamps.Remove($name)
    continue
  }
  $elsewhere = $sysDirs | ForEach-Object { Join-Path $_ $name } | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
  if ($elsewhere) {
    if ($dstOurs) { Remove-Item -LiteralPath $dst -Force -ErrorAction SilentlyContinue; $removedOurs = $true }
    $stamps.Remove($name)
    continue
  }
  if (-not $dstExists -or ((Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash)) {
    New-Item -ItemType Directory -Force $userPlugins | Out-Null
    try { New-Item -ItemType HardLink -Path $dst -Target $src -ErrorAction Stop | Out-Null }
    catch { Copy-Item -LiteralPath $src -Destination $dst -Force }
  }
  $s = Get-KiriPluginStamp $dst
  if ($null -ne $s) { $stamps[$name] = $s }
}
if ($stamps.Count -gt 0) {
  New-Item -ItemType Directory -Force $dockerDir | Out-Null
  [IO.File]::WriteAllText($stampsFile, ($stamps | ConvertTo-Json -Depth 8), (New-Object Text.UTF8Encoding $false))
} else {
  Remove-Item -LiteralPath $stampsFile -Force -ErrorAction SilentlyContinue
  if ($removedOurs -and (Test-Path -LiteralPath $userPlugins -PathType Container) -and @(Get-ChildItem -LiteralPath $userPlugins -Force).Count -eq 0) {
    Remove-Item -LiteralPath $userPlugins -Force -ErrorAction SilentlyContinue
  }
}
$prev = $ErrorActionPreference; $ErrorActionPreference = "Continue"
$out = (& $docker context ls 2>&1 | ForEach-Object { "$_" }) -join "`n"
$ErrorActionPreference = $prev
if ($out -match "Error parsing config") { throw "docker cannot read $dockerConfig after Kiri changed it (the backup is $dockerConfig.before-kiri): $out" }
"TASK 2"

# Removing the current context resets the saved one to default: put it back
# after. Read from the file, as DOCKER_CONTEXT and DOCKER_HOST change what
# `docker context show` says.
$saved = Join-Path $(if ($env:DOCKER_CONFIG) { $env:DOCKER_CONFIG } else { "$env:USERPROFILE\.docker" }) "config.json"
$was = if (Test-Path -LiteralPath $saved) { try { (Get-Content -LiteralPath $saved -Raw | ConvertFrom-Json).currentContext } catch { $null } }
Docker context rm -f kiri | Out-Null
$out = Docker context create kiri --description "Kiri (WSL2)" --docker "host=$Pipe"
if ($LASTEXITCODE -ne 0) { throw "could not create the kiri docker context: $out" }
if ($was) { Docker context use $was | Out-Null }
Docker buildx inspect kiri-build | Out-Null
if ($LASTEXITCODE -ne 0) {
  $out = Docker buildx create --name kiri-build --driver docker-container --driver-opt default-load=true kiri
  if ($LASTEXITCODE -ne 0) { throw "could not create Kiri's builder: $out" }
}
"TASK 3"

if ($Default) {
  $out = Docker context use kiri
  if ($LASTEXITCODE -ne 0) { throw "could not make kiri the default context: $out" }
  # `docker build` then uses the builder named after the context, which
  # kiri-win makes a copy of Kiri's (crates/kiri/src/buildwith.rs): no
  # BUILDX_BUILDER, which would send every build to Kiri whatever docker uses.
}
"TASK 4"
