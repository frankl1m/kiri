# Kiri on Windows: installs the Linux engine into a WSL2 distro, and
# kiri-win.exe, which serves the Docker API on \\.\pipe\kiri for the Windows
# docker CLI (as the `kiri` context) and carries it into WSL. It brings the
# docker CLI, Compose and buildx too, as Kiri.app does, so no other Docker
# is needed. Per user: no admin, no service, no change to WSL's or Windows'
# network settings.
#   powershell -ExecutionPolicy Bypass -File kiri.ps1 [-Distro Ubuntu] [-Bundle C:\path\to\kiri-windows-x86_64 (or -aarch64)] [-Default]
#   powershell -ExecutionPolicy Bypass -File kiri.ps1 -Uninstall [-Distro Ubuntu]
#   powershell -ExecutionPolicy Bypass -File kiri.ps1 -Update -Msi <staged .msi> -Sha256 <hex> [-WaitFor <pid>]
# The MSI (installer/windows) lays the same files in %LOCALAPPDATA%\Kiri and
# runs `-Uninstall -IfSetUp` when removed: nothing happens unless first-run
# setup completed, and the distro setup chose is taken from setup.json.
# kiri-win.exe runs `-Update` (update.rs) when it quits for an update it
# downloaded: once that process is gone the staged MSI upgrades Kiri
# silently and the new Kiri opens.
# Kiri becomes docker's default engine (the current context, and the builder
# `docker build` uses) unless Docker Desktop is installed; -Default makes it
# the default anyway.
param(
  [string]$Distro = "Ubuntu",
  [string]$Bundle = $PSScriptRoot,
  [switch]$Default,
  [switch]$Uninstall,
  [switch]$IfSetUp,
  [switch]$Update,
  [string]$Msi,
  [string]$Sha256,
  [int]$WaitFor
)
$ErrorActionPreference = "Stop"

# -Update: waits for the kiri-win that downloaded the MSI to quit (its files
# are in use until then), verifies the staged MSI's SHA-256 and, when the
# installed kiri-win.exe is Authenticode-signed, that the MSI is signed by the
# same certificate (an unsigned Kiri has no signer to hold the MSI to, so only
# the SHA-256 is checked), upgrades silently (per user, no prompt; 3010 is
# "done, restart Windows later"), clears the stage when that went through,
# and opens the new Kiri.
if ($Update) {
  if (-not $Msi) { throw "-Update needs -Msi" }
  if (-not $Sha256 -or $Sha256 -notmatch '^[0-9a-fA-F]{64}$') { throw "-Update needs a 64-character hex -Sha256" }
  $stage = Split-Path $Msi -Parent
  $helperLog = Join-Path $stage "helper.log"
  function Say($m) { Add-Content -LiteralPath $helperLog -Value "$(Get-Date -Format s) $m" }
  try {
    Say "waiting for kiri-win $WaitFor"
    while ($WaitFor -and (Get-Process -Id $WaitFor -ErrorAction SilentlyContinue)) { Start-Sleep -Milliseconds 200 }
    if (-not (Test-Path -LiteralPath $Msi -PathType Leaf)) { throw "staged MSI not found: $Msi" }
    $actualHash = (Get-FileHash -LiteralPath $Msi -Algorithm SHA256).Hash
    if ($actualHash -notlike $Sha256 -or $actualHash.ToLowerInvariant() -ne $Sha256.ToLowerInvariant()) {
      throw "refusing silent install: SHA-256 mismatch for $Msi (expected $Sha256, got $actualHash)"
    }
    $installedExe = Join-Path $env:LOCALAPPDATA "Kiri\kiri-win.exe"
    if (-not (Test-Path -LiteralPath $installedExe -PathType Leaf)) { throw "refusing silent install: $installedExe is missing" }
    # Only a file with no signature at all counts as unsigned. A signature
    # that is there but broken, revoked or untrusted is refused, on the
    # installed Kiri and on the MSI alike.
    $exeSig = Get-AuthenticodeSignature -LiteralPath $installedExe
    $msiSig = Get-AuthenticodeSignature -LiteralPath $Msi
    if ($msiSig.Status -ne 'Valid' -and $msiSig.Status -ne 'NotSigned') {
      throw "refusing silent install: $Msi has an Authenticode signature that does not verify (status: $($msiSig.Status))"
    }
    if ($exeSig.Status -eq 'NotSigned') {
      $signer = "none: this Kiri is unsigned"
    } elseif ($exeSig.Status -eq 'Valid' -and $exeSig.SignerCertificate) {
      if ($msiSig.Status -ne 'Valid' -or -not $msiSig.SignerCertificate) {
        throw "refusing silent install: $Msi does not have a valid Authenticode signature (status: $($msiSig.Status))"
      }
      if ($msiSig.SignerCertificate.Thumbprint -ne $exeSig.SignerCertificate.Thumbprint) {
        throw "refusing silent install: MSI signer thumbprint $($msiSig.SignerCertificate.Thumbprint) does not match installed kiri-win.exe ($($exeSig.SignerCertificate.Thumbprint))"
      }
      $signer = $msiSig.SignerCertificate.Thumbprint
    } else {
      throw "refusing silent install: the installed kiri-win.exe has an Authenticode signature that does not verify (status: $($exeSig.Status))"
    }
    Say "installing verified $Msi (sha256=$($actualHash.ToLowerInvariant()), signer=$signer)"
    $p = Start-Process -FilePath (Join-Path $env:SystemRoot "System32\msiexec.exe") -ArgumentList "/i", "`"$Msi`"", "/qn", "/norestart", "/L*V", "`"$(Join-Path $stage 'install.log')`"" -Wait -PassThru
    Say "msiexec exit $($p.ExitCode)"
    if ($p.ExitCode -eq 0 -or $p.ExitCode -eq 3010) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
    Start-Process -FilePath $installedExe
  } catch { Say "failed: $_" }
  return
}

$setupJson = Join-Path $env:LOCALAPPDATA "Kiri\setup.json"
if ($IfSetUp -and -not (Test-Path $setupJson)) { return }
if (-not $PSBoundParameters.ContainsKey("Distro") -and (Test-Path $setupJson)) {
  $saved = (Get-Content $setupJson -Raw | ConvertFrom-Json).distro
  if ($saved) { $Distro = $saved }
}
if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) { throw "WSL is not installed: run 'wsl --install' first" }
$dir = Join-Path $env:LOCALAPPDATA "Kiri"
$exe = Join-Path $dir "kiri-win.exe"
$bin = Join-Path $dir "bin"
$plugins = Join-Path $bin "cli-plugins"
$link = Join-Path ([Environment]::GetFolderPath("Startup")) "Kiri.lnk"
$dockerConfig = Join-Path $env:USERPROFILE ".docker\config.json"
$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# Kiri's bin on this user's PATH: last, so a docker CLI already installed
# (Docker Desktop's is on the system PATH, which comes first) keeps winning.
# Through the registry, not [Environment]::SetEnvironmentVariable, which
# would write REG_SZ and turn %USERPROFILE% and the like in the user's PATH
# into fixed paths; the value keeps its kind (REG_EXPAND_SZ) and its text.
function Set-KiriPath([bool]$On) {
  $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
  try {
    $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
    $raw = ""
    if ($key.GetValueNames() -contains "Path") {
      $kind = $key.GetValueKind("Path")
      $raw = [string]$key.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    }
    $parts = @(($raw -split ";") | Where-Object { $_ -and $_ -ne $bin -and ([Environment]::ExpandEnvironmentVariables($_) -ne $bin) })
    if ($On) { $parts += $bin }
    if ($parts.Count) { $key.SetValue("Path", ($parts -join ";"), $kind) } else { $key.DeleteValue("Path", $false) }
  } finally { $key.Close() }
  # What SetEnvironmentVariable would have done: tell Explorer and the rest
  # that the environment changed, so new terminals see the new PATH.
  if (-not ("Kiri.Env" -as [type])) {
    Add-Type -Namespace Kiri -Name Env -MemberDefinition '[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint msg, UIntPtr wParam, string lParam, uint flags, uint timeout, out UIntPtr result);'
  }
  $r = [UIntPtr]::Zero
  [Kiri.Env]::SendMessageTimeout([IntPtr]0xffff, 0x1A, [UIntPtr]::Zero, "Environment", 2, 5000, [ref]$r) | Out-Null
  $env:Path = (@(($env:Path -split ";") | Where-Object { $_ -and $_ -ne $bin }) + $(if ($On) { $bin } else { @() })) -join ";"
}

# Compose and buildx in ~/.docker/cli-plugins only when no other engine
# already provides them (leaving Docker Desktop's plugins in Program Files
# untouched), and any legacy Kiri cliPluginsExtraDirs entry removed (#1138).
function Set-KiriPlugins([bool]$On) {
  if (-not $On -and (Test-Path $exe)) {
    $p = Start-Process $exe -ArgumentList "--uninstall-plugins" -Wait -PassThru
    if ($p.ExitCode -eq 0) { return }
  }
  $extraDirs = @()
  if (Test-Path $dockerConfig) {
    $cfg = Get-Content $dockerConfig -Raw | ConvertFrom-Json
    if ($null -ne $cfg.cliPluginsExtraDirs) {
      $kept = @(@($cfg.cliPluginsExtraDirs) | Where-Object { $_ -and $_ -ne $plugins -and $_ -notmatch '[/\\]Kiri(-Dev)?([/\\]bin)?[/\\]cli-plugins[/\\]?$' })
      $extraDirs = $kept
      if ($kept.Count -ne @($cfg.cliPluginsExtraDirs).Count) {
        if (-not (Test-Path "$dockerConfig.before-kiri")) { Copy-Item $dockerConfig "$dockerConfig.before-kiri" }
        if ($kept.Count) { $cfg | Add-Member -NotePropertyName cliPluginsExtraDirs -NotePropertyValue $kept -Force }
        else { $cfg.PSObject.Properties.Remove("cliPluginsExtraDirs") }
        [IO.File]::WriteAllText($dockerConfig, ($cfg | ConvertTo-Json -Depth 32), (New-Object Text.UTF8Encoding $false))
      }
    }
  }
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
  if ($On) {
    $sysDirs = @($extraDirs) + @(
      $(if ($env:ProgramData) { Join-Path $env:ProgramData "Docker\cli-plugins" }),
      $(if ($env:ProgramFiles) { Join-Path $env:ProgramFiles "Docker\cli-plugins" })
    ) | Where-Object { $_ }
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
  } else {
    foreach ($name in @("docker-compose.exe", "docker-buildx.exe")) {
      $dst = Join-Path $userPlugins $name
      $src = Join-Path $plugins $name
      if (Test-KiriPluginOurs $dst $src $stamps[$name]) {
        Remove-Item -LiteralPath $dst -Force -ErrorAction SilentlyContinue
      }
    }
    Remove-Item -LiteralPath $stampsFile -Force -ErrorAction SilentlyContinue
    if ((Test-Path -LiteralPath $userPlugins -PathType Container) -and @(Get-ChildItem -LiteralPath $userPlugins -Force).Count -eq 0) {
      Remove-Item -LiteralPath $userPlugins -Force -ErrorAction SilentlyContinue
    }
  }
}

# A WSL distro's folder (the registry has what `wsl --list` prints as UTF-16).
function Get-WslBasePath([string]$Name) {
  foreach ($k in Get-ChildItem "HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss" -ErrorAction SilentlyContinue) {
    $p = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
    if ($p.DistributionName -eq $Name) { return ([string]$p.BasePath) -replace '^\\\\\?\\', '' }
  }
}

Get-Process kiri-win -ErrorAction SilentlyContinue | Stop-Process -Force
if ($Uninstall) {
  if ($IfSetUp) {
    # From the MSI: %LOCALAPPDATA%\Kiri is about to go, so the log lives in %TEMP%.
    Start-Transcript -Path (Join-Path $env:TEMP "kiri-uninstall.log") -Force | Out-Null
    "PowerShell $PSHOME ($([IntPtr]::Size * 8)-bit), elevated: $elevated, interactive: $([Environment]::UserInteractive), distro: $Distro"
    if ($elevated) {
      Write-Host "Kiri: not undoing setup from an elevated session (it would act on the administrator's WSL and docker settings, not yours): uninstall from a non-elevated session"
      Stop-Transcript | Out-Null
      exit 1
    }
  }
  # Each step on its own: one that fails (a docker CLI that is gone, WSL not
  # answering) must not keep the next from running.
  $ErrorActionPreference = "Continue"
  $problems = @()
  function Step([string]$What, [scriptblock]$Do) {
    try { & $Do; Write-Host "- $What" } catch { Write-Host "- $What : FAILED: $_"; $script:problems += $What }
  }
  # Uninstalling stops everything Kiri runs: kiri-win is gone (above); any
  # kiri or docker command still running from Kiri's folder (`kiri share`, a
  # docker compose up) goes too, before the engine in WSL stops (below).
  Step "Kiri commands still running stopped" {
    Get-Process kiri, kiri-forge, kfg, docker, docker-compose, docker-buildx -ErrorAction SilentlyContinue |
      Where-Object { $_.Path -and $_.Path.StartsWith($dir, [StringComparison]::OrdinalIgnoreCase) } |
      Stop-Process -Force
  }
  # Before the builder goes: docker build's own builder back as it was
  # before Kiri changed it (crates/kiri/src/buildwith.rs), from kiri-win.
  Step "docker build given back its own builder" {
    if (Test-Path $exe) { $p = Start-Process $exe -ArgumentList "--uninstall-builds" -Wait -PassThru; if ($p.ExitCode -ne 0) { throw "kiri-win exited $($p.ExitCode)" } }
  }
  # The cluster's `kiri` kubectl context out of ~\.kube\config, the rest
  # of the file kept (crates/kiri/src/kubeconfig.rs), from kiri-win.
  Step "kubectl context removed" {
    if (Test-Path $exe) { $p = Start-Process $exe -ArgumentList "--uninstall-kubeconfig" -Wait -PassThru; if ($p.ExitCode -ne 0) { throw "kiri-win exited $($p.ExitCode)" } }
  }
  Step "docker context and builder removed" {
    $docker = Join-Path $bin "docker.exe"
    if (-not (Test-Path $docker)) { $docker = (Get-Command docker.exe -ErrorAction SilentlyContinue).Source }
    if ($docker) {
      if ((& $docker context show 2>$null) -eq "kiri") { & $docker context use default 2>$null | Out-Null }
      & $docker buildx rm kiri-build 2>$null | Out-Null
      & $docker context rm -f kiri 2>$null | Out-Null
    }
    if ([Environment]::GetEnvironmentVariable("BUILDX_BUILDER", "User") -eq "kiri-build") { [Environment]::SetEnvironmentVariable("BUILDX_BUILDER", $null, "User") }
  }
  Step "Compose and buildx taken out of $dockerConfig" { Set-KiriPlugins $false }
  Step "$bin taken off PATH" { Set-KiriPath $false }
  # Both ways it was ever set: the Startup-folder shortcut, and the Run
  # value setup's "Start Kiri when I sign in" writes (setup.rs).
  Step "start at sign-in removed" {
    Remove-Item $link -Force -ErrorAction SilentlyContinue
    Remove-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "Kiri" -ErrorAction SilentlyContinue
  }
  # The engine in WSL. A distro setup imported under %LOCALAPPDATA%\Kiri\wsl
  # (Kiri Linux as `kiri`, or Ubuntu when `wsl --install` was not available)
  # keeps its disk, with the images and containers, in the folder the MSI
  # deletes next: it is unregistered here, so WSL does not keep a distro
  # whose disk is gone. A distro of the user's own only loses the engine.
  $base = Get-WslBasePath $Distro
  $kiriOwned = $base -and $base.TrimEnd("\").StartsWith($dir.TrimEnd("\") + "\", [StringComparison]::OrdinalIgnoreCase)
  if ($Distro -eq "kiri" -or $kiriOwned) {
    Step "WSL distro '$Distro' stopped" { wsl.exe --terminate $Distro 2>$null | Out-Null }
    if ($base) {
      Write-Host "The WSL distro '$Distro' is Kiri's (its disk is $base\ext4.vhdx): it is unregistered, and the images, containers and volumes on that disk are deleted with it."
      Step "WSL distro '$Distro' unregistered" { wsl.exe --unregister $Distro 2>$null | Out-Null; if ($LASTEXITCODE -ne 0) { throw "wsl --unregister exited $LASTEXITCODE" } }
    } else {
      Write-Host "The WSL distro '$Distro' is not registered (already gone)."
    }
  } else {
    Step "engine removed from $Distro (systemd unit and /usr/local/bin/kiri*)" {
      wsl.exe -d $Distro -u root sh -c "systemctl disable --now kiri 2>/dev/null; rm -f /etc/systemd/system/kiri.service /etc/kiri/no-docker-sock /usr/local/bin/kiri /usr/local/bin/kiri-init /usr/local/bin/kiri-forge /usr/local/bin/kfg"
      if ($LASTEXITCODE -ne 0) { throw "wsl exited $LASTEXITCODE" }
    }
    Write-Host "Its images, containers and volumes stay in /var/lib/kiri and /var/lib/kiri-daemon in $Distro."
  }
  Step "$dir removed" { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
  # Last, since it asks for approval (Windows shows a UAC prompt): the DNS
  # rule for <name>.kiri.local, if it was turned on. Declining it, or a
  # session with no desktop to ask on, leaves only this rule behind.
  $nrpt = Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Namespace -contains ".kiri.local" }
  if ($nrpt) {
    if ([Environment]::UserInteractive) {
      Step "DNS rule for *.kiri.local removed (asked for approval)" {
        $p = Start-Process "$PSHOME\powershell.exe" -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList "-NoProfile", "-Command", "Get-DnsClientNrptRule | Where-Object { `$_.Namespace -contains '.kiri.local' } | Remove-DnsClientNrptRule -Force; Clear-DnsClientCache"
        if ($p.ExitCode -ne 0) { throw "exit code $($p.ExitCode)" }
      }
    } else {
      Write-Host "- DNS rule for *.kiri.local left in place (no desktop to ask for approval on)"
    }
    if (Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Namespace -contains ".kiri.local" }) {
      Write-Host "  To remove it, in an elevated PowerShell:  Get-DnsClientNrptRule | Where-Object { `$_.Namespace -contains '.kiri.local' } | Remove-DnsClientNrptRule -Force"
    }
  }
  if ($problems.Count) { Write-Host "Kiri is removed, with $($problems.Count) step(s) that failed (above)." } else { Write-Host "Kiri is removed." }
  if ($IfSetUp) { Stop-Transcript | Out-Null }
  if ($problems.Count) { exit 1 }
  return
}

$wslPath = (wsl.exe -d $Distro wslpath -a ($Bundle -replace '\\', '/')).Trim()
wsl.exe -d $Distro -u root sh "$wslPath/install.sh"
if ($LASTEXITCODE -ne 0) { throw "install.sh failed in $Distro" }

New-Item -ItemType Directory -Force $dir, $plugins | Out-Null
Copy-Item (Join-Path $Bundle "kiri-win.exe") $exe -Force
if ([IO.Path]::GetFullPath($Bundle).TrimEnd('\') -ne [IO.Path]::GetFullPath($dir).TrimEnd('\')) {
  foreach ($helper in @("kiri.ps1", "setup-tools.ps1", "kiri-admin.ps1")) {
    $helperSrc = Join-Path $Bundle $helper
    if (Test-Path -LiteralPath $helperSrc -PathType Leaf) {
      Copy-Item -LiteralPath $helperSrc -Destination (Join-Path $dir $helper) -Force
    }
  }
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
Copy-Item (Join-Path $Bundle "bin\docker.exe"), (Join-Path $Bundle "bin\kiri.exe") $bin -Force
Copy-Multicall (Join-Path $bin "kiri.exe") (Join-Path $bin "kiri-forge.exe")
Copy-Multicall (Join-Path $bin "kiri.exe") (Join-Path $bin "kfg.exe")
Copy-Item (Join-Path $Bundle "bin\cli-plugins\*.exe") $plugins -Force
Set-KiriPath $true
Set-KiriPlugins $true

# Started at login, for this user only, in the tray.
$shell = New-Object -ComObject WScript.Shell
$s = $shell.CreateShortcut($link)
$s.TargetPath = $exe
$s.Arguments = "--background --distro $Distro"
$s.WorkingDirectory = $dir
$s.Save()
Start-Process $exe -ArgumentList "--distro", $Distro

$docker = (Get-Command docker.exe).Source
# Removing the current context resets the saved one to default: put it back
# after. Read from the file, as DOCKER_CONTEXT and DOCKER_HOST change what
# `docker context show` says.
$saved = Join-Path $(if ($env:DOCKER_CONFIG) { $env:DOCKER_CONFIG } else { "$env:USERPROFILE\.docker" }) "config.json"
$was = if (Test-Path -LiteralPath $saved) { try { (Get-Content -LiteralPath $saved -Raw | ConvertFrom-Json).currentContext } catch { $null } }
& $docker context rm -f kiri 2>$null | Out-Null
& $docker context create kiri --description "Kiri (WSL2)" --docker "host=npipe:////./pipe/kiri" | Out-Null
if ($was) { & $docker context use $was 2>$null | Out-Null }
# docker build: BuildKit in a Kiri container, loading what it builds into
# Kiri (kiri-win makes it too, if this finds the engine not up yet).
& $docker buildx inspect kiri-build 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) { & $docker buildx create --name kiri-build --driver docker-container --driver-opt default-load=true kiri 2>$null | Out-Null }

# The default engine. `docker build` picks its builder by context name:
# kiri-win makes the `kiri` one a copy of Kiri's, and which builder plain
# `docker build` uses beside Docker Desktop is asked in its window
# (crates/kiri/src/buildwith.rs).
$desktop = (Test-Path (Join-Path $env:ProgramFiles "Docker\Docker\Docker Desktop.exe")) -or (Test-Path (Join-Path $env:LOCALAPPDATA "Programs\DockerDesktop\Docker Desktop.exe"))
if ($Default -or -not $desktop) {
  & $docker context use kiri | Out-Null
  Write-Host "Kiri is docker's default engine: docker run --rm alpine echo hello"
} else {
  Write-Host "Docker Desktop is installed and stays the default: docker --context kiri run --rm alpine echo hello"
  Write-Host "(to make Kiri the default, run kiri.ps1 -Default; docker buildx build --builder kiri-build builds on Kiri)"
}
Write-Host "(docker: $docker; open a new terminal for PATH to apply)"
