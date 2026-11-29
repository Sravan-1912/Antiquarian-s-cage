# RDP Wrapper Scripts — Super Admin reference

Ready-to-deploy PowerShell scripts for enabling native Windows Remote Desktop (RDP) on managed endpoints, run from the **Scripts** tab of the Antiquarian's Cage console. They run in the agent's elevated context, so no one needs to touch the endpoint.

## When to use RDP Wrapper

- **Windows Pro / Enterprise** already host RDP natively — you usually don't need RDP Wrapper there.
- **Windows Home** has no RDP host; RDP Wrapper can add one **only when the endpoint's exact `termsrv.dll` build has published offsets** in the community INI.
- On a build with no offsets yet (e.g. some latest Windows 11 Home builds), RDP Wrapper **cannot** make RDP listen. For those endpoints use Cage **Remote screen**, which works on any edition and any network.

## How to run from the Scripts tab

1. **Scripts → New script**, interpreter **PowerShell**, paste a script below, **Save**.
2. **Deploy** → choose the endpoint or a group → enter a reason → run.
3. Open **Runs** to read the captured output (exit code + stdout).

Suggested order: run **#2 (status)** first to diagnose, **#1 (enable)** to configure, **#3 (disable)** to revert.

## 1. Enable RDP (RDP Wrapper)

Installs RDP Wrapper, stops Terminal Services to swap in the latest community INI, enables RDP + firewall, and reports whether the host is now listening.

```powershell
$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'
$dir="$env:ProgramFiles\RDP Wrapper"; $tmp=Join-Path $env:TEMP 'rdpw'
New-Item -ItemType Directory -Force $tmp,$dir | Out-Null
$ver=(Get-Item "$env:SystemRoot\System32\termsrv.dll").VersionInfo.FileVersion.Trim()
Write-Output "OS: $((Get-CimInstance Win32_OperatingSystem).Caption)"
Write-Output "termsrv.dll version: $ver"
foreach($p in @($tmp,$dir)){ try{ Add-MpPreference -ExclusionPath $p -ErrorAction SilentlyContinue }catch{} }  # Defender flags RDPWrap
# 1) download + extract official RDPWrap
$zip=Join-Path $tmp 'RDPWrap.zip'
Invoke-WebRequest 'https://github.com/stascorp/rdpwrap/releases/download/v1.6.2/RDPWrap-v1.6.2.zip' -OutFile $zip
Expand-Archive $zip -DestinationPath $tmp -Force
# 2) install (idempotent)
& "$tmp\RDPWInst.exe" -i -o 2>&1 | ForEach-Object { Write-Output $_ }
# 3) STOP Terminal Services so the INI isn't locked, then drop in the latest community INI
Write-Output "Stopping TermService to update the INI..."
foreach($s in 'UmRdpService','TermService'){ Stop-Service $s -Force -ErrorAction SilentlyContinue }
try{ Invoke-WebRequest 'https://raw.githubusercontent.com/sebaxakerhtc/rdpwrap.ini/master/rdpwrap.ini' -OutFile "$dir\rdpwrap.ini"; Write-Output "Updated rdpwrap.ini (latest community build support)" }
catch{ Write-Output "WARN: could not fetch latest INI: $($_.Exception.Message)" }
# 4) turn RDP on + open firewall
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections /t REG_DWORD /d 0 /f | Out-Null
Enable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue
# 5) start services back
Start-Service TermService -ErrorAction SilentlyContinue
Start-Sleep 5
# 6) report
$iniOK = Test-Path "$dir\rdpwrap.ini"; $hasBuild = $iniOK -and (Select-String -Path "$dir\rdpwrap.ini" -SimpleMatch "[$ver]" -Quiet)
$listening = @(Get-NetTCPConnection -LocalPort 3389 -State Listen -ErrorAction SilentlyContinue).Count -gt 0
$ip=(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.PrefixOrigin -ne 'WellKnown' } | Select-Object -First 1).IPAddress
Write-Output "----------------------------------------"
Write-Output "INI supports build $ver : $hasBuild"
Write-Output "RDP listening on 3389   : $listening"
Write-Output "LAN IP                  : $ip"
if($listening){ Write-Output "RESULT: RDP host active. Connect with mstsc /v:$ip on the same LAN, or Cage Remote desktop across networks." }
else{ Write-Output "RESULT: RDP host NOT active. If 'INI supports build' is False, this Windows build has no RDPWrap offsets yet -> use Cage 'Remote screen' (works on any edition)." }
```

## 2. RDP status / diagnostics

Read-only. Reports the Windows build, whether RDP Wrapper is installed, whether the INI covers this build, and whether port 3389 is listening. Run this first to diagnose.

```powershell
$ver=(Get-Item "$env:SystemRoot\System32\termsrv.dll").VersionInfo.FileVersion.Trim()
$dir="$env:ProgramFiles\RDP Wrapper"
Write-Output "OS: $((Get-CimInstance Win32_OperatingSystem).Caption)"
Write-Output "termsrv.dll version    : $ver"
Write-Output "RDP Wrapper installed  : $([bool](Test-Path "$dir\rdpwrap.dll"))"
if(Test-Path "$dir\rdpwrap.ini"){ Write-Output "INI supports this build : $(Select-String -Path "$dir\rdpwrap.ini" -SimpleMatch "[$ver]" -Quiet)" }
try{ $deny=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections }catch{ $deny='n/a' }
Write-Output "fDenyTSConnections(0=on): $deny"
Write-Output "Listening on 3389       : $(@(Get-NetTCPConnection -LocalPort 3389 -State Listen -ErrorAction SilentlyContinue).Count -gt 0)"
$ip=(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.PrefixOrigin -ne 'WellKnown' } | Select-Object -First 1).IPAddress
Write-Output "LAN IP                  : $ip" 
```

## 3. Disable RDP (remove RDP Wrapper)

Cleanly uninstalls RDP Wrapper, removes its files and Defender exclusions, and restarts Terminal Services.

```powershell
$dir="$env:ProgramFiles\RDP Wrapper"
if(Test-Path "$dir\RDPWInst.exe"){ & "$dir\RDPWInst.exe" -u 2>&1 | ForEach-Object { Write-Output $_ } }
elseif(Test-Path "$env:TEMP\rdpw\RDPWInst.exe"){ & "$env:TEMP\rdpw\RDPWInst.exe" -u 2>&1 | ForEach-Object { Write-Output $_ } }
Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
foreach($p in @("$env:TEMP\rdpw",$dir)){ try{ Remove-MpPreference -ExclusionPath $p -ErrorAction SilentlyContinue }catch{} }
Start-Service TermService -ErrorAction SilentlyContinue
Write-Output "RDP Wrapper removed." 
```

## Notes & troubleshooting

- **Defender** often flags RDP Wrapper as a hacktool; the enable script adds exclusions first, but a strict AV policy can still block it.
- The enable script **stops Terminal Services before writing the INI** — this fixes the earlier "file is being used by another process" error.
- **`INI supports build: False`** means this Windows build has no RDP Wrapper offsets yet → use Remote screen instead.
- RDP Wrapper **patches the RDP service**, so a Windows update can undo it; just redeploy #1.
- Downloads come from the official `stascorp/rdpwrap` release and the `sebaxakerhtc/rdpwrap.ini` community INI; the binaries are unsigned.
