"""Generate the RDP Wrapper scripts reference as a Markdown file and a branded PDF (fpdf2).
Single source of truth for the three scripts, emitted to both formats, under documentation/."""
from __future__ import annotations
import textwrap
from pathlib import Path
from fpdf import FPDF

LOGO = Path(r"D:/Antiquarian's Cage/frontend/src/assets/brand-logo.png")
DOCS = Path(r"D:/Antiquarian's Cage/documentation")
MD = DOCS / "rdp-wrapper-scripts.md"
PDF = DOCS / "rdp-wrapper-scripts.pdf"

INK=(24,28,36); MUT=(90,100,116); GREEN=(21,128,61); GREEN_D=(12,74,42)
CODEBG=(244,246,248); CODEFG=(20,30,24); RULE=(224,228,234); AMBERBG=(255,248,230); AMBER=(150,95,8)

ENABLE = r"""$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'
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
else{ Write-Output "RESULT: RDP host NOT active. If 'INI supports build' is False, this Windows build has no RDPWrap offsets yet -> use Cage 'Remote screen' (works on any edition)." }"""

STATUS = r"""$ver=(Get-Item "$env:SystemRoot\System32\termsrv.dll").VersionInfo.FileVersion.Trim()
$dir="$env:ProgramFiles\RDP Wrapper"
Write-Output "OS: $((Get-CimInstance Win32_OperatingSystem).Caption)"
Write-Output "termsrv.dll version    : $ver"
Write-Output "RDP Wrapper installed  : $([bool](Test-Path "$dir\rdpwrap.dll"))"
if(Test-Path "$dir\rdpwrap.ini"){ Write-Output "INI supports this build : $(Select-String -Path "$dir\rdpwrap.ini" -SimpleMatch "[$ver]" -Quiet)" }
try{ $deny=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections }catch{ $deny='n/a' }
Write-Output "fDenyTSConnections(0=on): $deny"
Write-Output "Listening on 3389       : $(@(Get-NetTCPConnection -LocalPort 3389 -State Listen -ErrorAction SilentlyContinue).Count -gt 0)"
$ip=(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.PrefixOrigin -ne 'WellKnown' } | Select-Object -First 1).IPAddress
Write-Output "LAN IP                  : $ip" """

DISABLE = r"""$dir="$env:ProgramFiles\RDP Wrapper"
if(Test-Path "$dir\RDPWInst.exe"){ & "$dir\RDPWInst.exe" -u 2>&1 | ForEach-Object { Write-Output $_ } }
elseif(Test-Path "$env:TEMP\rdpw\RDPWInst.exe"){ & "$env:TEMP\rdpw\RDPWInst.exe" -u 2>&1 | ForEach-Object { Write-Output $_ } }
Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
foreach($p in @("$env:TEMP\rdpw",$dir)){ try{ Remove-MpPreference -ExclusionPath $p -ErrorAction SilentlyContinue }catch{} }
Start-Service TermService -ErrorAction SilentlyContinue
Write-Output "RDP Wrapper removed." """

SCRIPTS = [
    ("1. Enable RDP (RDP Wrapper)", "Installs RDP Wrapper, stops Terminal Services to swap in the latest community INI, enables RDP + firewall, and reports whether the host is now listening.", ENABLE),
    ("2. RDP status / diagnostics", "Read-only. Reports the Windows build, whether RDP Wrapper is installed, whether the INI covers this build, and whether port 3389 is listening. Run this first to diagnose.", STATUS),
    ("3. Disable RDP (remove RDP Wrapper)", "Cleanly uninstalls RDP Wrapper, removes its files and Defender exclusions, and restarts Terminal Services.", DISABLE),
]

# ------------------------------------------------------------------ Markdown
md = []
md.append("# RDP Wrapper Scripts — Super Admin reference\n")
md.append("Ready-to-deploy PowerShell scripts for enabling native Windows Remote Desktop (RDP) on managed "
          "endpoints, run from the **Scripts** tab of the Antiquarian's Cage console. They run in the agent's "
          "elevated context, so no one needs to touch the endpoint.\n")
md.append("## When to use RDP Wrapper\n")
md.append("- **Windows Pro / Enterprise** already host RDP natively — you usually don't need RDP Wrapper there.\n"
          "- **Windows Home** has no RDP host; RDP Wrapper can add one **only when the endpoint's exact "
          "`termsrv.dll` build has published offsets** in the community INI.\n"
          "- On a build with no offsets yet (e.g. some latest Windows 11 Home builds), RDP Wrapper **cannot** make "
          "RDP listen. For those endpoints use Cage **Remote screen**, which works on any edition and any network.\n")
md.append("## How to run from the Scripts tab\n")
md.append("1. **Scripts → New script**, interpreter **PowerShell**, paste a script below, **Save**.\n"
          "2. **Deploy** → choose the endpoint or a group → enter a reason → run.\n"
          "3. Open **Runs** to read the captured output (exit code + stdout).\n\n"
          "Suggested order: run **#2 (status)** first to diagnose, **#1 (enable)** to configure, **#3 (disable)** "
          "to revert.\n")
for title, desc, body in SCRIPTS:
    md.append(f"## {title}\n")
    md.append(desc + "\n")
    md.append("```powershell\n" + body + "\n```\n")
md.append("## Notes & troubleshooting\n")
md.append("- **Defender** often flags RDP Wrapper as a hacktool; the enable script adds exclusions first, but a "
          "strict AV policy can still block it.\n"
          "- The enable script **stops Terminal Services before writing the INI** — this fixes the earlier "
          "\"file is being used by another process\" error.\n"
          "- **`INI supports build: False`** means this Windows build has no RDP Wrapper offsets yet → use Remote "
          "screen instead.\n"
          "- RDP Wrapper **patches the RDP service**, so a Windows update can undo it; just redeploy #1.\n"
          "- Downloads come from the official `stascorp/rdpwrap` release and the `sebaxakerhtc/rdpwrap.ini` "
          "community INI; the binaries are unsigned.\n")
MD.write_text("\n".join(md), encoding="utf-8", newline="\n")
print("wrote", MD)

# ------------------------------------------------------------------ PDF
class Doc(FPDF):
    def footer(self):
        self.set_y(-14); self.set_font("Helvetica","",8); self.set_text_color(*MUT)
        self.cell(0,5,f"Antiquarian's Cage   -   RDP Wrapper Scripts   -   Page {self.page_no()}",align="C")
    def h2(self,t):
        self.set_x(self.l_margin); self.ln(3); self.set_font("Helvetica","B",13); self.set_text_color(*GREEN_D)
        self.multi_cell(0,7,t,new_x="LMARGIN",new_y="NEXT"); y=self.get_y()
        self.set_draw_color(*RULE); self.line(14,y,196,y); self.ln(2)
    def p(self,t):
        self.set_x(self.l_margin); self.set_font("Helvetica","",10.5); self.set_text_color(*INK)
        self.multi_cell(0,5.6,t,new_x="LMARGIN",new_y="NEXT"); self.ln(1)
    def bullet(self,t):
        self.set_x(self.l_margin); self.set_font("Helvetica","",10.5); x=self.get_x()
        self.set_text_color(*GREEN); self.cell(5,5.6,chr(149)); self.set_text_color(*INK); self.set_x(x+5)
        self.multi_cell(self.epw-5,5.6,t,new_x="LMARGIN",new_y="NEXT")
    def callout(self,t):
        self.set_x(self.l_margin); self.ln(1); self.set_font("Helvetica","",9.8)
        lines=[]
        for ln in t.split("\n"):
            lines.extend(textwrap.wrap(ln,96) or [""])
        h=5.2*len(lines)+5
        x,y=self.get_x(),self.get_y()
        if y+h>self.h-16: self.add_page(); x,y=self.get_x(),self.get_y()
        self.set_fill_color(*AMBERBG); self.set_draw_color(230,200,140); self.rect(x,y,self.epw,h,style="DF")
        self.set_xy(x+4,y+2.5); self.set_text_color(*AMBER)
        for w in lines: self.set_x(x+4); self.cell(self.epw-8,5.2,w); self.ln(5.2)
        self.set_y(y+h); self.ln(2)
    def code(self,t):
        self.ln(1); self.set_font("Courier","",7.6); lh=3.9; pad=3
        lines=[]
        for ln in t.split("\n"):
            lines.extend(textwrap.wrap(ln,112,break_long_words=True) or [""])
        i=0
        while i<len(lines):
            # paginate the block in chunks that fit the page
            space=self.h-16-self.get_y()-pad*2
            fit=max(1,int(space//lh))
            chunk=lines[i:i+fit]
            h=lh*len(chunk)+pad*2
            x,y=self.get_x(),self.get_y()
            self.set_fill_color(*CODEBG); self.set_draw_color(*RULE); self.rect(x,y,self.epw,h,style="DF")
            self.set_xy(x+3,y+pad); self.set_text_color(*CODEFG)
            for w in chunk: self.set_x(x+3); self.cell(self.epw-6,lh,w); self.ln(lh)
            self.set_y(y+h); i+=fit
            if i<len(lines): self.add_page()
        self.ln(2)
    def step(self,n,title):
        self.set_x(self.l_margin); self.ln(2); x,y=self.get_x(),self.get_y()
        if y+12>self.h-16: self.add_page(); x,y=self.get_x(),self.get_y()
        self.set_fill_color(*GREEN); self.rect(x,y,7,7,style="F"); self.set_text_color(255,255,255)
        self.set_font("Helvetica","B",10); self.text(x+2.1,y+5,str(n)); self.set_xy(x+10,y)
        self.set_font("Helvetica","B",12.5); self.set_text_color(*INK); self.multi_cell(self.epw-10,7,title,new_x="LMARGIN",new_y="NEXT"); self.ln(1)

d=Doc(format="A4"); d.set_auto_page_break(True,16); d.set_margins(14,16,14); d.add_page()
if LOGO.exists(): d.image(str(LOGO),x=(210-26)/2,y=22,w=26); d.set_y(52)
d.set_font("Helvetica","B",23); d.set_text_color(*INK)
d.cell(0,11,"Antiquarian's Cage",align="C",new_x="LMARGIN",new_y="NEXT")
d.set_font("Helvetica","B",14); d.set_text_color(*GREEN_D)
d.cell(0,8,"RDP Wrapper Scripts",align="C",new_x="LMARGIN",new_y="NEXT")
d.set_font("Helvetica","",10.5); d.set_text_color(*MUT)
d.cell(0,6,"Enable native Windows RDP on endpoints from the Scripts tab",align="C",new_x="LMARGIN",new_y="NEXT")
d.ln(2); d.set_font("Helvetica","B",9); d.set_text_color(*GREEN_D)
d.cell(0,6,"WHO THIS IS FOR:  Super Admins running scripts on endpoints",align="C",new_x="LMARGIN",new_y="NEXT"); d.ln(2)

d.h2("When to use RDP Wrapper")
d.bullet("Windows Pro / Enterprise already host RDP natively - you usually don't need RDP Wrapper there.")
d.bullet("Windows Home has no RDP host; RDP Wrapper can add one ONLY when the endpoint's exact termsrv.dll build has published offsets in the community INI.")
d.bullet("On a build with no offsets yet (e.g. some latest Windows 11 Home builds) RDP Wrapper cannot make RDP listen - use Cage Remote screen there (works on any edition, any network).")
d.callout("Important: these scripts configure RDP Wrapper, but RDP itself only listens on builds the INI supports. "
          "The enable script reports 'INI supports build: True/False' so you know immediately. When it is False, "
          "Remote screen is the reliable option for that endpoint.")

d.h2("How to run from the Scripts tab")
d.step(1,"Scripts -> New script -> interpreter PowerShell -> paste a script below -> Save.")
d.step(2,"Deploy -> choose the endpoint or a group -> enter a reason -> run.")
d.step(3,"Open Runs to read the captured output (exit code + stdout).")
d.p("Suggested order: run #2 (status) first to diagnose, #1 (enable) to configure, #3 (disable) to revert. Each "
    "script runs in the agent's elevated context - nobody needs to touch the endpoint.")

for title,desc,body in SCRIPTS:
    d.h2(title); d.p(desc); d.code(body)

d.h2("Notes & troubleshooting")
d.bullet("Defender often flags RDP Wrapper as a hacktool; the enable script adds exclusions first, but a strict AV policy can still block it.")
d.bullet("The enable script stops Terminal Services before writing the INI - this fixes the earlier \"file is being used by another process\" error.")
d.bullet("\"INI supports build: False\" means this Windows build has no RDP Wrapper offsets yet -> use Remote screen instead.")
d.bullet("RDP Wrapper patches the RDP service, so a Windows update can undo it; just redeploy script #1.")
d.bullet("Downloads come from the official stascorp/rdpwrap release and the sebaxakerhtc/rdpwrap.ini community INI; the binaries are unsigned.")

d.output(str(PDF))
print("wrote", PDF, "pages:", d.page_no())
