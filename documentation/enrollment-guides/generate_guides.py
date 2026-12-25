"""Generate Antiquarian's Cage enrollment guides as PDFs (fpdf2):
   1) Administrator guide (generate token + send the package)
   2) Endpoint user guide (receive package + token, install the agent)
   3) Combined guide (both, as Part 1 / Part 2)
"""
from __future__ import annotations
import textwrap
from pathlib import Path
from fpdf import FPDF

LOGO = Path(r"D:/Antiquarian's Cage/frontend/src/assets/brand-logo.png")
DL = Path(r"C:/Users/CHITHIRALA VASAVI/Downloads")
SERVER = "https://cage-web.onrender.com"

INK = (24, 28, 36); MUT = (90, 100, 116); GREEN = (21, 128, 61); GREEN_D = (12, 74, 42)
CODEBG = (244, 246, 248); CODEFG = (20, 30, 24); RULE = (224, 228, 234)
PKG = "cage-agent.exe, cage-broker.exe, cage-broker-service.exe, install.ps1, uninstall.ps1"


class Doc(FPDF):
    running = ""

    def header(self):
        if self.page_no() == 1 or not self.running:
            return
        self.set_y(8); self.set_font("Helvetica", "", 8); self.set_text_color(*MUT)
        self.cell(0, 5, self.running, align="L")
        self.set_draw_color(*RULE); self.line(14, 15, 196, 15)

    def footer(self):
        self.set_y(-14); self.set_font("Helvetica", "", 8); self.set_text_color(*MUT)
        self.cell(0, 5, f"Antiquarian's Cage   -   Page {self.page_no()}", align="C")

    # blocks
    def h1(self, t):
        self.set_x(self.l_margin)
        self.ln(1); self.set_font("Helvetica", "B", 19); self.set_text_color(*INK)
        self.multi_cell(0, 9, t, new_x="LMARGIN", new_y="NEXT"); self.ln(1)

    def h2(self, t):
        self.set_x(self.l_margin)
        self.ln(3); self.set_font("Helvetica", "B", 13); self.set_text_color(*GREEN_D)
        self.multi_cell(0, 7, t, new_x="LMARGIN", new_y="NEXT"); y = self.get_y()
        self.set_draw_color(*RULE); self.line(14, y, 196, y); self.ln(2)

    def p(self, t):
        self.set_x(self.l_margin)
        self.set_font("Helvetica", "", 10.5); self.set_text_color(*INK)
        self.multi_cell(0, 5.6, t, new_x="LMARGIN", new_y="NEXT"); self.ln(1)

    def mut(self, t):
        self.set_x(self.l_margin)
        self.set_font("Helvetica", "I", 9.5); self.set_text_color(*MUT)
        self.multi_cell(0, 5.2, t, new_x="LMARGIN", new_y="NEXT"); self.ln(1)

    def bullet(self, t):
        self.set_x(self.l_margin)
        self.set_font("Helvetica", "", 10.5); x = self.get_x()
        self.set_text_color(*GREEN); self.cell(5, 5.6, chr(149))
        self.set_text_color(*INK); self.set_x(x + 5)
        self.multi_cell(self.epw - 5, 5.6, t, new_x="LMARGIN", new_y="NEXT")

    def cmd(self, lines):
        self.ln(1)
        if isinstance(lines, str):
            lines = [lines]
        self.set_font("Courier", "", 9.3)
        wrapped = []
        for ln in lines:
            wrapped.extend(textwrap.wrap(ln, 92) or [""])
        lh, pad = 5.0, 2.6
        h = lh * len(wrapped) + pad * 2
        x, y = self.get_x(), self.get_y()
        if y + h > self.h - 16:
            self.add_page(); x, y = self.get_x(), self.get_y()
        self.set_fill_color(*CODEBG); self.set_draw_color(*RULE)
        self.rect(x, y, self.epw, h, style="DF")
        self.set_xy(x + 3, y + pad); self.set_text_color(*CODEFG)
        for w in wrapped:
            self.set_x(x + 3); self.cell(self.epw - 6, lh, w); self.ln(lh)
        self.set_y(y + h); self.ln(2)

    def step(self, n, title):
        self.ln(2); x, y = self.get_x(), self.get_y()
        if y + 12 > self.h - 16:
            self.add_page(); x, y = self.get_x(), self.get_y()
        self.set_fill_color(*GREEN); self.rect(x, y, 7, 7, style="F")
        self.set_text_color(255, 255, 255); self.set_font("Helvetica", "B", 10)
        self.text(x + (2.1 if n < 10 else 1.0), y + 5, str(n))
        self.set_xy(x + 10, y); self.set_font("Helvetica", "B", 12.5); self.set_text_color(*INK)
        self.multi_cell(self.epw - 10, 7, title); self.ln(1)

    def cover(self, title, subtitle, who):
        if LOGO.exists():
            self.image(str(LOGO), x=(210 - 26) / 2, y=22, w=26); self.set_y(52)
        self.set_font("Helvetica", "B", 23); self.set_text_color(*INK)
        self.cell(0, 11, "Antiquarian's Cage", align="C", new_x="LMARGIN", new_y="NEXT")
        self.set_font("Helvetica", "B", 14); self.set_text_color(*GREEN_D)
        self.multi_cell(0, 8, title, align="C"); self.ln(0.5)
        self.set_font("Helvetica", "", 10.5); self.set_text_color(*MUT)
        self.cell(0, 6, subtitle, align="C", new_x="LMARGIN", new_y="NEXT")
        self.ln(3); self.set_draw_color(*RULE); self.line(62, self.get_y(), 148, self.get_y()); self.ln(3)
        # audience chip
        self.set_font("Helvetica", "B", 9); self.set_text_color(*GREEN_D)
        self.cell(0, 6, "WHO THIS IS FOR:  " + who, align="C", new_x="LMARGIN", new_y="NEXT")
        self.ln(2)

    def part(self, label, title):
        self.add_page(); self.ln(10)
        self.set_font("Helvetica", "B", 10); self.set_text_color(*GREEN)
        self.cell(0, 7, label, align="L", new_x="LMARGIN", new_y="NEXT")
        self.set_font("Helvetica", "B", 22); self.set_text_color(*INK)
        self.multi_cell(0, 10, title); y = self.get_y() + 1
        self.set_draw_color(*GREEN); self.set_line_width(0.6); self.line(14, y, 60, y); self.set_line_width(0.2)
        self.ln(5)


def new_doc(running):
    d = Doc(format="A4"); d.running = running
    d.set_auto_page_break(auto=True, margin=16); d.set_margins(14, 16, 14)
    return d


# ---------------------------------------------------------------- ADMIN CONTENT
def admin_body(d: Doc):
    d.h2("Your role")
    d.p("As an administrator you create a one-time enrollment token in the console and hand it, together with the "
        "endpoint package, to the person who will install the agent on the target computer. When they finish, the "
        "device appears in your console and you can manage it.")

    d.h2("Before you start")
    d.bullet("Console access as Super Admin or an Admin with the devices:manage permission.")
    d.bullet("The endpoint package (endpoint.zip), containing: " + PKG + ".")
    d.bullet("The console URL. This guide uses: " + SERVER)

    d.h2("Procedure")
    d.step(1, "Sign in to the console")
    d.p("Open the Antiquarian's Cage console - the desktop app or the web console at " + SERVER + " - and sign in "
        "with your administrator account.")

    d.step(2, "Generate an enrollment token")
    d.p("Go to Endpoints and click \"Enrol endpoint\" (top right). In the dialog:")
    d.bullet("Label - who or what this endpoint is for (e.g. the person's name or asset tag).")
    d.bullet("Assign to employee - optional; links the device to an employee record.")
    d.bullet("Valid for - how long the token stays usable (e.g. 1 hour, 12 hours).")
    d.p("Click Generate token and copy it. It looks like this:")
    d.cmd("XXXXX-XXXXX-XXXXX-XXXXX-XXXXX")
    d.mut("The token is single-use and time-limited: it works once to obtain a device certificate, then it is spent. "
          "The device generates its own key - the token never carries a password.")

    d.step(3, "Send the package and token to the endpoint user")
    d.p("Give the person two things:")
    d.bullet("The endpoint package - endpoint.zip (the five files above).")
    d.bullet("The enrollment token you just generated.")
    d.p("Then hand them the \"Endpoint Setup Guide\" so they can install it themselves.")
    d.mut("Treat the token like a credential: send it over a trusted channel, and don't post it publicly. If it is "
          "ever exposed, revoke it (see below) and issue a new one.")

    d.step(4, "The user enrols and installs")
    d.p("On their machine, from an elevated PowerShell, they enrol with the token and run the installer. In short, the "
        "commands they run are:")
    d.cmd([r'.\cage-agent.exe enroll --server ' + SERVER + ' --token THE-TOKEN',
           r'.\install.ps1'])
    d.p("The full endpoint-side steps are in the Endpoint Setup Guide.")

    d.step(5, "Confirm the endpoint appears")
    d.p("Back in Endpoints, the device shows up within about 15 seconds of its first check-in: its status is active "
        "and \"Last heartbeat\" starts updating. From here you can assign an owner, apply policies, and use remote "
        "control, scripts, groups and the rest.")

    d.h2("Managing enrollment tokens")
    d.bullet("Tokens are listed under Endpoints -> Enrollment tokens, with their state (unused / used), creation time "
             "and expiry.")
    d.bullet("Revoke any token that may have been exposed or is no longer needed - an unused revoked token can no "
             "longer enrol a device.")
    d.bullet("Each token enrols exactly one device; generate a separate token per endpoint.")

    d.h2("After enrollment - what you can now do")
    d.bullet("See live inventory, connectivity, compliance and the activity timeline for the device.")
    d.bullet("Remote control: assistance, Remote desktop (RDP), live-response shell, and Remote screen (works on any "
             "Windows edition, across any network).")
    d.bullet("Deploy scripts, build dynamic groups and run bulk actions, review patch status, geolocation and alerts.")

    d.h2("Security notes")
    d.bullet("The token is the only secret you hand out, it is single-use, and every enrolment and action is audited.")
    d.bullet("Admin isolation and role-based access control govern who can see and manage which endpoints.")


# ------------------------------------------------------------- ENDPOINT CONTENT
def endpoint_body(d: Doc):
    d.h2("What this is")
    d.p("Your administrator sent you a package and a one-time token to connect this computer to Antiquarian's Cage, "
        "your organisation's endpoint-management system. These steps install a small management agent. You only do "
        "this once.")

    d.h2("What you received")
    d.bullet("endpoint.zip - a package containing: " + PKG + ".")
    d.bullet("An enrollment token - a code like XXXXX-XXXXX-XXXXX-XXXXX-XXXXX.")
    d.mut("If you are missing either of these, ask your administrator before continuing. The token is time-limited, so "
          "do this soon after you receive it.")

    d.h2("Install the agent")
    d.step(1, "Unzip the package")
    d.p("Save endpoint.zip (for example to your Downloads folder) and extract it. You can right-click -> Extract All, "
        "or in PowerShell:")
    d.cmd(r'Expand-Archive -Path "$env:USERPROFILE\Downloads\endpoint.zip" -DestinationPath "$env:USERPROFILE\Downloads\endpoint" -Force')

    d.step(2, "Open PowerShell as Administrator and prepare the folder")
    d.p("Click Start, type \"PowerShell\", right-click Windows PowerShell and choose \"Run as administrator\". Then go "
        "to the folder, unblock the downloaded files, and allow the scripts to run in this window only:")
    d.cmd([r'cd "$env:USERPROFILE\Downloads\endpoint"',
           r'Get-ChildItem . -Recurse | Unblock-File',
           r'Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force'])
    d.mut("Administrator rights are required: enrolment writes to C:\\ProgramData and the installer registers a service "
          "and a scheduled task. -Scope Process only affects this one window.")

    d.step(3, "Enrol this computer")
    d.p("Replace THE-TOKEN with the token your administrator gave you. The \".\\\" in front is required - PowerShell "
        "will not run a program from the current folder without it.")
    d.cmd(r'.\cage-agent.exe enroll --server ' + SERVER + ' --token THE-TOKEN')
    d.mut("If this fails with \"invalid or expired token\", ask your administrator for a fresh one and try again.")

    d.step(4, "Install the agent")
    d.cmd(r'.\install.ps1')

    d.step(5, "Verify and tell your administrator")
    d.p("Check the status, then let your administrator know - the computer should appear in their console within about "
        "15 seconds.")
    d.cmd(r'.\cage-agent.exe status')

    d.h2("If something goes wrong")
    d.bullet("\"running scripts is disabled on this system\" - you missed the Set-ExecutionPolicy line in step 2; run "
             "it, then retry.")
    d.bullet("\"'install.ps1' is not recognized\" or \"'cage-agent.exe' is not recognized\" - add \".\\\" in front, "
             "e.g. .\\install.ps1 and .\\cage-agent.exe.")
    d.bullet("A blue \"Windows protected your PC\" (SmartScreen) box - the files are unsigned; click \"More info\" then "
             "\"Run anyway\" (or confirm with your administrator first).")
    d.bullet("\"invalid or expired token\" - tokens are single-use and time-limited; ask your administrator for a new "
             "one.")

    d.h2("Updating or removing it later")
    d.p("To update to a newer build your administrator sends, run these from the new package (your enrolment is kept, "
        "so no new token is needed):")
    d.cmd([r'.\uninstall.ps1', r'.\install.ps1'])
    d.p("To remove the agent completely, run .\\uninstall.ps1 (add -Purge only if your administrator asks, as that also "
        "deletes the device identity).")

    d.h2("What the agent does")
    d.bullet("It reports this computer's inventory (hardware, OS, security posture) and status to your administrator.")
    d.bullet("During any remote session a visible banner is shown on this screen for the whole session, and everything "
             "is recorded in the audit trail.")


# ---------------------------------------------------------------- build the PDFs
# 1) Admin
a = new_doc("Antiquarian's Cage  -  Administrator Enrollment Guide")
a.add_page()
a.cover("Administrator Guide", "Enrolling a new endpoint - generate a token and send the package",
        "Super Admins & Admins who manage the console")
admin_body(a)
a.output(str(DL / "Antiquarians-Cage-Admin-Enrollment-Guide.pdf"))

# 2) Endpoint
e = new_doc("Antiquarian's Cage  -  Endpoint Setup Guide")
e.add_page()
e.cover("Endpoint Setup Guide", "Install the agent on your computer - received a package and a token",
        "The person installing the agent on the endpoint")
endpoint_body(e)
e.output(str(DL / "Antiquarians-Cage-Endpoint-Setup-Guide.pdf"))

# 3) Combined
c = new_doc("Antiquarian's Cage  -  Endpoint Enrollment Guide")
c.add_page()
c.cover("Endpoint Enrollment Guide", "The complete procedure - for the administrator and the endpoint user",
        "Administrators (Part 1) and endpoint users (Part 2)")
c.part("PART 1", "Administrator Guide")
admin_body(c)
c.part("PART 2", "Endpoint Setup Guide")
endpoint_body(c)
c.output(str(DL / "Antiquarians-Cage-Enrollment-Guide-Complete.pdf"))

print("OK admin:", a.page_no(), "| endpoint:", e.page_no(), "| combined:", c.page_no())
