import os
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import A4


def generate_sample_av_pdf(output_path: str, noise_pages: int = 25) -> str:
    """
    Generates a realistic multi-page Antivirus Full-Disk Scan PDF report
    containing thousands of system file paths alongside installed software artifacts.
    """
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    c = canvas.Canvas(output_path, pagesize=A4)
    _, height = A4

    # Page 1: AV Scan Header & Key Software Paths
    c.setFont("Courier", 8.5)
    header_lines = [
        "ENTERPRISE ENDPOINT ANTIVIRUS - FULL DISK SCAN REPORT",
        "Scan Profile: Deep System & Drive C:\\ Inventory Audit",
        "Status: Clean (0 Active Malware Threats) | Total Objects Enumerated: 148,920",
        "--------------------------------------------------------------------------------",
        r"2026-12-15 14:10:02 [OK] C:\Program Files\Google\Chrome\Application\128.0.6613.84\chrome.exe",
        r"2026-12-15 14:10:03 [OK] C:\Program Files\Google\Chrome\Application\128.0.6613.84\chrome.dll",
        r"2026-12-15 14:11:18 [OK] C:\Program Files\Adobe\Acrobat DC\Acrobat\AcroRd32.exe",
        r"2026-12-15 14:11:19 [OK] C:\ProgramData\Adobe\Setup\AcroRdrDC202500120577_en_US.exe",
        r"2026-12-15 14:12:44 [OK] C:\Program Files\WinRAR\WinRAR.exe",
        r"2026-12-15 14:12:45 [OK] C:\Users\Admin\Downloads\winrar-x64-701.exe",
        r"2026-12-15 14:14:09 [OK] C:\Program Files\7-Zip\7zFM.exe",
        r"2026-12-15 14:14:10 [OK] C:\Users\Admin\Downloads\7z2406-x64.exe",
        r"2026-12-15 14:16:22 [OK] C:\Program Files\VideoLAN\VLC\vlc.exe",
        r"2026-12-15 14:16:23 [OK] C:\Users\Admin\Downloads\vlc-3.0.20-win64.exe",
        r"2026-12-15 14:18:50 [OK] C:\Program Files\Wireshark\Wireshark.exe",
        r"2026-12-15 14:18:51 [OK] C:\Users\Admin\Downloads\Wireshark-win64-4.2.5.exe",
        r"2026-12-15 14:20:11 [OK] C:\Program Files\Python311\python.exe",
        r"2026-12-15 14:21:05 [OK] C:\Program Files\Git\cmd\git.exe",
    ]
    y = height - 40
    for line in header_lines:
        c.drawString(30, y, line)
        y -= 13
    c.showPage()

    # Simulate realistic Windows System32 / WinSxS noise pages
    for idx in range(2, noise_pages + 1):
        c.setFont("Courier", 8)
        y = height - 36
        c.drawString(30, y, f"--- AV Scan Log Page {idx} / {noise_pages} ---")
        y -= 12
        for row in range(45):
            c.drawString(
                30,
                y,
                rf"2026-12-15 14:{idx % 59:02d}:{row % 59:02d} [OK] C:\Windows\WinSxS\amd64_microsoft-windows-core_{idx}_{row}\module_{row}.dll"
            )
            y -= 12
        c.showPage()

    c.save()
    return output_path
