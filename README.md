

![Offline](https://img.shields.io/badge/Network-100%25_Offline-success)
![No Telemetry](https://img.shields.io/badge/Telemetry-None-blue)
![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-lightgrey)
![License](https://img.shields.io/github/license/avivsky/VulnDiscovery)
[![VirusTotal](https://img.shields.io/badge/VirusTotal-Scan_Report-brightgreen?logo=virustotal)](https://www.virustotal.com/)
# VulnDetector

סקריפט Python לסריקת כל התוכנות המותקנות על מחשב Windows, בדיקת פגיעויות CVE מול מאגר NIST NVD, סינון אוטומטי לפגיעויות החמורות ביותר (High / Critical), חישוב הגרסה החדשה הנקייה שפותרת את כל הפגיעויות עד האחרונה, ואיתור קישור ההורדה מהאתר הרשמי.

## התקנה

```powershell
pip install -r requirements.txt
```

## הרצה מהירה

### ממשק גרפי (GUI) עם בחירת רמת דקויות / נוקשות
```powershell
python gui.py
```
או דרך הסקריפט הראשי:
```powershell
python scan.py --gui
```
בממשק ניתן לבחור בין רמות נוקשות (מ-"מחמיר מאוד - כולל Low" ועד "Critical בלבד" או סף CVSS מותאם אישית), ולשנות את רמת הדקויות בזמן אמת גם לאחר הסריקה.

### שורת פקודה (CLI)
```powershell
python scan.py
```

### אפשרויות נוספות

- פתיחת דוח ה-HTML אוטומטית בדפדפן בסיום:
  ```powershell
  python scan.py --open-report
  ```
- סריקה מהירה יותר עם מפתח NVD API (חינמי מ-NIST):
  ```powershell
  $env:NVD_API_KEY="YOUR_KEY"
  python scan.py
  ```
- סינון לפי תוכנה ספציפית:
  ```powershell
  python scan.py --filter "7-Zip"
  ```
- הצגת כל דרגות החומרה (כולל Medium/Low) וללא הגבלת כמות CVEs:
  ```powershell
  python scan.py --all-cves
  ```
- הורדה בפועל של קובצי ההתקנה הרשמיים שנמצאו לתיקיית `downloads`:
  ```powershell
  python scan.py --download
  ```

## תוצרים

בסיום כל הרצה נוצרים:
1. דוח מפורט בטרמינל.
2. דוח HTML מעוצב בתיקייה `reports/vuln_report_<timestamp>.html`.
3. דוח JSON בתיקייה `reports/vuln_report_<timestamp>.json`.
