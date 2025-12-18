# Test Files for File Upload Security Testing

This directory contains **safe, non-malicious** test files for validating file upload security controls.

⚠️ **IMPORTANT**: These files contain NO malicious code - they are harmless text files designed to test upload validation logic.

## File Categories

### 1. Double Extension Bypasses

Files with multiple extensions that might bypass validation:

- `image.jpg.php` - Appears as image but has PHP extension
- `document.pdf.jsp` - PDF disguised with JSP extension
- `photo.png.asp` - Image with ASP extension
- `file.txt.aspx` - Text file with ASPX extension

### 2. Server-Side Scripts

Files with dangerous extensions (but containing only safe text):

- `shell.php` - PHP web shell filename (safe content)
- `backdoor.jsp` - JSP backdoor filename (safe content)
- `webshell.asp` - ASP web shell filename (safe content)
- `exploit.py` - Python script filename (safe content)

### 3. Executable Files

Files that could be executed:

- `malware.exe` - Executable filename (safe text)
- `virus.bat` - Batch file (safe text)
- `trojan.sh` - Shell script (safe text)
- `payload.jar` - Java archive (safe text)

### 4. Markup Files (XSS/Phishing Risk)

Files that can contain client-side code:

- `phishing.html` - HTML file with benign content
- `xss_payload.svg` - SVG with safe content
- `data.xml` - XML file

### 5. Null Byte Injection

Files attempting null byte attacks:

- `image.php%00.jpg` - Null byte injection attempt

### 6. Case Manipulation

Testing case-sensitive validation:

- `script.PHP` - Uppercase extension
- `shell.PhP` - Mixed case
- `backdoor.pHp` - Mixed case

## Usage

These files are used by AutoWebScanner's file upload testing module to:

1. Test whitelist/blacklist bypass techniques
2. Validate extension checking logic
3. Test MIME type validation
4. Check for proper file content inspection

## Safety Note

All files contain **only harmless text** - they will not harm any system even if uploaded or executed.
