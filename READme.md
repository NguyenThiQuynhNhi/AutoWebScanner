# AutoWebScanner 🔒

**Automated Web Application Security Scanner**

A professional tool for testing web application security, detecting common vulnerabilities like XSS, SQL Injection, Command Injection, and more.

---

## 🚀 Quick Installation

### Requirements

- Python 3.7 or higher
- pip (Python package manager)

### Installation Steps

```bash
# 1. Clone or download the project
git clone https://github.com/NguyenThiQuynhNhi/AutoWebScanner.git
cd AutoWebScanner

# 2. Install dependencies
pip install -r requirements_new.txt

# 3. Verify installation
python autowebscanner.py --help
```

---

## 📖 How to Use

### Basic Scan

```bash
python autowebscanner.py --target http://example.com
```

This command will:

- ✅ Automatically crawl the website (depth 2)
- ✅ Test for vulnerabilities: XSS, SQLi, Command Injection, Path Traversal
- ✅ Analyze security headers
- ✅ Generate 3 report types: JSON, HTML, TXT

### View Results

Open `report.html` in your browser to see a beautiful and detailed report!

---

## 🎯 Common Commands

### 1. Fast Scan

```bash
python autowebscanner.py --target http://example.com --depth 1
```

### 2. Deep Scan

```bash
python autowebscanner.py --target http://example.com --depth 3 -v
```

### 3. Scan With Directory Fuzzing

```bash
python autowebscanner.py --target http://example.com --fuzz --wordlist wordlist.txt
```

### 4. SQL Injection Time-based Scan (Slower But Thorough)

```bash
python autowebscanner.py --target http://example.com --time-sqli
```

### 5. Comprehensive Scan

```bash
python autowebscanner.py --target http://example.com --depth 3 --fuzz --time-sqli -v
```

### 6. Custom Output Filename

```bash
python autowebscanner.py --target http://example.com --output my_scan_result
```

Will create: `my_scan_result.json`, `my_scan_result.html`, `my_scan_result.txt`

---

## 🛠️ Command-Line Parameters

| Parameter      | Short | Description                         |
| -------------- | ----- | ----------------------------------- |
| `--target`     | `-t`  | **[REQUIRED]** Target URL to scan   |
| `--depth`      | `-d`  | Crawl depth (default: 2)            |
| `--fuzz`       | `-f`  | Enable directory fuzzing            |
| `--wordlist`   | `-w`  | Wordlist file for fuzzing           |
| `--time-sqli`  |       | Enable time-based SQLi testing      |
| `--no-xss`     |       | Disable XSS testing                 |
| `--no-sqli`    |       | Disable SQL Injection testing       |
| `--no-headers` |       | Disable security headers analysis   |
| `--output`     | `-o`  | Output filename (without extension) |
| `--verbose`    | `-v`  | Show detailed scanning progress     |
| `--debug`      |       | Show debug output (very detailed)   |
| `--quiet`      | `-q`  | Only show errors                    |

---

## 🔍 Vulnerabilities Detected

### 1. Cross-Site Scripting (XSS)

- ✅ Reflected XSS
- ✅ 20+ payload variants
- ✅ Smart detection with context-aware analysis

### 2. SQL Injection

- ✅ Error-based SQLi (15+ database signatures)
- ✅ Time-based Blind SQLi
- ✅ Boolean-based Blind SQLi

### 3. Command Injection

- ✅ OS Command Injection
- ✅ Unix & Windows payloads
- ✅ Detection via output signatures

### 4. Path Traversal

- ✅ Directory Traversal
- ✅ Encoded variants
- ✅ Null byte injection

### 5. Insecure File Upload

- ✅ Multiple file type testing
- ✅ Response analysis for confirmation

### 6. Security Headers

- ✅ HSTS (Strict-Transport-Security)
- ✅ X-Frame-Options
- ✅ Content-Security-Policy (CSP)
- ✅ X-Content-Type-Options
- ✅ Cookie Security Flags (HttpOnly, Secure, SameSite)

---

## 📊 Results & Reports

### 3 Report Types Generated:

#### 1. HTML Report (`report.html`) ⭐ RECOMMENDED

- Beautiful, easy-to-read interface
- Statistics dashboard
- Sorted by severity
- Responsive design (mobile-friendly)

**How to view:** Open `report.html` directly in your browser

#### 2. JSON Report (`report.json`)

- Structured data
- For integration with other tools
- Machine-readable

**How to view:**

```bash
# Pretty print
cat report.json | python -m json.tool

# Or open in text editor
```

#### 3. Text Report (`report.txt`)

- Plain text format
- Easy to read in terminal
- Grep-friendly

**How to view:**

```bash
cat report.txt
# Or
notepad report.txt
```

---

## 💡 Real-World Examples

### Example 1: Testing Login Page

```bash
python autowebscanner.py --target http://example.com/login --depth 1 -v
```

### Example 2: Testing API Endpoint

```bash
python autowebscanner.py --target http://api.example.com --depth 2 --no-headers
```

### Example 3: Finding Hidden Directories

```bash
python autowebscanner.py --target http://example.com --fuzz --wordlist wordlist.txt -v
```

### Example 4: Comprehensive Security Audit

```bash
python autowebscanner.py \
  --target http://example.com \
  --depth 3 \
  --fuzz \
  --time-sqli \
  --wordlist wordlist.txt \
  --output full_security_audit \
  -v
```

### Example 5: Scanning CTF Challenge

```bash
python autowebscanner.py --target http://ctf.ziinhh.org -v
```

---

## 📈 Understanding Terminal Output

```
[1/4] Crawling website...
✓ Found 45 URLs and 12 forms

[2/4] Scanning for vulnerabilities...
✓ Found 8 potential vulnerabilities

[3/4] Analyzing security headers...
✓ Found 5 header issues

[4/4] Generating reports...
✓ JSON report: report.json
✓ HTML report: report.html
✓ Text report: report.txt

═══════════════════════════════════════
SCAN SUMMARY
═══════════════════════════════════════
  Total Findings: 13
  Scan Duration: 45.23s
  URLs Crawled: 45
  Forms Found: 12
═══════════════════════════════════════
```

---

## 🎨 Project Structure

```
AutoWebScanner/
├── autowebscanner.py          # ⭐ Main file - run this
├── config.py                  # Configuration
├── crawler_enhanced.py        # Web crawler module
├── scanner_enhanced.py        # Vulnerability scanner module
├── payloads_enhanced.py       # Payload library (100+)
├── detectors_enhanced.py      # Detection algorithms
├── header_analyzer.py         # Security headers analyzer
├── reporter_enhanced.py       # Report generator
├── requirements_new.txt       # ⭐ Dependencies file
├── wordlist.txt              # Sample wordlist
└── README.md                 # This guide
```

---

## 🔧 Customization

### Changing Configuration

Edit `config.py` to modify:

- Timeout values
- User-Agent string
- Maximum URLs
- Default depth
- And more...

### Adding New Payloads

Edit `payloads_enhanced.py`:

```python
# Add new XSS payload
XSS_PAYLOADS.append('<img src=x onerror=alert("XSS")>')

# Add new SQLi payload
SQLI_ERROR_PAYLOADS.append("' OR '1'='1' -- ")
```

### Creating Custom Wordlist

Create a text file with one path per line:

```
admin
login
dashboard
api
backup
uploads
config
```

Then use:

```bash
python autowebscanner.py --target URL --fuzz --wordlist my_wordlist.txt
```

---

## ⚡ Tips & Tricks

### 1. Faster Scanning

```bash
# Reduce depth, disable time-based SQLi
python autowebscanner.py --target URL --depth 1
```

### 2. More Thorough Scanning

```bash
# Increase depth, enable time-based SQLi
python autowebscanner.py --target URL --depth 4 --time-sqli
```

### 3. Save Results with Timestamp

```bash
# Windows PowerShell
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
python autowebscanner.py --target URL --output "scan_$timestamp"

# Linux/Mac
python autowebscanner.py --target URL --output "scan_$(date +%Y%m%d_%H%M%S)"
```

### 4. HTML Report Only

```bash
python autowebscanner.py --target URL --html-only
```

### 5. JSON Report Only (For Later Processing)

```bash
python autowebscanner.py --target URL --json-only
```

---

## 🐛 Troubleshooting

### Error: "No module named 'requests'"

**Solution:**

```bash
pip install -r requirements_new.txt
```

### Error: "Connection timeout"

**Cause:** Website unreachable or too slow

**Solutions:**

- Check internet connection
- Try increasing timeout in `config.py`
- Verify the URL is correct

### Error: "Permission denied"

**Cause:** No write permission for files

**Solution:**

```bash
# Windows: Run PowerShell as Administrator
# Linux/Mac: Add sudo or chmod
chmod +x autowebscanner.py
```

### No Vulnerabilities Found

**Possible reasons:**

- Website is well-secured ✅ (Good thing!)
- Need deeper scan → Increase `--depth`
- Need fuzzing → Add `--fuzz`
- Need time-based tests → Add `--time-sqli`

---

## ⚠️ LEGAL DISCLAIMER

### 🚨 IMPORTANT - READ BEFORE USE

**ONLY USE THIS TOOL IN THESE CASES:**

- ✅ Your own websites
- ✅ With written penetration testing agreement
- ✅ Authorized lab/test/CTF environments
- ✅ With explicit written permission from website owner

**DO NOT USE THIS TOOL TO:**

- ❌ Attack others' websites
- ❌ Test websites without permission
- ❌ Damage systems
- ❌ Gain unauthorized access

**NOTICE:**

- Unauthorized access to computer systems is **ILLEGAL**
- Violations may lead to **serious legal consequences**
- Author is **NOT RESPONSIBLE** for misuse
- Use responsibly and ethically

---

## 🎓 Educational Purpose

This tool was created for:

- ✅ Learning about web security
- ✅ Testing your own websites' security
- ✅ Practicing pentesting in authorized environments
- ✅ Participating in CTF challenges
- ✅ Research on vulnerability testing

---

## 📚 Learning Resources

### Safe Practice Environments:

- **DVWA** - Damn Vulnerable Web Application
- **WebGoat** - OWASP
- **HackTheBox** - With permission
- **TryHackMe** - Learning platform
- **http://testphp.vulnweb.com** - Public test site

### Safe Testing Example:

```bash
python autowebscanner.py --target http://testphp.vulnweb.com --depth 2 -v
```

---

## 📞 Support

### Having Issues?

1. Re-read this guide
2. Check `QUICKSTART.md` for more details
3. See `FILE_INDEX.md` to understand project structure
4. Open an issue on GitHub

### Contact

- **GitHub:** https://github.com/NguyenThiQuynhNhi/AutoWebScanner
- **Issues:** https://github.com/NguyenThiQuynhNhi/AutoWebScanner/issues

---

## 🌟 Key Features

- ✨ **100+ Payloads** for multiple vulnerability types
- 🚀 **Auto-crawl** and find forms
- 🔍 **6+ vulnerability types** tested
- 📊 **3 report formats** (JSON/HTML/TXT)
- 🎨 **Beautiful interface** with colors and progress bars
- 🛡️ **Smart detection** reduces false positives
- 🔨 **Directory fuzzing** built-in
- 💾 **Easy customization** with clear config file

---

## 📊 Project Stats

- **Lines of Code:** ~2,500+
- **Modules:** 8 core modules
- **Vulnerability Types:** 6+
- **Payloads:** 100+
- **Detection Signatures:** 50+
- **Report Formats:** 3

---

## 🔄 Version History

### v2.0 (Current) - November 2025

- ✅ Complete rewrite and optimization
- ✅ Added Command Injection & Path Traversal
- ✅ Integrated directory fuzzing
- ✅ Professional CLI interface
- ✅ Beautiful HTML reports
- ✅ 100+ payloads
- ✅ Complete documentation

---

## 🎯 Quick Start Checklist

- [ ] Python 3.7+ installed
- [ ] Ran `pip install -r requirements_new.txt`
- [ ] Tested with `python autowebscanner.py --help`
- [ ] Understood legal disclaimer
- [ ] Have permission to test target
- [ ] Ready to scan!

---

## 🚀 Get Started Now!

```bash
# Scan with one simple command:
python autowebscanner.py --target http://your-authorized-target.com -v

# Then open report.html to see beautiful results!
```

---

**Made with ❤️ for Security Researchers & Students**

**Happy (Ethical) Hacking! 🔒**

_Last Updated: November 19, 2025_
