# AutoWebScanner 🔒

**Automated Web Application Security Scanner**

A comprehensive security testing tool that automatically detects vulnerabilities in web applications including XSS, SQL Injection, Command Injection, Path Traversal, File Upload issues, and security misconfigurations.

---

## 🚀 Installation

### Requirements

- Python 3.7 or higher
- pip (Python package manager)

### Setup

```bash
# 1. Clone the repository
git clone https://github.com/NguyenThiQuynhNhi/AutoWebScanner.git
cd AutoWebScanner

# 2. Install dependencies
pip install -r requirements.txt

# 3. Verify installation
python autowebscanner.py --help
```

---

## 📖 Usage

### Basic Scan

```bash
python autowebscanner.py --target http://example.com
```

This performs a complete security scan:

- Crawls the website (default depth: 2)
- Tests for XSS, SQLi, Command Injection, Path Traversal, File Upload vulnerabilities
- Analyzes security headers
- Generates comprehensive reports in JSON, HTML, and TXT formats

### View Results

Open `report.html` in your browser for the full interactive report with remediation guidance.

---

## 🎯 Command Options

### Common Usage Patterns

**Quick scan (faster):**

```bash
python autowebscanner.py --target http://example.com --depth 1
```

**Deep scan (more thorough):**

```bash
python autowebscanner.py --target http://example.com --depth 3 -v
```

**Scan with directory fuzzing:**

```bash
python autowebscanner.py --target http://example.com --fuzz --wordlist wordlist.txt
```

**Include time-based SQL injection tests:**

```bash
python autowebscanner.py --target http://example.com --time-sqli
```

**Custom output filename:**

```bash
python autowebscanner.py --target http://example.com --output my_scan
```

Generates: `my_scan.json`, `my_scan.html`, `my_scan.txt`

### All Parameters

| Parameter      | Short | Description                         |
| -------------- | ----- | ----------------------------------- |
| `--target`     | `-t`  | **[REQUIRED]** Target URL to scan   |
| `--depth`      | `-d`  | Crawl depth (default: 2)            |
| `--fuzz`       | `-f`  | Enable directory fuzzing            |
| `--wordlist`   | `-w`  | Custom wordlist for fuzzing         |
| `--time-sqli`  |       | Enable time-based SQLi tests        |
| `--no-xss`     |       | Skip XSS testing                    |
| `--no-sqli`    |       | Skip SQL Injection testing          |
| `--no-headers` |       | Skip security headers analysis      |
| `--output`     | `-o`  | Output filename (without extension) |
| `--verbose`    | `-v`  | Detailed progress output            |
| `--debug`      |       | Debug-level logging                 |
| `--quiet`      | `-q`  | Show errors only                    |

---

## 🔍 Detection Capabilities

### Vulnerabilities Tested

**Cross-Site Scripting (XSS)**

- Reflected XSS in URL parameters and forms
- 50+ payload variants including event handlers, script tags, encoded payloads
- Path-based XSS injection
- Context-aware detection

**SQL Injection**

- Error-based detection (MySQL, PostgreSQL, MSSQL, Oracle)
- Time-based blind SQLi
- Boolean-based blind SQLi
- UNION-based data extraction attempts
- 60+ payload variations

**Command Injection**

- OS command execution testing
- Unix and Windows payload variants
- Output signature detection

**Path Traversal**

- Directory traversal attempts
- Encoded path variants
- Null byte injection

**Insecure File Upload** ⭐ Enhanced

- 15 comprehensive test files (PHP, JSP, ASP, Python, executables, HTML, SVG, XML)
- Server-side script detection with RCE verification
- Double extension bypass testing (.jpg.php, .pdf.jsp, .png.asp)
- Case sensitivity bypass (.PHP, .PhP)
- 7-layer detection system with proof-of-concept generation
- Upload path extraction and file location discovery
- Content verification using markers
- Detailed exploitation steps with CURL commands

**Security Misconfigurations**

- Missing security headers (HSTS, CSP, X-Frame-Options, etc.)
- Insecure cookie configurations
- Missing HttpOnly, Secure, SameSite flags

---

## 📊 Reports

### Three Report Formats

**1. HTML Report (recommended)**

- Interactive web interface
- Statistics dashboard
- Findings grouped by vulnerability type
- Consolidated remediation guidance with code examples
- OWASP references and security resources

**2. JSON Report**

- Structured machine-readable format
- Complete remediation data
- Integration-friendly for automation tools

**3. Text Report**

- Plain text format
- Terminal-friendly
- Grep-friendly structure
- Quick command-line review

### Report Content

Each vulnerability finding includes:

- Severity level (HIGH, MEDIUM, LOW, INFO)
- Affected URL and parameters
- Test payload used
- Proof-of-concept exploit
- **Remediation recommendations** (consolidated per vulnerability type)
- **Code examples** showing secure implementations
- **OWASP references** for further reading

---

## 💡 Examples

### Testing a Login Page

```bash
python autowebscanner.py --target http://example.com/login --depth 1 -v
```

### Comprehensive Security Audit

```bash
python autowebscanner.py --target http://example.com --depth 3 --fuzz --time-sqli -v
```

### Finding Hidden Directories

```bash
python autowebscanner.py --target http://example.com --fuzz --wordlist big_wordlist.txt
```

### Save with Timestamp

```bash
# Windows PowerShell
python autowebscanner.py --target URL --output "scan_$(Get-Date -Format 'yyyyMMdd_HHmmss')"

# Linux/Mac
python autowebscanner.py --target URL --output "scan_$(date +%Y%m%d_%H%M%S)"
```

---

## 🔧 Customization

### Configuration

Edit `config.py` to modify:

- Timeout values
- User-Agent string
- Maximum crawled URLs
- Request delays
- Default scan depth

### Adding Payloads

Edit `payloads.py` to add custom test payloads:

```python
XSS_PAYLOADS.append('<img src=x onerror=alert("XSS")>')
SQLI_ERROR_PAYLOADS.append("' OR '1'='1' --")
```

### Custom Wordlists

Create a text file with one path per line:

```
admin
login
dashboard
api
uploads
```

Use with: `--fuzz --wordlist custom_paths.txt`

---

## ⚡ Performance Tips

**Faster scans:**

- Reduce depth: `--depth 1`
- Skip time-based tests: Don't use `--time-sqli`
- Skip headers: `--no-headers`

**More thorough scans:**

- Increase depth: `--depth 3` or higher
- Enable time-based tests: `--time-sqli`
- Enable fuzzing: `--fuzz --wordlist wordlist.txt`

---

## 🐛 Troubleshooting

**"No module named 'requests'"**

```bash
pip install -r requirements.txt
```

**"Connection timeout"**

- Verify the target URL is accessible
- Check internet connection
- Increase timeout in `config.py`

**"No vulnerabilities found"**

- Target may be well-secured (good!)
- Try increasing `--depth`
- Try enabling `--fuzz` and `--time-sqli`
- Review the report - security header issues are always checked

---

## ⚠️ Legal Disclaimer

### Important - Read Before Use

**AUTHORIZED USE ONLY:**

- ✅ Your own websites
- ✅ With written penetration testing authorization
- ✅ Educational lab/CTF environments
- ✅ With explicit permission from website owner

**PROHIBITED:**

- ❌ Testing websites without authorization
- ❌ Attacking or damaging systems
- ❌ Unauthorized access attempts

**Notice:**

- Unauthorized access to computer systems is **illegal**
- Violations may result in **serious legal consequences**
- The author is **not responsible** for misuse
- Use responsibly and ethically

---

## 🎓 Educational Use

This tool is designed for:

- Learning web application security
- Testing your own applications
- Authorized penetration testing
- CTF competitions
- Security research and education

### Safe Practice Environments

- **DVWA** (Damn Vulnerable Web Application)
- **WebGoat** (OWASP)
- **bWAPP** (buggy Web Application)
- **http://testphp.vulnweb.com** (public test site)

**Example:**

```bash
python autowebscanner.py --target http://testphp.vulnweb.com --depth 2 -v
```

---

## 📞 Support

**Issues or Questions:**

- GitHub Issues: https://github.com/NguyenThiQuynhNhi/AutoWebScanner/issues
- Check documentation in the repository

---

## 🌟 Features Summary

- 🔍 **6+ vulnerability types** automatically detected
- 💉 **100+ payloads** for comprehensive testing
- 🕷️ **Smart crawler** with form discovery
- 📊 **3 report formats** with remediation guidance
- 🔧 **Complete fix recommendations** with secure code examples
- 📚 **OWASP references** and best practices
- 🎨 **Professional CLI** with progress tracking
- 🔨 **Directory fuzzing** capability
- ⚙️ **Highly customizable** configuration

---

**Ready to scan?**

```bash
python autowebscanner.py --target http://your-authorized-target.com -v
```
