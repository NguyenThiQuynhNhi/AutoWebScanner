"""
Remediation Recommendations Module for AutoWebScanner
Provides detailed fix guidance for each vulnerability type
"""

from typing import Dict


# ==================== REMEDIATION RECOMMENDATIONS ====================

REMEDIATION_GUIDES = {
    'Cross-Site Scripting (XSS)': {
        'summary': 'Implement proper input validation and output encoding',
        'recommendations': [
            'Validate and sanitize all user input on the server side',
            'Encode output data based on context (HTML, JavaScript, CSS, URL)',
            'Use Content Security Policy (CSP) headers to restrict script execution',
            'Implement HTTP-only and Secure flags for session cookies',
            'Use modern frameworks with built-in XSS protection (React, Angular, Vue)',
            'Never insert untrusted data directly into HTML, JavaScript, or URLs'
        ],
        'code_example': '''
// BAD - Vulnerable to XSS
document.getElementById('output').innerHTML = userInput;

// GOOD - Safe output encoding
document.getElementById('output').textContent = userInput;

// Server-side (Python/Flask)
from markupsafe import escape
safe_output = escape(user_input)

// PHP
echo htmlspecialchars($user_input, ENT_QUOTES, 'UTF-8');
        ''',
        'references': [
            'OWASP XSS Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html',
            'Content Security Policy: https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP',
            'DOM-based XSS Prevention: https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html'
        ]
    },
    
    'SQL Injection': {
        'summary': 'Use parameterized queries and prepared statements',
        'recommendations': [
            'Always use parameterized queries (prepared statements) instead of string concatenation',
            'Use ORM frameworks that provide built-in SQL injection protection',
            'Implement strict input validation with allowlists for expected values',
            'Apply the principle of least privilege to database accounts',
            'Disable verbose error messages in production environments',
            'Use stored procedures with parameterized inputs',
            'Regularly update database management systems and libraries'
        ],
        'code_example': '''
// BAD - Vulnerable to SQL Injection
query = "SELECT * FROM users WHERE id = " + user_id;

// GOOD - Parameterized Query (Python)
cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))

// GOOD - Prepared Statement (PHP)
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = :id");
$stmt->execute(['id' => $user_id]);

// GOOD - ORM (Python/Django)
User.objects.filter(id=user_id)

// GOOD - Node.js with parameterized query
db.query('SELECT * FROM users WHERE id = $1', [userId]);
        ''',
        'references': [
            'OWASP SQL Injection Prevention: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
            'Parameterized Queries Guide: https://www.owasp.org/index.php/Query_Parameterization_Cheat_Sheet',
            'Database Security Best Practices: https://cheatsheetseries.owasp.org/cheatsheets/Database_Security_Cheat_Sheet.html'
        ]
    },
    
    'Command Injection': {
        'summary': 'Avoid executing system commands with user input',
        'recommendations': [
            'Never pass user input directly to system shell commands',
            'Use library functions or APIs instead of shell commands when possible',
            'If system commands are necessary, use parameterized APIs (e.g., subprocess with list arguments)',
            'Implement strict input validation with allowlists',
            'Run application with minimal necessary privileges',
            'Use containerization to isolate processes',
            'Consider using language-specific secure alternatives (e.g., Python pathlib instead of shell commands)'
        ],
        'code_example': '''
// BAD - Vulnerable to Command Injection
import os
os.system("ping " + user_input)

// GOOD - Using subprocess with list (Python)
import subprocess
subprocess.run(["ping", "-c", "4", user_input], check=True)

// GOOD - Input validation
import re
if re.match(r'^[a-zA-Z0-9.-]+$', user_input):
    subprocess.run(["ping", "-c", "4", user_input])
else:
    raise ValueError("Invalid input")

// GOOD - Avoid shell entirely (Node.js)
const { execFile } = require('child_process');
execFile('ping', ['-c', '4', userInput], callback);
        ''',
        'references': [
            'OWASP Command Injection: https://owasp.org/www-community/attacks/Command_Injection',
            'Secure Coding Guidelines: https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html',
            'Python subprocess security: https://docs.python.org/3/library/subprocess.html#security-considerations'
        ]
    },
    
    'Path Traversal': {
        'summary': 'Validate and sanitize file paths, use absolute paths',
        'recommendations': [
            'Never construct file paths using unsanitized user input',
            'Use allowlists to validate requested file names or identifiers',
            'Implement proper access controls and check file permissions',
            'Store uploaded files outside the web root directory',
            'Use secure path manipulation functions (e.g., realpath, Path.resolve)',
            'Validate that resolved paths stay within expected directories',
            'Strip or reject path traversal sequences (../, .\\, etc.)'
        ],
        'code_example': '''
// BAD - Vulnerable to Path Traversal
file_path = "uploads/" + user_filename
with open(file_path, 'r') as f:
    content = f.read()

// GOOD - Secure path handling (Python)
from pathlib import Path

base_dir = Path("/var/www/uploads").resolve()
user_path = (base_dir / user_filename).resolve()

# Ensure the resolved path is within base directory
if base_dir in user_path.parents:
    with open(user_path, 'r') as f:
        content = f.read()
else:
    raise ValueError("Invalid file path")

// GOOD - Use file IDs instead of names
file_id = sanitize_input(user_input)
file_path = get_file_path_from_database(file_id)
        ''',
        'references': [
            'OWASP Path Traversal: https://owasp.org/www-community/attacks/Path_Traversal',
            'File Upload Security: https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html',
            'Secure Path Handling: https://cwe.mitre.org/data/definitions/22.html'
        ]
    },
    
    'Insecure File Upload': {
        'summary': 'Validate file types, implement upload restrictions',
        'recommendations': [
            'Validate file types using both extension and content (magic bytes)',
            'Implement file size limits to prevent DoS attacks',
            'Store uploaded files outside the web root directory',
            'Rename uploaded files to prevent execution',
            'Use Content-Disposition: attachment header for downloads',
            'Scan uploaded files for malware',
            'Set restrictive file permissions on upload directories',
            'Implement rate limiting for upload endpoints'
        ],
        'code_example': '''
// GOOD - Secure file upload (Python/Flask)
import os
from werkzeug.utils import secure_filename
import magic

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'pdf'}
MAX_FILE_SIZE = 5 * 1024 * 1024  # 5MB

def allowed_file(filename, file_content):
    # Check extension
    if '.' not in filename:
        return False
    ext = filename.rsplit('.', 1)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        return False
    
    # Verify file content matches extension
    mime = magic.from_buffer(file_content, mime=True)
    expected_mimes = {
        'png': 'image/png',
        'jpg': 'image/jpeg',
        'jpeg': 'image/jpeg',
        'gif': 'image/gif',
        'pdf': 'application/pdf'
    }
    
    return mime == expected_mimes.get(ext)

# In upload handler
if file and allowed_file(file.filename, file.read(1024)):
    # Generate unique, safe filename
    filename = secure_filename(file.filename)
    unique_name = f"{uuid.uuid4()}_{filename}"
    
    # Save outside web root
    save_path = os.path.join('/var/uploads', unique_name)
    file.save(save_path)
    os.chmod(save_path, 0o644)
        ''',
        'references': [
            'OWASP File Upload Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html',
            'Unrestricted File Upload: https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload',
            'Content-Type validation: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Type'
        ]
    },
    
    'Security Header Misconfiguration': {
        'summary': 'Implement comprehensive security headers',
        'recommendations': [
            'Add Content-Security-Policy (CSP) header to prevent XSS',
            'Enable Strict-Transport-Security (HSTS) for HTTPS enforcement',
            'Set X-Frame-Options to prevent clickjacking',
            'Use X-Content-Type-Options: nosniff to prevent MIME sniffing',
            'Configure X-XSS-Protection (legacy browsers)',
            'Add Referrer-Policy to control referrer information',
            'Set Permissions-Policy for browser feature control',
            'Remove or obfuscate Server and X-Powered-By headers'
        ],
        'code_example': '''
# Apache (.htaccess or httpd.conf)
Header always set Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'"
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
Header always set X-Frame-Options "DENY"
Header always set X-Content-Type-Options "nosniff"
Header always set Referrer-Policy "strict-origin-when-cross-origin"
Header unset Server
Header unset X-Powered-By

# Nginx
add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'" always;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
add_header X-Frame-Options "DENY" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
server_tokens off;

# Python/Flask
@app.after_request
def set_security_headers(response):
    response.headers['Content-Security-Policy'] = "default-src 'self'"
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response

# Express.js with Helmet
const helmet = require('helmet');
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            scriptSrc: ["'self'"]
        }
    },
    hsts: {
        maxAge: 31536000,
        includeSubDomains: true,
        preload: true
    }
}));
        ''',
        'references': [
            'OWASP Secure Headers Project: https://owasp.org/www-project-secure-headers/',
            'Content Security Policy: https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP',
            'Security Headers Quick Reference: https://securityheaders.com/',
            'HSTS Preload: https://hstspreload.org/'
        ]
    },
    
    'Insecure Cookie Configuration': {
        'summary': 'Secure cookie attributes properly',
        'recommendations': [
            'Set HttpOnly flag to prevent JavaScript access to cookies',
            'Enable Secure flag to ensure cookies are only sent over HTTPS',
            'Use SameSite attribute to prevent CSRF attacks (SameSite=Strict or Lax)',
            'Set appropriate Domain and Path restrictions',
            'Implement short session timeouts for sensitive operations',
            'Use secure random values for session tokens',
            'Regenerate session IDs after authentication'
        ],
        'code_example': '''
# Python/Flask
from flask import Flask, session
app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Strict'
)

response.set_cookie(
    'session_id',
    value=session_token,
    secure=True,
    httponly=True,
    samesite='Strict',
    max_age=3600
)

# PHP
session_set_cookie_params([
    'lifetime' => 3600,
    'path' => '/',
    'domain' => '.example.com',
    'secure' => true,
    'httponly' => true,
    'samesite' => 'Strict'
]);

setcookie('session', $value, [
    'secure' => true,
    'httponly' => true,
    'samesite' => 'Strict'
]);

# Express.js
const session = require('express-session');
app.use(session({
    secret: 'your-secret-key',
    cookie: {
        secure: true,
        httpOnly: true,
        sameSite: 'strict',
        maxAge: 3600000
    }
}));

# ASP.NET
<system.web>
    <httpCookies httpOnlyCookies="true" requireSSL="true" sameSite="Strict" />
</system.web>
        ''',
        'references': [
            'OWASP Session Management: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html',
            'Cookie Security: https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies',
            'SameSite Cookie Attribute: https://web.dev/samesite-cookies-explained/'
        ]
    }
}


def get_remediation(vulnerability_type: str) -> Dict:
    """
    Get remediation guidance for a specific vulnerability type
    
    Args:
        vulnerability_type: Type of vulnerability (e.g., 'Cross-Site Scripting (XSS)')
    
    Returns:
        Dictionary containing remediation information
    """
    # Try exact match first
    if vulnerability_type in REMEDIATION_GUIDES:
        return REMEDIATION_GUIDES[vulnerability_type]
    
    # Try partial match
    for vuln_key in REMEDIATION_GUIDES.keys():
        if vuln_key.lower() in vulnerability_type.lower() or vulnerability_type.lower() in vuln_key.lower():
            return REMEDIATION_GUIDES[vuln_key]
    
    # Default generic guidance
    return {
        'summary': 'Review and apply secure coding best practices',
        'recommendations': [
            'Validate and sanitize all user input',
            'Follow the principle of least privilege',
            'Keep all software and dependencies up to date',
            'Implement proper error handling without exposing sensitive information',
            'Use security-focused code review and testing',
            'Consult OWASP guidelines for specific vulnerability types'
        ],
        'code_example': 'Refer to OWASP and framework-specific documentation for secure implementation patterns.',
        'references': [
            'OWASP Top 10: https://owasp.org/www-project-top-ten/',
            'OWASP Cheat Sheet Series: https://cheatsheetseries.owasp.org/',
            'CWE/SANS Top 25: https://cwe.mitre.org/top25/'
        ]
    }


def add_remediation_to_finding(finding: Dict) -> Dict:
    """
    Add remediation information to a vulnerability finding
    
    Args:
        finding: Vulnerability finding dictionary
    
    Returns:
        Finding with added remediation information
    """
    vuln_type = finding.get('vulnerability', 'Unknown')
    remediation = get_remediation(vuln_type)
    
    finding['remediation'] = {
        'summary': remediation['summary'],
        'recommendations': remediation['recommendations'],
        'code_example': remediation['code_example'],
        'references': remediation['references']
    }
    
    return finding
