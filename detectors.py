import re
import html
from typing import Tuple, Optional, List
from payloads import (
    XSS_TEST_MARKER, 
    SQLI_ERROR_SIGNATURES,
    COMMAND_INJECTION_SIGNATURES,
    PATH_TRAVERSAL_SIGNATURES
)

# ==================== XSS DETECTION ====================

def detect_reflected_xss(response_text: str, injected_marker: str) -> Tuple[bool, str]:
    """
    Returns: (is_vulnerable, details)
    
    """
    if not response_text or not injected_marker:
        return False, ""
    
    # Check if marker exists in response
    if injected_marker not in response_text:
        return False, "Marker not found in response"
    
    # Check for HTML encoding (safe)
    encoded_variants = [
        html.escape(injected_marker),
        injected_marker.replace('<', '&lt;').replace('>', '&gt;'),
        injected_marker.replace('<', '&#60;').replace('>', '&#62;'),
    ]
    
    for encoded in encoded_variants:
        if encoded in response_text and injected_marker not in response_text.replace(encoded, ''):
            return False, "Marker is properly encoded (safe)"
    
    # Check if marker appears in dangerous contexts
    dangerous_contexts = [
        r'<script[^>]*>' + re.escape(injected_marker),
        r'<.*?\s+on\w+\s*=\s*["\']?' + re.escape(injected_marker),
        r'<iframe[^>]*src\s*=\s*["\']?javascript:' + re.escape(injected_marker),
        r'<embed[^>]*src\s*=\s*["\']?javascript:' + re.escape(injected_marker),
    ]
    
    for pattern in dangerous_contexts:
        if re.search(pattern, response_text, re.IGNORECASE):
            return True, f"Marker found in dangerous context: {pattern[:50]}"
    
    # Generic check: marker appears unencoded
    if '<' in injected_marker or '>' in injected_marker:
        return True, "HTML tags not properly encoded"
    
    return True, "Marker reflected without proper sanitization"


def detect_dom_xss_sinks(response_text: str) -> List[str]:
    """
    Detect potential DOM XSS sinks in JavaScript code
    """
    sinks = []
    
    dom_sinks = [
        r'document\.write\s*\(',
        r'document\.writeln\s*\(',
        r'\.innerHTML\s*=',
        r'\.outerHTML\s*=',
        r'eval\s*\(',
        r'setTimeout\s*\(',
        r'setInterval\s*\(',
        r'Function\s*\(',
        r'\.location\s*=',
        r'\.href\s*=',
    ]
    
    for sink in dom_sinks:
        matches = re.finditer(sink, response_text, re.IGNORECASE)
        for match in matches:
            sinks.append(match.group(0))
    
    return sinks


# ==================== SQL INJECTION DETECTION ====================

def detect_sqli_error(response_text: str) -> Tuple[bool, Optional[str]]:
    """    
    Returns: (is_vulnerable, signature_found)
    
    """
    if not response_text:
        return False, None
    
    text_lower = response_text.lower()
    
    # Check each signature
    for signature in SQLI_ERROR_SIGNATURES:
        if signature in text_lower:
            return True, signature
    
    # Additional pattern-based detection
    error_patterns = [
        r'sql\s+syntax',
        r'mysql_fetch',
        r'ora-\d{5}',
        r'pg_query\(\)',
        r'sqlstate\[\w+\]',
        r'syntax\s+error.*?near',
    ]
    
    for pattern in error_patterns:
        if re.search(pattern, text_lower):
            return True, f"Pattern matched: {pattern}"
    
    return False, None


def detect_sqli_time_based(time_elapsed: float, baseline_time: float, threshold: float = 4.0) -> Tuple[bool, str]:
    """    
    Returns: (is_vulnerable, details)
    
    """
    # Must exceed threshold
    if time_elapsed < threshold:
        return False, f"Response time {time_elapsed:.2f}s below threshold {threshold}s"
    
    # Must be significantly longer than baseline
    if baseline_time > 0 and time_elapsed < (baseline_time * 2 + 2):
        return False, f"Response time {time_elapsed:.2f}s not significantly longer than baseline {baseline_time:.2f}s"
    
    # Likely vulnerable
    details = f"Response delayed by {time_elapsed:.2f}s (baseline: {baseline_time:.2f}s)"
    return True, details


def detect_sqli_boolean(response1: str, response2: str, status1: int, status2: int) -> Tuple[bool, str]:
    """
    Boolean-based blind SQL Injection detection
    Compares responses from true/false conditions
    
    Returns: (is_vulnerable, details)
    """
    # Status code differences
    if status1 != status2:
        return True, f"Different status codes: {status1} vs {status2}"
    
    # Content length differences (significant)
    len_diff = abs(len(response1) - len(response2))
    if len_diff > 100:  # Significant difference
        return True, f"Content length difference: {len_diff} bytes"
    
    # Content similarity check (basic)
    if response1 and response2:
        # Count common words
        words1 = set(response1.lower().split())
        words2 = set(response2.lower().split())
        
        if len(words1) > 0 and len(words2) > 0:
            similarity = len(words1 & words2) / max(len(words1), len(words2))
            if similarity < 0.7:  # Less than 70% similar
                return True, f"Response similarity: {similarity:.2%}"
    
    return False, "Responses are too similar"


# ==================== COMMAND INJECTION DETECTION ====================

def detect_command_injection(response_text: str) -> Tuple[bool, Optional[str]]:
    """
    Detect command injection via output signatures
    
    Returns: (is_vulnerable, signature_found)
    """
    if not response_text:
        return False, None
    
    text_lower = response_text.lower()
    
    for signature in COMMAND_INJECTION_SIGNATURES:
        if signature in text_lower:
            return True, signature
    
    # Additional patterns
    patterns = [
        r'uid=\d+\(',  # Unix user ID
        r'gid=\d+\(',  # Unix group ID
        r'total \d+',  # ls output
        r'drwx',       # directory permissions
        r'-rw-',       # file permissions
    ]
    
    for pattern in patterns:
        if re.search(pattern, response_text):
            return True, f"Pattern matched: {pattern}"
    
    return False, None


# ==================== PATH TRAVERSAL DETECTION ====================

def detect_path_traversal(response_text: str) -> Tuple[bool, Optional[str]]:
    """
    Detect path traversal via file content signatures
    
    Returns: (is_vulnerable, signature_found)
    """
    if not response_text:
        return False, None
    
    for signature in PATH_TRAVERSAL_SIGNATURES:
        if signature in response_text:
            return True, signature
    
    # Unix /etc/passwd pattern
    if re.search(r'^[\w]+:x:\d+:\d+:', response_text, re.MULTILINE):
        return True, "/etc/passwd structure detected"
    
    # Windows ini file pattern
    if re.search(r'^\[[a-zA-Z]+\]', response_text, re.MULTILINE):
        return True, "Windows INI file structure detected"
    
    return False, None


# ==================== FILE UPLOAD DETECTION ====================

def detect_file_upload_vulnerability(response_text: str, status_code: int, filename: str) -> Tuple[bool, str]:
    """
    Detect potential file upload vulnerabilities
    
    Returns: (is_potentially_vulnerable, details)
    """
    # Success status codes
    if status_code not in [200, 201, 202]:
        return False, f"Upload appears to have failed (status {status_code})"
    
    indicators = []
    
    # Check if filename appears in response
    if filename in response_text:
        indicators.append("Filename reflected in response")
    
    # Check for upload success messages
    success_keywords = [
        'upload', 'success', 'uploaded', 'saved', 'file', 
        'complete', 'done', 'thank'
    ]
    text_lower = response_text.lower()
    for keyword in success_keywords:
        if keyword in text_lower:
            indicators.append(f"Success keyword found: {keyword}")
            break
    
    # Check for file path disclosure
    path_patterns = [
        r'/upload',
        r'/files',
        r'\\upload',
        r'\\files',
        r'uploads/',
    ]
    for pattern in path_patterns:
        if re.search(pattern, response_text, re.IGNORECASE):
            indicators.append(f"File path pattern detected: {pattern}")
            break
    
    if indicators:
        return True, "; ".join(indicators)
    
    return False, "No clear indicators of successful upload"


# ==================== HEADER VULNERABILITY DETECTION ====================

def analyze_security_headers(headers: dict) -> List[dict]:
    """
    Comprehensive security header analysis
    
    Returns: List of findings (missing or weak headers)
    """
    findings = []
    
    # 1. Strict-Transport-Security (HSTS)
    hsts = headers.get('Strict-Transport-Security', '').lower()
    if not hsts:
        findings.append({
            'header': 'Strict-Transport-Security',
            'severity': 'MEDIUM',
            'issue': 'missing',
            'details': 'Missing HSTS header. Site vulnerable to SSL stripping attacks.'
        })
    elif 'max-age=0' in hsts or int(re.search(r'max-age=(\d+)', hsts).group(1) if re.search(r'max-age=(\d+)', hsts) else '0') < 31536000:
        findings.append({
            'header': 'Strict-Transport-Security',
            'severity': 'LOW',
            'issue': 'weak',
            'details': 'HSTS max-age is too low (should be at least 31536000 seconds / 1 year).'
        })
    
    # 2. X-Frame-Options (Clickjacking)
    xfo = headers.get('X-Frame-Options', '').upper()
    if not xfo:
        findings.append({
            'header': 'X-Frame-Options',
            'severity': 'MEDIUM',
            'issue': 'missing',
            'details': 'Missing X-Frame-Options header. Site vulnerable to clickjacking attacks.'
        })
    elif xfo not in ['DENY', 'SAMEORIGIN']:
        findings.append({
            'header': 'X-Frame-Options',
            'severity': 'LOW',
            'issue': 'weak',
            'details': f'X-Frame-Options is set to "{xfo}" (should be DENY or SAMEORIGIN).'
        })
    
    # 3. Content-Security-Policy (CSP)
    csp = headers.get('Content-Security-Policy', '')
    if not csp:
        findings.append({
            'header': 'Content-Security-Policy',
            'severity': 'HIGH',
            'issue': 'missing',
            'details': 'Missing CSP header. No secondary defense against XSS attacks.'
        })
    else:
        # Check for unsafe CSP directives
        if "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
            findings.append({
                'header': 'Content-Security-Policy',
                'severity': 'MEDIUM',
                'issue': 'weak',
                'details': 'CSP contains unsafe-inline or unsafe-eval, which weakens XSS protection.'
            })
    
    # 4. X-Content-Type-Options
    xcto = headers.get('X-Content-Type-Options', '').lower()
    if not xcto or 'nosniff' not in xcto:
        findings.append({
            'header': 'X-Content-Type-Options',
            'severity': 'LOW',
            'issue': 'missing',
            'details': 'Missing X-Content-Type-Options: nosniff. Browser may MIME-sniff responses.'
        })
    
    # 5. X-XSS-Protection
    xxp = headers.get('X-XSS-Protection', '')
    if not xxp:
        findings.append({
            'header': 'X-XSS-Protection',
            'severity': 'LOW',
            'issue': 'missing',
            'details': 'Missing X-XSS-Protection header (legacy browsers).'
        })
    elif '0' in xxp:
        findings.append({
            'header': 'X-XSS-Protection',
            'severity': 'LOW',
            'issue': 'disabled',
            'details': 'X-XSS-Protection is disabled.'
        })
    
    # 6. Referrer-Policy
    rp = headers.get('Referrer-Policy', '')
    if not rp:
        findings.append({
            'header': 'Referrer-Policy',
            'severity': 'INFO',
            'issue': 'missing',
            'details': 'Missing Referrer-Policy header. Referrer information may leak.'
        })
    
    # 7. Permissions-Policy / Feature-Policy
    pp = headers.get('Permissions-Policy', headers.get('Feature-Policy', ''))
    if not pp:
        findings.append({
            'header': 'Permissions-Policy',
            'severity': 'INFO',
            'issue': 'missing',
            'details': 'Missing Permissions-Policy header. Browser features not restricted.'
        })
    
    return findings


def analyze_cookie_security(headers: dict) -> List[dict]:
    """
    Analyze cookie security flags
    
    Returns: List of findings
    """
    findings = []
    
    # Get all Set-Cookie headers
    set_cookie = headers.get('Set-Cookie', '')
    
    if not set_cookie:
        return findings  # No cookies set
    
    # Split multiple cookies if present
    cookies = [set_cookie] if isinstance(set_cookie, str) else set_cookie
    
    for cookie in cookies:
        cookie_lower = cookie.lower()
        
        # Extract cookie name
        cookie_name = cookie.split('=')[0] if '=' in cookie else 'unknown'
        
        # Check HttpOnly flag
        if 'httponly' not in cookie_lower:
            findings.append({
                'type': 'cookie_flag_missing',
                'cookie': cookie_name,
                'flag': 'HttpOnly',
                'severity': 'MEDIUM',
                'details': f'Cookie "{cookie_name}" missing HttpOnly flag. Vulnerable to XSS theft.'
            })
        
        # Check Secure flag
        if 'secure' not in cookie_lower:
            findings.append({
                'type': 'cookie_flag_missing',
                'cookie': cookie_name,
                'flag': 'Secure',
                'severity': 'MEDIUM',
                'details': f'Cookie "{cookie_name}" missing Secure flag. Can be transmitted over HTTP.'
            })
        
        # Check SameSite flag
        if 'samesite' not in cookie_lower:
            findings.append({
                'type': 'cookie_flag_missing',
                'cookie': cookie_name,
                'flag': 'SameSite',
                'severity': 'LOW',
                'details': f'Cookie "{cookie_name}" missing SameSite flag. Vulnerable to CSRF.'
            })
    
    return findings


# ==================== RESPONSE ANALYSIS ====================

def analyze_response_for_vulnerabilities(response_text: str, status_code: int, headers: dict) -> List[dict]:
    """
    Comprehensive response analysis for information disclosure
    
    Returns: List of findings
    """
    findings = []
    
    if not response_text:
        return findings
    
    text_lower = response_text.lower()
    
    # 1. Error messages / Stack traces
    error_patterns = [
        (r'exception', 'Exception details disclosed'),
        (r'stack trace', 'Stack trace disclosed'),
        (r'fatal error', 'Fatal error message disclosed'),
        (r'warning:', 'PHP warning disclosed'),
        (r'line \d+ in', 'File path and line number disclosed'),
    ]
    
    for pattern, description in error_patterns:
        if re.search(pattern, text_lower):
            findings.append({
                'type': 'information_disclosure',
                'severity': 'LOW',
                'details': description
            })
    
    # 2. Version disclosure
    version_patterns = [
        (r'apache/[\d.]+', 'Apache version'),
        (r'php/[\d.]+', 'PHP version'),
        (r'microsoft-iis/[\d.]+', 'IIS version'),
        (r'nginx/[\d.]+', 'Nginx version'),
    ]
    
    for pattern, description in version_patterns:
        match = re.search(pattern, text_lower)
        if match:
            findings.append({
                'type': 'version_disclosure',
                'severity': 'INFO',
                'details': f'{description} disclosed: {match.group(0)}'
            })
    
    # 3. Directory listing
    if re.search(r'<title>index of /', text_lower) or re.search(r'parent directory', text_lower):
        findings.append({
            'type': 'directory_listing',
            'severity': 'MEDIUM',
            'details': 'Directory listing appears to be enabled'
        })
    
    # 4. Common sensitive files
    sensitive_indicators = [
        ('phpinfo()', 'PHPInfo page detected'),
        ('.git/', 'Git repository exposed'),
        ('.env', 'Environment configuration file exposed'),
        ('database', 'Database credentials may be exposed'),
    ]
    
    for indicator, description in sensitive_indicators:
        if indicator in text_lower:
            findings.append({
                'type': 'sensitive_exposure',
                'severity': 'HIGH',
                'details': description
            })
    
    return findings
