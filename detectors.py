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
    Detect reflected XSS vulnerabilities
    
    Returns: (is_vulnerable, details)
    """
    if not response_text or not injected_marker:
        return False, ""
    
    # Check if marker exists in response (case-insensitive)
    if injected_marker not in response_text:
        return False, "Marker not found in response"
    
    # Check if the marker's surrounding HTML is properly encoded
    # Look for common XSS patterns that should be encoded
    xss_patterns = [
        ('<script', 'script tag'),
        ('<img', 'img tag'),
        ('<svg', 'svg tag'),
        ('<iframe', 'iframe tag'),
        ('<embed', 'embed tag'),
        ('<object', 'object tag'),
        ('onerror=', 'onerror handler'),
        ('onload=', 'onload handler'),
        ('onclick=', 'onclick handler'),
        ('javascript:', 'javascript protocol'),
    ]
    
    # Find all occurrences of the marker in the response
    marker_positions = []
    start = 0
    while True:
        pos = response_text.find(injected_marker, start)
        if pos == -1:
            break
        marker_positions.append(pos)
        start = pos + 1
    
    # Check context around each occurrence
    for pos in marker_positions:
        # Get context (100 chars before and after)
        context_start = max(0, pos - 100)
        context_end = min(len(response_text), pos + len(injected_marker) + 100)
        context = response_text[context_start:context_end]
        context_lower = context.lower()
        
        # Check if any dangerous patterns appear unencoded in the context
        for pattern, pattern_name in xss_patterns:
            if pattern.lower() in context_lower:
                # Check if the pattern is encoded
                encoded_variants = [
                    pattern.replace('<', '&lt;'),
                    pattern.replace('<', '&#60;'),
                    pattern.replace('<', '&#x3c;'),
                ]
                
                # If pattern exists but NOT in encoded form, it's vulnerable
                is_encoded = any(enc.lower() in context_lower for enc in encoded_variants)
                if not is_encoded:
                    return True, f"Unencoded {pattern_name} detected near marker"
    
    # Additional check: if marker appears in a <script> tag content
    if re.search(r'<script[^>]*>[^<]*' + re.escape(injected_marker), response_text, re.IGNORECASE):
        return True, "Marker reflected inside script tag"
    
    # Check if marker appears in event handler attributes
    if re.search(r'<[^>]+\s+on\w+\s*=\s*["\']?[^"\']*' + re.escape(injected_marker), response_text, re.IGNORECASE):
        return True, "Marker reflected in event handler"
    
    # Check for dangerous attribute contexts
    if re.search(r'<[^>]+\s+(?:src|href)\s*=\s*["\']?javascript:[^"\']*' + re.escape(injected_marker), response_text, re.IGNORECASE):
        return True, "Marker reflected in javascript: URL"
    
    return False, "Marker reflected but appears safe"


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


def detect_sqli_union(response_text: str, test_value: str) -> Tuple[bool, Optional[str]]:
    """Detect successful UNION-based SQL injection by looking for injected test values.
    
    Args:
        response_text: HTTP response body
        test_value: Test value we injected (e.g., '31337', 'SQLiTest')
        
    Returns:
        Tuple of (is_vulnerable, extracted_data)
    """
    if not response_text or not test_value:
        return False, None
    
    # Check if our test value appears in the response
    if test_value in response_text:
        # Try to extract surrounding context
        start_idx = response_text.find(test_value)
        # Extract 100 chars before and after
        context_start = max(0, start_idx - 100)
        context_end = min(len(response_text), start_idx + len(test_value) + 100)
        context = response_text[context_start:context_end]
        return True, context.strip()
    
    return False, None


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

def detect_file_upload_vulnerability(response_text: str, status_code: int, filename: str, test_case: dict = None) -> Tuple[bool, dict]:
    """
    Comprehensive file upload vulnerability detection with proof extraction
    
    Returns: (is_vulnerable, evidence_dict)
    """
    evidence = {
        'uploaded': False,
        'upload_path': None,
        'file_url': None,
        'indicators': [],
        'response_snippet': None,
        'verification': None,
        'risk_level': test_case.get('risk', 'UNKNOWN') if test_case else 'UNKNOWN',
        'category': test_case.get('category', 'Unknown') if test_case else 'Unknown',
        'exploit_type': test_case.get('exploit', 'File upload accepted') if test_case else 'File upload accepted'
    }
    
    # Check status code first
    if status_code not in [200, 201, 202]:
        evidence['indicators'].append(f"Non-success status code: {status_code}")
        return False, evidence
    
    # DETECTION 1: Check if test marker appears in response
    if 'AWS_UPLOAD_TEST' in response_text:
        evidence['uploaded'] = True
        evidence['indicators'].append("✓ Test marker (AWS_UPLOAD_TEST) found in response")
        evidence['verification'] = 'CONFIRMED: File content marker detected'
    
    # DETECTION 2: Check if filename appears in response
    if filename in response_text:
        evidence['uploaded'] = True
        evidence['indicators'].append(f"✓ Filename '{filename}' reflected in response")
        
    # DETECTION 3: Extract file upload path/URL from response
    upload_path = extract_upload_path(response_text, filename)
    if upload_path:
        evidence['uploaded'] = True
        evidence['upload_path'] = upload_path
        evidence['indicators'].append(f"✓ Upload path extracted: {upload_path}")
    
    # DETECTION 4: Extract direct file URL from response
    file_url = extract_file_url(response_text, filename)
    if file_url:
        evidence['uploaded'] = True
        evidence['file_url'] = file_url
        evidence['indicators'].append(f"✓ File URL found: {file_url}")
    
    # DETECTION 5: Check for upload success messages
    success_patterns = [
        (r'upload.*success', 'Upload success message'),
        (r'file.*uploaded', 'File uploaded confirmation'),
        (r'successfully.*saved', 'Save confirmation'),
        (r'file.*saved', 'File saved message'),
        (r'upload.*complete', 'Upload complete message'),
        (r'thank.*upload', 'Upload thank you message'),
    ]
    
    text_lower = response_text.lower()
    for pattern, description in success_patterns:
        if re.search(pattern, text_lower):
            evidence['uploaded'] = True
            evidence['indicators'].append(f"✓ {description} detected")
            break
    
    # DETECTION 5b: Check for PHP errors/warnings indicating file processing
    php_error_patterns = [
        (r'<b>Warning</b>:.*fileupload', 'PHP Warning in file upload code'),
        (r'<b>Error</b>:.*fileupload', 'PHP Error in file upload code'),
        (r'<b>Notice</b>:.*fileupload', 'PHP Notice in file upload code'),
        (r'Warning:.*move_uploaded_file', 'File move operation attempted'),
        (r'Warning:.*\$_FILES', '$_FILES processing detected'),
        (r'Warning:.*Trying to access array offset', 'File array processing'),
    ]
    
    for pattern, description in php_error_patterns:
        if re.search(pattern, response_text, re.IGNORECASE):
            evidence['uploaded'] = True
            evidence['indicators'].append(f"✓ {description} - File was processed by server")
            evidence['verification'] = 'CONFIRMED: Server processed uploaded file (detected via error messages)'
            break
    
    # DETECTION 6: Check for file path disclosure patterns
    path_patterns = [
        (r'(/uploads?/[^\s<>"]+'+re.escape(filename)+r')', 'Unix upload path'),
        (r'(/files?/[^\s<>"]+'+re.escape(filename)+r')', 'Unix file path'),
        (r'(\\uploads?\\[^\s<>"]+'+re.escape(filename)+r')', 'Windows upload path'),
        (r'(\\files?\\[^\s<>"]+'+re.escape(filename)+r')', 'Windows file path'),
        (r'(uploads?/'+re.escape(filename)+r')', 'Relative upload path'),
        (r'(files?/'+re.escape(filename)+r')', 'Relative file path'),
    ]
    
    for pattern, description in path_patterns:
        match = re.search(pattern, response_text, re.IGNORECASE)
        if match:
            evidence['uploaded'] = True
            evidence['upload_path'] = match.group(1)
            evidence['indicators'].append(f"✓ {description} disclosed: {match.group(1)}")
            break
    
    # DETECTION 7: Extract response snippet showing filename context
    if filename in response_text:
        # Get 150 characters around filename
        idx = response_text.find(filename)
        start = max(0, idx - 75)
        end = min(len(response_text), idx + len(filename) + 75)
        snippet = response_text[start:end].strip()
        # Clean HTML tags for readability
        snippet = re.sub(r'<[^>]+>', ' ', snippet)
        snippet = re.sub(r'\s+', ' ', snippet)
        evidence['response_snippet'] = snippet
    
    # Final determination
    if evidence['uploaded']:
        return True, evidence
    
    return False, evidence


def extract_upload_path(response_text: str, filename: str) -> Optional[str]:
    """
    Extract the upload path/directory from server response
    """
    # Try common patterns
    patterns = [
        r'["\']([^"\'>]*uploads?[^"\'>]*'+re.escape(filename)+r')["\']',
        r'["\']([^"\'>]*files?[^"\'>]*'+re.escape(filename)+r')["\']',
        r'href=["\']([^"\'>]*'+re.escape(filename)+r')["\']',
        r'src=["\']([^"\'>]*'+re.escape(filename)+r')["\']',
        r'path["\']?:\s*["\']([^"\'>]*'+re.escape(filename)+r')["\']',
        r'location["\']?:\s*["\']([^"\'>]*'+re.escape(filename)+r')["\']',
    ]
    
    for pattern in patterns:
        match = re.search(pattern, response_text, re.IGNORECASE)
        if match:
            return match.group(1)
    
    return None


def extract_file_url(response_text: str, filename: str) -> Optional[str]:
    """
    Extract full file URL from server response
    """
    # Try to find complete URLs
    patterns = [
        r'(https?://[^\s<>"]+'+re.escape(filename)+r')',
        r'["\']+(https?://[^"\'>]+'+re.escape(filename)+r')["\']',
    ]
    
    for pattern in patterns:
        match = re.search(pattern, response_text, re.IGNORECASE)
        if match:
            return match.group(1)
    
    return None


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
