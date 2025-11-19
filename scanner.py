import requests
from requests.exceptions import RequestException
from urllib.parse import urlparse, parse_qs
import time
import logging
from typing import List, Dict, Optional, Tuple
from tqdm import tqdm

from config import USER_AGENT, DEFAULT_TIMEOUT, REQUEST_DELAY, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW
from payloads import (
    XSS_PAYLOADS, XSS_TEST_MARKER,
    SQLI_ERROR_PAYLOADS, SQLI_TIME_BASED_PAYLOADS,
    COMMAND_INJECTION_PAYLOADS, PATH_TRAVERSAL_PAYLOADS,
    FILE_UPLOAD_TEST_CASES, get_payloads_by_type
)
from detectors import (
    detect_reflected_xss, detect_sqli_error, detect_sqli_time_based,
    detect_command_injection, detect_path_traversal,
    detect_file_upload_vulnerability
)


class VulnerabilityScanner:
    
    def __init__(self, enable_time_based_tests: bool = False):
        """
        Initialize scanner
        
        Args:
            enable_time_based_tests: Enable time-based blind SQLi tests (slower)
        """
        self.enable_time_tests = enable_time_based_tests
        self.results: List[Dict] = []
        
        # Session configuration
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': USER_AGENT})
        
        logging.info(f"Scanner initialized (time-based tests: {enable_time_based_tests})")
    
    def _request(self, method: str, url: str, params: dict = None, 
                 data: dict = None, files: dict = None) -> Tuple[int, str, str, dict]:
        """
        Make HTTP request
        
        Returns: (status_code, final_url, response_text, headers)
        """
        try:
            if method.lower() == 'get':
                resp = self.session.get(url, params=params, timeout=DEFAULT_TIMEOUT, allow_redirects=True)
            else:
                resp = self.session.post(url, data=data, params=params, files=files, 
                                        timeout=DEFAULT_TIMEOUT, allow_redirects=True)
            
            return resp.status_code, str(resp.url), resp.text, dict(resp.headers)
            
        except RequestException as e:
            logging.debug(f"Request error for {url}: {e}")
            return 0, url, '', {}
    
    def _request_baseline(self, method: str, url: str, params: dict = None, data: dict = None) -> float:
        """Get baseline response time"""
        start = time.time()
        try:
            self._request(method, url, params=params, data=data)
        except:
            pass
        return time.time() - start
    
    def _add_finding(self, vuln_type: str, url: str, **kwargs):
        """Add vulnerability finding"""
        finding = {
            'vulnerability': vuln_type,
            'url': url,
            **kwargs
        }
        self.results.append(finding)
        logging.warning(f"[VULNERABILITY] {vuln_type} found at {url}")
    
    # ==================== XSS TESTING ====================
    
    def test_xss_url_param(self, url: str, param_name: str) -> None:
        """Test XSS in URL parameter"""
        for payload in XSS_PAYLOADS[:10]:  # Limit payloads for performance
            injected = payload.replace('__INJECT__', XSS_TEST_MARKER) if '__INJECT__' in payload else payload
            
            params = {param_name: injected}
            status, final_url, text, headers = self._request('get', url, params=params)
            
            if text:
                is_vuln, details = detect_reflected_xss(text, XSS_TEST_MARKER)
                if is_vuln:
                    self._add_finding(
                        'Cross-Site Scripting (XSS)',
                        final_url,
                        param=param_name,
                        payload=injected,
                        severity=SEVERITY_HIGH,
                        details=details,
                        vector='URL parameter'
                    )
                    return  # Stop after first finding
            
            if REQUEST_DELAY > 0:
                time.sleep(REQUEST_DELAY)
    
    def test_xss_form_field(self, action: str, method: str, base_data: dict, field_name: str) -> None:
        """Test XSS in form field"""
        for payload in XSS_PAYLOADS[:10]:
            injected = payload.replace('__INJECT__', XSS_TEST_MARKER) if '__INJECT__' in payload else payload
            
            data = base_data.copy()
            data[field_name] = injected
            
            status, final_url, text, headers = self._request(method, action, data=data)
            
            if text:
                is_vuln, details = detect_reflected_xss(text, XSS_TEST_MARKER)
                if is_vuln:
                    self._add_finding(
                        'Cross-Site Scripting (XSS)',
                        final_url,
                        field=field_name,
                        payload=injected,
                        severity=SEVERITY_HIGH,
                        details=details,
                        vector='Form field',
                        method=method.upper()
                    )
                    return
            
            if REQUEST_DELAY > 0:
                time.sleep(REQUEST_DELAY)
    
    # ==================== SQL INJECTION TESTING ====================
    
    def test_sqli_url_param(self, url: str, param_name: str) -> None:
        """Test SQL Injection in URL parameter"""
        # Get baseline for time-based tests
        baseline_time = self._request_baseline('get', url, params={param_name: 'test_value'})
        
        # Error-based SQLi
        for payload in SQLI_ERROR_PAYLOADS[:15]:
            params = {param_name: payload}
            status, final_url, text, headers = self._request('get', url, params=params)
            
            if text:
                is_vuln, signature = detect_sqli_error(text)
                if is_vuln:
                    self._add_finding(
                        'SQL Injection',
                        final_url,
                        param=param_name,
                        payload=payload,
                        severity=SEVERITY_HIGH,
                        detection_method='Error-based',
                        signature=signature,
                        vector='URL parameter'
                    )
                    return
            
            if REQUEST_DELAY > 0:
                time.sleep(REQUEST_DELAY)
        
        # Time-based SQLi (if enabled)
        if self.enable_time_tests:
            for payload in SQLI_TIME_BASED_PAYLOADS[:5]:
                params = {param_name: payload}
                
                start = time.time()
                status, final_url, text, headers = self._request('get', url, params=params)
                elapsed = time.time() - start
                
                is_vuln, details = detect_sqli_time_based(elapsed, baseline_time)
                if is_vuln:
                    self._add_finding(
                        'SQL Injection',
                        final_url,
                        param=param_name,
                        payload=payload,
                        severity=SEVERITY_HIGH,
                        detection_method='Time-based blind',
                        elapsed_time=f"{elapsed:.2f}s",
                        details=details,
                        vector='URL parameter'
                    )
                    return
                
                if REQUEST_DELAY > 0:
                    time.sleep(REQUEST_DELAY)
    
    def test_sqli_form_field(self, action: str, method: str, base_data: dict, field_name: str) -> None:
        """Test SQL Injection in form field"""
        baseline_time = self._request_baseline(method, action, data={**base_data, field_name: 'test_value'})
        
        # Error-based
        for payload in SQLI_ERROR_PAYLOADS[:15]:
            data = base_data.copy()
            data[field_name] = payload
            
            status, final_url, text, headers = self._request(method, action, data=data)
            
            if text:
                is_vuln, signature = detect_sqli_error(text)
                if is_vuln:
                    self._add_finding(
                        'SQL Injection',
                        final_url,
                        field=field_name,
                        payload=payload,
                        severity=SEVERITY_HIGH,
                        detection_method='Error-based',
                        signature=signature,
                        vector='Form field',
                        method=method.upper()
                    )
                    return
            
            if REQUEST_DELAY > 0:
                time.sleep(REQUEST_DELAY)
        
        # Time-based (if enabled)
        if self.enable_time_tests:
            for payload in SQLI_TIME_BASED_PAYLOADS[:5]:
                data = base_data.copy()
                data[field_name] = payload
                
                start = time.time()
                status, final_url, text, headers = self._request(method, action, data=data)
                elapsed = time.time() - start
                
                is_vuln, details = detect_sqli_time_based(elapsed, baseline_time)
                if is_vuln:
                    self._add_finding(
                        'SQL Injection',
                        final_url,
                        field=field_name,
                        payload=payload,
                        severity=SEVERITY_HIGH,
                        detection_method='Time-based blind',
                        elapsed_time=f"{elapsed:.2f}s",
                        details=details,
                        vector='Form field',
                        method=method.upper()
                    )
                    return
                
                if REQUEST_DELAY > 0:
                    time.sleep(REQUEST_DELAY)
    
    # ==================== COMMAND INJECTION TESTING ====================
    
    def test_command_injection_param(self, url: str, param_name: str) -> None:
        """Test Command Injection in URL parameter"""
        for payload in COMMAND_INJECTION_PAYLOADS[:10]:
            params = {param_name: payload}
            status, final_url, text, headers = self._request('get', url, params=params)
            
            if text:
                is_vuln, signature = detect_command_injection(text)
                if is_vuln:
                    self._add_finding(
                        'Command Injection',
                        final_url,
                        param=param_name,
                        payload=payload,
                        severity=SEVERITY_HIGH,
                        signature=signature,
                        vector='URL parameter'
                    )
                    return
            
            if REQUEST_DELAY > 0:
                time.sleep(REQUEST_DELAY)
    
    # ==================== PATH TRAVERSAL TESTING ====================
    
    def test_path_traversal_param(self, url: str, param_name: str) -> None:
        """Test Path Traversal in URL parameter"""
        for payload in PATH_TRAVERSAL_PAYLOADS[:10]:
            params = {param_name: payload}
            status, final_url, text, headers = self._request('get', url, params=params)
            
            if text:
                is_vuln, signature = detect_path_traversal(text)
                if is_vuln:
                    self._add_finding(
                        'Path Traversal',
                        final_url,
                        param=param_name,
                        payload=payload,
                        severity=SEVERITY_HIGH,
                        signature=signature,
                        vector='URL parameter'
                    )
                    return
            
            if REQUEST_DELAY > 0:
                time.sleep(REQUEST_DELAY)
    
    # ==================== FILE UPLOAD TESTING ====================
    
    def test_file_upload(self, action: str, field_name: str) -> None:
        """Test file upload vulnerability"""
        for test_case in FILE_UPLOAD_TEST_CASES:
            files = {
                field_name: (
                    test_case['filename'],
                    test_case['content'],
                    test_case['content_type']
                )
            }
            
            status, final_url, text, headers = self._request('post', action, files=files)
            
            is_vuln, details = detect_file_upload_vulnerability(text, status, test_case['filename'])
            if is_vuln:
                self._add_finding(
                    'Insecure File Upload',
                    final_url,
                    field=field_name,
                    filename=test_case['filename'],
                    severity=SEVERITY_MEDIUM,
                    details=details,
                    vector='File upload field'
                )
                # Continue testing other file types
            
            if REQUEST_DELAY > 0:
                time.sleep(REQUEST_DELAY)
    
    # ==================== FORM TESTING ====================
    
    def test_form(self, form: Dict) -> None:
        """Comprehensive form testing"""
        action = form.get('action', '')
        method = form.get('method', 'get')
        inputs = form.get('inputs', [])
        
        if not action or not inputs:
            return
        
        # Build baseline data
        base_data = {inp['name']: inp.get('value', 'test') for inp in inputs}
        
        # Test each input field
        for inp in inputs:
            field_name = inp['name']
            field_type = inp['type']
            
            # Skip certain field types
            if field_type in ('submit', 'button', 'hidden'):
                continue
            
            # File upload testing
            if field_type == 'file':
                self.test_file_upload(action, field_name)
                continue
            
            # XSS testing
            self.test_xss_form_field(action, method, base_data, field_name)
            
            # SQLi testing
            self.test_sqli_form_field(action, method, base_data, field_name)
    
    # ==================== MAIN SCAN FUNCTION ====================
    
    def scan(self, urls: List[str], forms: List[Dict]) -> List[Dict]:
        """
        Main scanning function
        
        Args:
            urls: List of URLs to scan
            forms: List of forms to scan
        
        Returns: List of vulnerability findings
        """
        logging.info(f"Starting vulnerability scan on {len(urls)} URLs and {len(forms)} forms")
        
        # Scan URL parameters
        logging.info("Scanning URL parameters...")
        for url in tqdm(urls, desc="URL Parameter Scan"):
            parsed = urlparse(url)
            if parsed.query:
                try:
                    params = parse_qs(parsed.query)
                    for param_name in params.keys():
                        # XSS
                        self.test_xss_url_param(url, param_name)
                        # SQLi
                        self.test_sqli_url_param(url, param_name)
                        # Command Injection
                        self.test_command_injection_param(url, param_name)
                        # Path Traversal
                        self.test_path_traversal_param(url, param_name)
                except Exception as e:
                    logging.debug(f"Error scanning URL {url}: {e}")
        
        # Scan forms
        logging.info("Scanning forms...")
        for form in tqdm(forms, desc="Form Scan"):
            try:
                self.test_form(form)
            except Exception as e:
                logging.debug(f"Error scanning form {form.get('action', 'unknown')}: {e}")
        
        logging.info(f"Scan complete. Found {len(self.results)} vulnerabilities.")
        return self.results
