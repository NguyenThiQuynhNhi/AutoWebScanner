"""
Security Header Analyzer for AutoWebScanner
Comprehensive HTTP security header analysis
"""

import requests
from requests.exceptions import RequestException
import logging
from typing import List, Dict, Set
from urllib.parse import urlparse
from tqdm import tqdm

from config import USER_AGENT, DEFAULT_TIMEOUT
from detectors import analyze_security_headers, analyze_cookie_security
from remediation import add_remediation_to_finding


class SecurityHeaderAnalyzer:
    """
    Analyzes HTTP security headers for security misconfigurations
    """
    
    def __init__(self):
        """Initialize the header analyzer"""
        self.results: List[Dict] = []
        
        # Session configuration
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': USER_AGENT})
        
        logging.info("Security header analyzer initialized")
    
    def _fetch_headers(self, url: str) -> tuple:
        """
        Fetch headers from URL
        
        Returns: (headers_dict, final_url)
        """
        try:
            # Use GET to ensure we get all security headers
            resp = self.session.get(url, timeout=DEFAULT_TIMEOUT, allow_redirects=True)
            return dict(resp.headers), str(resp.url)
        except RequestException as e:
            logging.debug(f"Error fetching headers from {url}: {e}")
            return {}, url
    
    def _analyze_url(self, url: str) -> List[Dict]:
        """Analyze security headers for a single URL"""
        findings = []
        
        # Fetch headers
        headers, final_url = self._fetch_headers(url)
        
        if not headers:
            return findings
        
        # Analyze security headers
        header_findings = analyze_security_headers(headers)
        for finding in header_findings:
            finding['url'] = final_url
            finding['vulnerability'] = 'Security Header Misconfiguration'
            finding = add_remediation_to_finding(finding)
            findings.append(finding)
        
        # Analyze cookies
        cookie_findings = analyze_cookie_security(headers)
        for finding in cookie_findings:
            finding['url'] = final_url
            finding['vulnerability'] = 'Insecure Cookie Configuration'
            finding = add_remediation_to_finding(finding)
            findings.append(finding)
        
        return findings
    
    def scan_urls(self, urls: List[str]) -> List[Dict]:
        """
        Scan multiple URLs for security header issues
        
        Args:
            urls: List of URLs to scan
        
        Returns: List of findings
        """
        logging.info(f"Analyzing security headers for {len(urls)} URLs")
        
        # Get unique base URLs (skip parameters)
        unique_urls = set()
        for url in urls:
            parsed = urlparse(url)
            base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            unique_urls.add(base_url)
        
        unique_urls = list(unique_urls)[:50]  # Limit to 50 unique URLs
        
        # Scan each URL
        for url in tqdm(unique_urls, desc="Header Analysis"):
            findings = self._analyze_url(url)
            self.results.extend(findings)
        
        logging.info(f"Header analysis complete. Found {len(self.results)} issues.")
        return self.results
    
    def get_results(self) -> List[Dict]:
        """Get all findings"""
        return self.results
