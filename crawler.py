import requests
from requests.exceptions import RequestException
from urllib.parse import urlparse, urljoin, parse_qs
from bs4 import BeautifulSoup
import logging
from collections import deque
from typing import Set, List, Dict, Tuple
import re
from config import (
    USER_AGENT, DEFAULT_TIMEOUT, MAX_REDIRECTS,
    MAX_URLS_PER_DOMAIN, EXCLUDED_EXTENSIONS, COMMON_PATHS
)


class EnhancedCrawler:
    
    def __init__(self, base_url: str, max_depth: int = 2, enable_fuzzing: bool = False, wordlist_path: str = None):
        """
        Initialize the crawler
        
        Args:
            base_url: Starting URL to crawl
            max_depth: Maximum depth to crawl
            enable_fuzzing: Enable directory fuzzing
            wordlist_path: Path to wordlist for directory fuzzing
        """
        self.base = base_url.rstrip('/')
        self.base_netloc = urlparse(base_url).netloc
        self.max_depth = max_depth
        self.enable_fuzzing = enable_fuzzing
        self.wordlist_path = wordlist_path
        
        # Storage
        self.visited: Set[str] = set()
        self.urls: Set[str] = set([self.base])
        self.forms: List[Dict] = []
        self.queue = deque([(self.base, 0)])
        
        # Session configuration
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': USER_AGENT})
        self.session.max_redirects = MAX_REDIRECTS
        
        logging.info(f"Crawler initialized for {self.base} (max_depth={max_depth})")
    
    def _is_valid_url(self, url: str) -> bool:
        """Check if URL should be crawled"""
        if not url:
            return False
        
        parsed = urlparse(url)
        
        # Must be same domain
        if parsed.netloc != self.base_netloc:
            return False
        
        # Check excluded extensions
        path_lower = parsed.path.lower()
        for ext in EXCLUDED_EXTENSIONS:
            if path_lower.endswith(ext):
                return False
        
        # Avoid duplicates
        clean_url = url.split('#')[0]  # Remove fragment
        if clean_url in self.visited or clean_url in [u for u, _ in self.queue]:
            return False
        
        # URL limit per domain
        if len(self.urls) >= MAX_URLS_PER_DOMAIN:
            logging.warning(f"Reached maximum URL limit ({MAX_URLS_PER_DOMAIN})")
            return False
        
        return True
    
    def _fetch(self, url: str) -> Tuple[str, int, str, dict]:
        """
        Fetch URL and return content
        
        Returns: (html_content, status_code, final_url, headers)
        """
        try:
            resp = self.session.get(url, timeout=DEFAULT_TIMEOUT, allow_redirects=True)
            
            # Only process HTML content
            content_type = resp.headers.get('Content-Type', '').lower()
            if 'text/html' in content_type or 'application/xhtml' in content_type:
                return resp.text, resp.status_code, str(resp.url), dict(resp.headers)
            else:
                logging.debug(f"Skipping non-HTML content: {content_type}")
                return '', resp.status_code, str(resp.url), dict(resp.headers)
                
        except RequestException as e:
            logging.debug(f"Fetch error for {url}: {e}")
            return '', 0, url, {}
    
    def _extract_links(self, base_url: str, html: str, current_depth: int) -> None:
        """Extract and queue links from HTML"""
        if not html:
            return
        
        try:
            soup = BeautifulSoup(html, 'lxml')
        except Exception as e:
            logging.debug(f"BeautifulSoup parsing error: {e}")
            return
        
        # Extract from <a> tags
        for tag in soup.find_all('a', href=True):
            href = tag['href']
            full_url = urljoin(base_url, href)
            
            if self._is_valid_url(full_url):
                clean_url = full_url.split('#')[0]
                self.urls.add(clean_url)
                
                # Queue for further crawling if not at max depth
                if current_depth + 1 <= self.max_depth:
                    self.queue.append((clean_url, current_depth + 1))
                    logging.debug(f"Queued: {clean_url} (depth {current_depth + 1})")
        
        # Extract from <frame> and <iframe>
        for tag in soup.find_all(['frame', 'iframe'], src=True):
            src = tag['src']
            full_url = urljoin(base_url, src)
            
            if self._is_valid_url(full_url):
                clean_url = full_url.split('#')[0]
                self.urls.add(clean_url)
                
                if current_depth + 1 <= self.max_depth:
                    self.queue.append((clean_url, current_depth + 1))
    
    def _extract_forms(self, page_url: str, html: str) -> None:
        """Extract forms from HTML"""
        if not html:
            return
        
        try:
            soup = BeautifulSoup(html, 'lxml')
        except Exception as e:
            logging.debug(f"BeautifulSoup parsing error: {e}")
            return
        
        for form in soup.find_all('form'):
            form_data = {
                'page': page_url,
                'action': urljoin(page_url, form.get('action') or page_url),
                'method': (form.get('method') or 'get').lower(),
                'inputs': []
            }
            
            # Extract input fields
            for inp in form.find_all(['input', 'textarea', 'select']):
                field_name = inp.get('name')
                field_type = inp.get('type', 'text').lower()
                
                if field_name:  # Only include named fields
                    form_data['inputs'].append({
                        'name': field_name,
                        'type': field_type,
                        'value': inp.get('value', '')
                    })
            
            # Only add forms with inputs
            if form_data['inputs']:
                # Avoid duplicate forms
                if not any(f['action'] == form_data['action'] and 
                          f['method'] == form_data['method'] and 
                          len(f['inputs']) == len(form_data['inputs']) 
                          for f in self.forms):
                    self.forms.append(form_data)
                    logging.info(f"Found form: {form_data['method'].upper()} {form_data['action']} ({len(form_data['inputs'])} fields)")
    
    def _fuzz_directories(self) -> None:
        """
        Perform directory/path fuzzing
        Integrated directory discovery (replaces dirhunter.py functionality)
        """
        if not self.enable_fuzzing:
            return
        
        logging.info("Starting directory fuzzing...")
        
        # Get paths to fuzz
        paths_to_try = COMMON_PATHS.copy()
        
        # Load from wordlist if provided
        if self.wordlist_path:
            try:
                with open(self.wordlist_path, 'r', encoding='utf-8') as f:
                    paths_to_try.extend([line.strip() for line in f if line.strip()])
            except Exception as e:
                logging.warning(f"Could not load wordlist {self.wordlist_path}: {e}")
        
        # Remove duplicates
        paths_to_try = list(set(paths_to_try))
        
        logging.info(f"Fuzzing {len(paths_to_try)} paths...")
        
        found_count = 0
        for path in paths_to_try:
            # Build URL
            if self.base.endswith('/'):
                test_url = self.base + path
            else:
                test_url = self.base + '/' + path
            
            try:
                resp = self.session.get(test_url, timeout=DEFAULT_TIMEOUT, allow_redirects=True)
                
                # Interesting status codes
                if resp.status_code in [200, 201, 204, 301, 302, 401, 403]:
                    self.urls.add(test_url)
                    found_count += 1
                    logging.info(f"Found: {test_url} (Status: {resp.status_code})")
                    
                    # If 200 OK, also crawl the content
                    if resp.status_code == 200:
                        content_type = resp.headers.get('Content-Type', '').lower()
                        if 'text/html' in content_type:
                            self._extract_links(test_url, resp.text, 0)
                            self._extract_forms(test_url, resp.text)
                
            except RequestException as e:
                logging.debug(f"Fuzzing error for {test_url}: {e}")
                continue
        
        logging.info(f"Directory fuzzing complete. Found {found_count} paths.")
    
    def run(self) -> None:
        """Execute the crawler"""
        logging.info("Starting crawler...")
        
        # Perform directory fuzzing first if enabled
        if self.enable_fuzzing:
            self._fuzz_directories()
        
        # Main crawling loop
        while self.queue:
            url, depth = self.queue.popleft()
            
            # Skip if already visited or depth exceeded
            if url in self.visited or depth > self.max_depth:
                continue
            
            logging.info(f"Crawling [Depth {depth}]: {url}")
            self.visited.add(url)
            
            # Fetch content
            html, status, final_url, headers = self._fetch(url)
            
            if not html:
                continue
            
            # Extract links and forms
            self._extract_links(final_url, html, depth)
            self._extract_forms(final_url, html)
        
        logging.info(f"Crawling complete. Found {len(self.urls)} URLs and {len(self.forms)} forms.")
    
    def get_results(self) -> Tuple[List[str], List[Dict]]:
        """
        Get crawling results
        
        Returns: (urls, forms)
        """
        # Ensure base URL is included
        self.urls.add(self.base)
        
        return list(self.urls), self.forms
    
    def get_parameters(self) -> Dict[str, Set[str]]:
        """
        Extract all unique parameters from discovered URLs
        Useful for identifying potential injection points
        
        Returns: Dict mapping URL to set of parameter names
        """
        params_map = {}
        
        for url in self.urls:
            parsed = urlparse(url)
            if parsed.query:
                query_params = parse_qs(parsed.query)
                params_map[url] = set(query_params.keys())
        
        return params_map
    
    def get_endpoints(self) -> Set[str]:
        """
        Get unique endpoints (paths without parameters)
        
        Returns: Set of endpoint paths
        """
        endpoints = set()
        
        for url in self.urls:
            parsed = urlparse(url)
            endpoint = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            endpoints.add(endpoint)
        
        return endpoints
