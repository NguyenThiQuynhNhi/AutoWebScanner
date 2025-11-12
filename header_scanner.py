import requests
import logging
from urllib.parse import urlparse
from tqdm import tqdm

class HeaderScanner:
    """Kiểm tra cấu hình các HTTP Security Header cho một URL (Đồng bộ)."""
    
    def __init__(self, concurrency=10):
        self.results = []
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'AutoWebScanner/1.0 (Sync) Python-Requests'
        })
        # concurrency không được sử dụng trong phiên bản đồng bộ
        
    def _fetch_headers(self, url):
        """Thực hiện request GET (hoặc HEAD) để lấy header."""
        try:
            # Sử dụng GET thay vì HEAD để đảm bảo nhận được các header bảo mật (ví dụ: CSP)
            with self.session.get(url, timeout=10, allow_redirects=True) as resp:
                return dict(resp.headers), str(resp.url)
        except requests.exceptions.RequestException as e:
            logging.debug('Header fetch error %s: %s', url, e)
            return {}, url

    def _analyze_headers(self, headers, url):
        """Phân tích các header quan trọng."""
        findings = []
        
        # 1. Strict-Transport-Security (HSTS)
        hsts = headers.get('Strict-Transport-Security')
        if not hsts:
            findings.append({'type': 'header_missing', 'header': 'Strict-Transport-Security', 'severity': 'MEDIUM', 'details': 'Thiếu HSTS, trang có thể bị tấn công SSL Stripping.'})
        elif 'max-age=0' in hsts.lower():
            findings.append({'type': 'header_weak', 'header': 'Strict-Transport-Security', 'severity': 'LOW', 'details': 'HSTS được đặt nhưng max-age quá thấp.'})

        # 2. X-Frame-Options (Clickjacking)
        xfo = headers.get('X-Frame-Options')
        if not xfo:
            findings.append({'type': 'header_missing', 'header': 'X-Frame-Options', 'severity': 'MEDIUM', 'details': 'Thiếu X-Frame-Options, trang có thể bị Clickjacking.'})
        elif xfo.upper() not in ('DENY', 'SAMEORIGIN'):
            findings.append({'type': 'header_weak', 'header': 'X-Frame-Options', 'severity': 'LOW', 'details': f'X-Frame-Options được đặt là {xfo}, không phải DENY hoặc SAMEORIGIN.'})

        # 3. Content-Security-Policy (CSP)
        csp = headers.get('Content-Security-Policy')
        if not csp:
            findings.append({'type': 'header_missing', 'header': 'Content-Security-Policy', 'severity': 'HIGH', 'details': 'Thiếu CSP, không có lớp bảo vệ thứ cấp chống XSS.'})

        # 4. X-Content-Type-Options (MIME Sniffing)
        xcpt = headers.get('X-Content-Type-Options')
        if not xcpt or 'nosniff' not in xcpt.lower():
            findings.append({'type': 'header_missing', 'header': 'X-Content-Type-Options', 'severity': 'LOW', 'details': 'Thiếu X-Content-Type-Options: nosniff.'})

        # 5. Set-Cookie flags (HttpOnly, Secure)
        # requests gộp nhiều header Set-Cookie vào một chuỗi, xử lý khác aiohttp
        if 'Set-Cookie' in headers:
            cookie_header = headers.get('Set-Cookie') # Lấy chuỗi cookie
            # Phân tích cơ bản
            if 'HttpOnly' not in cookie_header:
                findings.append({'type': 'cookie_flag_missing', 'header': 'Set-Cookie', 'severity': 'MEDIUM', 'details': f'Cookie thiếu cờ HttpOnly.'})
            if 'Secure' not in cookie_header and urlparse(url).scheme == 'https':
                findings.append({'type': 'cookie_flag_missing', 'header': 'Set-Cookie', 'severity': 'MEDIUM', 'details': f'Cookie thiếu cờ Secure trên kết nối HTTPS.'})
                
        return findings

    def scan_urls(self, urls):
        """Quét một danh sách các URLs để kiểm tra header."""
        
        # Chỉ kiểm tra header của các URL duy nhất (để giảm tải)
        unique_urls = list(set(urls))
        
        for url in tqdm(unique_urls, desc="Scanning Headers"):
            res = self._scan_single_url(url)
            if res:
                for item in res:
                    self.results.append(item)
        return self.results
    
    def _scan_single_url(self, url):
        """Quét một URL."""
        headers, final_url = self._fetch_headers(url)
        if headers:
            findings = self._analyze_headers(headers, final_url)
            for f in findings:
                f['url'] = final_url
                f['vulnerability'] = 'Security Header'
            return findings
        return []