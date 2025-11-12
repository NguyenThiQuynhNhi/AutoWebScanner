import requests
from urllib.parse import urlparse, urlencode, urljoin
import time
from bs4 import BeautifulSoup
from payloads import XSS_PAYLOADS, SQLI_PAYLOADS, TIME_SLI_PAYLOADS, XSS_TEST_STRING
from detectors import detect_reflected, detect_sqli_error, detect_time_sqli
import logging
from tqdm import tqdm

class Scanner:
    """
    Scanner đồng bộ sử dụng requests.Session.
    """
    def __init__(self, concurrency=10, enable_time_sqli=False):
        self.enable_time = enable_time_sqli
        self.results = []
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'AutoWebScanner/1.0 (Sync) Python-Requests'
        })
        # concurrency không được sử dụng trong phiên bản đồng bộ

    def _request(self, method, url, params=None, data=None, files=None):
        """Hàm request đồng bộ."""
        try:
            if method == 'get':
                with self.session.get(url, params=params, timeout=30, allow_redirects=True) as r:
                    return r.status_code, str(r.url), r.text, dict(r.headers)
            else:
                with self.session.post(url, data=data, params=params, files=files, timeout=30, allow_redirects=True) as r:
                    return r.status_code, str(r.url), r.text, dict(r.headers)
        except requests.exceptions.RequestException as e:
            logging.debug('request error %s %s', url, e)
            return None, url, '', {}

    def _request_baseline(self, method, url, params=None, data=None):
        """Lấy thời gian phản hồi cơ sở."""
        t0 = time.time()
        try:
            self._request(method, url, params=params, data=data)
        except requests.exceptions.RequestException:
            pass # Bỏ qua lỗi, chỉ cần thời gian
        t1 = time.time()
        return t1 - t0

    def test_xss_in_param(self, url, param_name):
        """Test XSS trên tham số URL (GET)."""
        for p in XSS_PAYLOADS:
            injected = p.replace('__INJECT__', XSS_TEST_STRING)
            params = {param_name: injected}
            status, final, text, headers = self._request('get', url, params=params)
            
            if text and detect_reflected(text, XSS_TEST_STRING):
                finding = {'type': 'xss', 'vector': 'param', 'param': param_name, 'payload': injected, 'url': final}
                self.results.append(finding)
                logging.warning("[XSS Found] %s", finding)
                return # Dừng lại khi tìm thấy

    def test_sqli_in_param(self, url, param_name):
        """Test SQLi trên tham số URL (GET)."""
        # 0. Lấy baseline
        baseline_time = self._request_baseline('get', url, params={param_name: 'testvalue'})
        
        # 1. Error-based
        for p in SQLI_PAYLOADS:
            params = {param_name: p}
            status, final, text, headers = self._request('get', url, params=params)
            if text:
                ok, sig = detect_sqli_error(text)
                if ok:
                    finding = {'type': 'sqli', 'vector': 'param', 'param': param_name, 'payload': p, 'signature': sig, 'url': final}
                    self.results.append(finding)
                    logging.warning("[SQLi Found] %s", finding)
                    return # Dừng lại khi tìm thấy

        # 2. Time-based (Nâng cấp)
        if self.enable_time:
            for p in TIME_SLI_PAYLOADS:
                params = {param_name: p}
                t0 = time.time()
                status, final, text, headers = self._request('get', url, params=params)
                t1 = time.time()
                time_elapsed = t1 - t0
                
                if detect_time_sqli(time_elapsed, baseline_time, threshold=4.0):
                    finding = {'type': 'sqli', 'vector': 'param', 'param': param_name, 'payload': p, 'signature': 'time_delay', 'elapsed_time': f"{time_elapsed:.2f}s", 'url': final}
                    self.results.append(finding)
                    logging.warning("[SQLi Time-based Found] %s", finding)
                    return # Dừng lại khi tìm thấy

    def test_form(self, form):
        """Test XSS và SQLi trên tất cả các trường của một form."""
        action = form.get('action') or form.get('page')
        method = form.get('method', 'get')
        inputs = form.get('inputs', [])
        
        # Build baseline data
        data = {}
        for inp in inputs:
            data[inp['name']] = 'test'

        # Test XSS
        for inp in inputs:
            if inp['type'] in ('submit', 'button', 'file'):
                continue
            self.test_xss_in_form_field(action, method, data, inp['name'])

        # Test SQLi
        for inp in inputs:
            if inp['type'] in ('submit', 'button', 'file'):
                continue
            self.test_sqli_in_form_field(action, method, data, inp['name'])

        # Test File Upload (nếu có)
        for inp in inputs:
            if inp['type'] == 'file':
                self.test_file_upload(action, method, inp['name'])

    def test_xss_in_form_field(self, action, method, base_data, field_name):
        """Test XSS trên một trường (field) của form."""
        for p in XSS_PAYLOADS:
            injected = p.replace('__INJECT__', XSS_TEST_STRING)
            data = base_data.copy()
            data[field_name] = injected
            
            status, final, text, headers = self._request(method, action, data=data)
            if text and detect_reflected(text, XSS_TEST_STRING):
                finding = {'type':'xss','vector':'form','field':field_name,'payload':injected,'url':final}
                self.results.append(finding)
                logging.warning("[XSS Found] %s", finding)
                return

    def test_sqli_in_form_field(self, action, method, base_data, field_name):
        """Test SQLi trên một trường (field) của form."""
        # 0. Lấy baseline
        baseline_data = base_data.copy()
        baseline_data[field_name] = 'testvalue'
        baseline_time = self._request_baseline(method, action, data=baseline_data)

        # 1. Error-based
        for p in SQLI_PAYLOADS:
            data = base_data.copy()
            data[field_name] = p
            status, final, text, headers = self._request(method, action, data=data)
            if text:
                ok, sig = detect_sqli_error(text)
                if ok:
                    finding = {'type':'sqli','vector':'form','field':field_name,'payload':p,'signature':sig,'url':final}
                    self.results.append(finding)
                    logging.warning("[SQLi Found] %s", finding)
                    return

        # 2. Time-based
        if self.enable_time:
            for p in TIME_SLI_PAYLOADS:
                data = base_data.copy()
                data[field_name] = p
                t0 = time.time()
                status, final, text, headers = self._request(method, action, data=data)
                t1 = time.time()
                time_elapsed = t1 - t0
                
                if detect_time_sqli(time_elapsed, baseline_time, threshold=4.0):
                    finding = {'type':'sqli','vector':'form','field':field_name,'payload':p,'signature':'time_delay','elapsed_time': f"{time_elapsed:.2f}s", 'url':final}
                    self.results.append(finding)
                    logging.warning("[SQLi Time-based Found] %s", finding)
                    return

    def test_file_upload(self, action, method, field_name):
        """Test upload file cơ bản (chỉ kiểm tra xem có upload được file text không)."""
        try:
            # Tạo file text vô hại
            files_data = {field_name: ('autowebscanner_test.txt', 'autowebscanner - upload test', 'text/plain')}
            
            # Gửi request (POST)
            status, final, text, headers = self._request('post', action, files=files_data)

            if status in (200, 201, 202):
                # Heuristics: Kiểm tra xem tên file có được phản hồi lại không
                if 'autowebscanner_test' in text or 'filename' in text.lower():
                    finding = {'type': 'file_upload', 'vector': 'form', 'field': field_name, 'status': status, 'url': action, 'details': 'Có khả năng upload file thành công. Cần kiểm tra thủ công.'}
                    self.results.append(finding)
                    logging.warning("[File Upload Check] %s", finding)
        except Exception as e:
            logging.debug("File upload test failed: %s", e)

    def scan(self, urls, forms):
        """Hàm quét chính, chạy tuần tự."""
        
        logging.info("Scanning %d URLs for XSS and SQLi...", len(urls))
        # Quét tham số URL
        for u in tqdm(urls, desc="Scanning URLs"):
            p = urlparse(u)
            if p.query:
                try:
                    qs = dict([kv.split('=') if '=' in kv else (kv, '') for kv in p.query.split('&')])
                    for param in qs.keys():
                        self.test_xss_in_param(u, param)
                        self.test_sqli_in_param(u, param)
                except ValueError:
                    logging.debug("Không thể phân tích query string: %s", p.query)

        logging.info("Scanning %d Forms...", len(forms))
        # Quét forms
        for f in tqdm(forms, desc="Scanning Forms"):
            self.test_form(f)

        return self.results