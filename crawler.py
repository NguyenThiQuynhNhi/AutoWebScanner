import requests
from requests.exceptions import RequestException
from urllib.parse import urlparse, urljoin
from bs4 import BeautifulSoup
import logging
from collections import deque

class Crawler:
    """
    Crawler đồng bộ sử dụng thư viện requests.
    """
    def __init__(self, base_url, max_depth=2, concurrency=10):
        self.base = base_url.rstrip('/')
        self.base_netloc = urlparse(base_url).netloc
        self.max_depth = max_depth
        self.visited = set()
        self.urls = set()
        self.forms = []
        # Sử dụng deque làm hàng đợi (queue)
        self.q = deque([(self.base, 0)])
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'AutoWebScanner/1.0 (Sync) Python-Requests'
        })
        # concurrency không được sử dụng trong phiên bản đồng bộ

    def _fetch(self, url):
        """Fetch một URL và trả về text."""
        try:
            with self.session.get(url, timeout=10, allow_redirects=True) as resp:
                # Chỉ xử lý nếu là text/html
                if 'text/html' in resp.headers.get('Content-Type', ''):
                    text = resp.text
                    return text, resp.status_code, str(resp.url), dict(resp.headers)
                else:
                    return '', resp.status_code, str(resp.url), dict(resp.headers)
        except RequestException as e:
            logging.debug('fetch error %s: %s', url, e)
            return '', None, url, {}

    def _extract_links_and_forms(self, base_url, html):
        """Trích xuất link và form từ nội dung HTML."""
        soup = BeautifulSoup(html, 'lxml')
        
        # Trích xuất links
        for a in soup.find_all('a', href=True):
            href = a['href']
            full = urljoin(base_url, href)
            p = urlparse(full)
            if p.scheme in ('http', 'https') and p.netloc == self.base_netloc:
                clean_url = full.split('#')[0]
                if clean_url not in self.visited and clean_url not in [u for u, d in self.q]:
                    self.urls.add(clean_url) # Thêm vào kết quả
                    if clean_url not in self.q:
                        # Thêm vào hàng đợi để crawl tiếp
                        current_depth = [d for u, d in self.q if u == base_url]
                        if current_depth and current_depth[0] + 1 <= self.max_depth:
                            self.q.append((clean_url, current_depth[0] + 1))

        # Trích xuất forms
        for form in soup.find_all('form'):
            f = {
                'page': base_url,
                'action': urljoin(base_url, form.get('action') or ''),
                'method': (form.get('method') or 'get').lower(),
                'inputs': []
            }
            for inp in form.find_all(['input', 'textarea', 'select']):
                name = inp.get('name')
                itype = inp.get('type', 'text')
                if name:
                    f['inputs'].append({'name': name, 'type': itype})
            
            # Đảm bảo form không bị trùng lặp
            if f not in self.forms:
                self.forms.append(f)

    def run(self):
        """Chạy crawler đồng bộ."""
        while self.q:
            url, depth = self.q.popleft()

            if url in self.visited or depth > self.max_depth:
                continue

            logging.info("Crawling [Depth %d]: %s", depth, url)
            self.visited.add(url)
            
            html, status, final_url, headers = self._fetch(url)
            
            if not html:
                continue
                
            self._extract_links_and_forms(final_url, html)

    def get_results(self):
        # Thêm base URL vào danh sách URLs nếu nó chưa có
        self.urls.add(self.base)
        return list(self.urls), list(self.forms)