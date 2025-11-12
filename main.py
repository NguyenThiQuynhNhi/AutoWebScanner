from __future__ import annotations
import argparse
import logging
from scanner import Scanner
from crawler import Crawler
from reporter import Reporter
from header_scanner import HeaderScanner
from urllib.parse import urlparse

# Cấu hình logging cơ bản
logging.basicConfig(level=logging.INFO, format='[%(levelname)s] %(message)s')

def main_sync(args):
    """
    Hàm main chạy tuần tự (đồng bộ).
    """
    
    # Đảm bảo target có scheme (http:// hoặc https://)
    target = args.target
    if not urlparse(target).scheme:
        target = "http://" + target
        logging.info("Target không có scheme, tự động thêm http:// -> %s", target)

    # 1. Chạy Crawler
    crawler = Crawler(target, max_depth=args.depth, concurrency=args.concurrency)
    logging.info('Start crawling (đồng bộ) %s', target)
    crawler.run()
    urls, forms = crawler.get_results()
    logging.info('Found %d unique urls and %d forms', len(urls), len(forms))

    all_results = []

    # 2. Chạy Scanner chính (XSS, SQLi, Forms)
    scanner = Scanner(concurrency=args.concurrency, enable_time_sqli=args.time_sqli)
    logging.info('Start core scanning (XSS, SQLi, Forms)...')
    core_results = scanner.scan(urls, forms)
    all_results.extend(core_results)

    # 3. Chạy Header Scanner
    header_scanner = HeaderScanner(concurrency=args.concurrency)
    logging.info('Start security header scanning...')
    header_results = header_scanner.scan_urls(urls)
    all_results.extend(header_results)
    
    # 4. Xuất báo cáo
    reporter = Reporter(all_results)
    reporter.save_json('report.json')
    reporter.save_html('report.html')
    logging.info('Reports saved: report.json, report.html. Total findings: %d', len(all_results))

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='AutoWebScanner (Synchronous Version)')
    parser.add_argument('--target', required=True, help='Target URL, e.g. example.com')
    parser.add_argument('--concurrency', type=int, default=10, help='(Không dùng trong bản đồng bộ, chỉ giữ lại để tương thích)')
    parser.add_argument('--depth', type=int, default=2, help='Độ sâu crawl')
    parser.add_argument('--time-sqli', action='store_true', dest='time_sqli', help='Enable time-based SQLi tests (slower)')
    args = parser.parse_args()
    
    try:
        main_sync(args)
    except KeyboardInterrupt:
        print('\nInterrupted')
    except Exception as e:
        logging.error("Lỗi nghiêm trọng: %s", e)