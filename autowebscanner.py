#!/usr/bin/env python3
"""
AutoWebScanner - Web Application Security Scanner
A comprehensive tool for automated vulnerability detection in web applications

"""

import argparse
import logging
import sys
import time
import os
from urllib.parse import urlparse
from pathlib import Path

from config import (
    SCANNER_VERSION, LOG_LEVEL, LOG_FORMAT, LOG_FILE,
    ENABLE_FILE_LOGGING, DEFAULT_MAX_DEPTH, DEFAULT_CONCURRENCY,
    REPORT_JSON_FILENAME, REPORT_HTML_FILENAME, Colors
)
from crawler import EnhancedCrawler
from scanner import VulnerabilityScanner
from header_analyzer import SecurityHeaderAnalyzer
from reporter import Reporter


def setup_logging(verbose: bool = False, debug: bool = False):
    """Configure logging"""
    if debug:
        level = logging.DEBUG
    elif verbose:
        level = logging.INFO
    else:
        level = logging.WARNING
    
    handlers = [logging.StreamHandler(sys.stdout)]
    
    if ENABLE_FILE_LOGGING:
        handlers.append(logging.FileHandler(LOG_FILE))
    
    logging.basicConfig(
        level=level,
        format=LOG_FORMAT,
        handlers=handlers
    )


def print_banner():
    """Print application banner"""
    banner = f"""                                                                      
{Colors.bold(f'                        AutoWebScanner ')}
{Colors.yellow('              Comprehensive Web Application Security Scanner')}
{Colors.cyan('=' * 70)}
    """
    print(banner)


def validate_url(url: str) -> str:
    """Validate and normalize URL"""
    if not url:
        raise ValueError("URL cannot be empty")
    
    # Add scheme if missing
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url
    
    # Parse and validate
    parsed = urlparse(url)
    if not parsed.netloc:
        raise ValueError(f"Invalid URL: {url}")
    
    return url


def parse_arguments():
    """Parse command line arguments"""
    parser = argparse.ArgumentParser(
        description=f'AutoWebScanner v{SCANNER_VERSION} - Automated Web Application Security Scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  Basic scan:
    python autowebscanner.py --target https://example.com
  
  Deep scan with directory fuzzing:
    python autowebscanner.py --target https://example.com --depth 3 --fuzz --wordlist wordlist.txt
  
  Comprehensive scan with all tests:
    python autowebscanner.py --target https://example.com --time-sqli --fuzz -v
  
  Quick scan:
    python autowebscanner.py --target https://example.com --depth 1 --no-headers

For more information, visit: https://github.com/yourusername/autowebscanner
        """
    )
    
    # Required arguments
    parser.add_argument(
        '--target', '-t',
        required=True,
        help='Target URL to scan (e.g., https://example.com)'
    )
    
    # Crawling options
    crawler_group = parser.add_argument_group('Crawling Options')
    crawler_group.add_argument(
        '--depth', '-d',
        type=int,
        default=DEFAULT_MAX_DEPTH,
        help=f'Maximum crawling depth (default: {DEFAULT_MAX_DEPTH})'
    )
    crawler_group.add_argument(
        '--fuzz', '-f',
        action='store_true',
        help='Enable directory/path fuzzing'
    )
    crawler_group.add_argument(
        '--wordlist', '-w',
        type=str,
        help='Wordlist file for directory fuzzing (default: built-in list)'
    )
    
    # Scanning options
    scanner_group = parser.add_argument_group('Scanning Options')
    scanner_group.add_argument(
        '--time-sqli',
        action='store_true',
        help='Enable time-based SQL injection tests (slower but more thorough)'
    )
    scanner_group.add_argument(
        '--no-xss',
        action='store_true',
        help='Disable XSS testing'
    )
    scanner_group.add_argument(
        '--no-sqli',
        action='store_true',
        help='Disable SQL injection testing'
    )
    scanner_group.add_argument(
        '--no-headers',
        action='store_true',
        help='Disable security header analysis'
    )
    
    # Output options
    output_group = parser.add_argument_group('Output Options')
    output_group.add_argument(
        '--output', '-o',
        type=str,
        default='report',
        help='Output file basename (without extension, default: report)'
    )
    output_group.add_argument(
        '--json-only',
        action='store_true',
        help='Generate JSON report only'
    )
    output_group.add_argument(
        '--html-only',
        action='store_true',
        help='Generate HTML report only'
    )
    
    # Logging options
    log_group = parser.add_argument_group('Logging Options')
    log_group.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='Enable verbose output'
    )
    log_group.add_argument(
        '--debug',
        action='store_true',
        help='Enable debug output (very verbose)'
    )
    log_group.add_argument(
        '--quiet', '-q',
        action='store_true',
        help='Minimal output (only errors)'
    )
    
    return parser.parse_args()


def main():
    """Main application entry point"""
    args = parse_arguments()
    
    # Setup logging
    setup_logging(verbose=args.verbose, debug=args.debug)
    
    # Print banner (unless quiet mode)
    if not args.quiet:
        print_banner()
    
    try:
        # Validate target URL
        target = validate_url(args.target)
        print(f"\n{Colors.bold('[*]')} {Colors.green('Target')}: {target}")
        print(f"{Colors.bold('[*]')} {Colors.green('Max Depth')}: {args.depth}")
        if args.fuzz:
            print(f"{Colors.bold('[*]')} {Colors.green('Directory Fuzzing')}: Enabled")
        print(f"{Colors.bold('[*]')} {Colors.green('Time-based SQLi')}: {'Enabled' if args.time_sqli else 'Disabled'}")
        print()
        
        # Track scan duration
        start_time = time.time()
        
        # Phase 1: Crawling
        print(f"{Colors.bold('[1/4]')} {Colors.cyan('Crawling website...')}")
        crawler = EnhancedCrawler(
            base_url=target,
            max_depth=args.depth,
            enable_fuzzing=args.fuzz,
            wordlist_path=args.wordlist
        )
        crawler.run()
        urls, forms = crawler.get_results()
        
        print(f"{Colors.green('[OK]')} Found {Colors.bold(str(len(urls)))} URLs and {Colors.bold(str(len(forms)))} forms\n")
        
        # Initialize results collection
        all_findings = []
        
        # Phase 2: Vulnerability Scanning
        print(f"{Colors.bold('[2/4]')} {Colors.cyan('Scanning for vulnerabilities...')}")
        scanner = VulnerabilityScanner(enable_time_based_tests=args.time_sqli)
        scan_results = scanner.scan(urls, forms)
        all_findings.extend(scan_results)
        
        print(f"{Colors.green('[OK]')} Found {Colors.bold(str(len(scan_results)))} potential vulnerabilities\n")
        
        # Phase 3: Security Header Analysis
        if not args.no_headers:
            print(f"{Colors.bold('[3/4]')} {Colors.cyan('Analyzing security headers...')}")
            header_analyzer = SecurityHeaderAnalyzer()
            header_results = header_analyzer.scan_urls(urls)
            all_findings.extend(header_results)
            
            print(f"{Colors.green('[OK]')} Found {Colors.bold(str(len(header_results)))} header issues\n")
        else:
            print(f"{Colors.bold('[3/4]')} {Colors.yellow('Security header analysis skipped')}\n")
        
        # Calculate scan duration
        scan_duration = time.time() - start_time
        
        # Phase 4: Report Generation
        print(f"{Colors.bold('[4/4]')} {Colors.cyan('Generating reports...')}")
        
        metadata = {
            'target': target,
            'scan_duration': f"{scan_duration:.2f} seconds",
            'urls_scanned': len(urls),
            'forms_scanned': len(forms),
            'depth': args.depth,
            'directory_fuzzing': args.fuzz,
            'time_based_sqli': args.time_sqli
        }
        
        reporter = Reporter(all_findings, metadata=metadata)
        
        # Create reports directory if it doesn't exist
        reports_dir = "reports"
        if not os.path.exists(reports_dir):
            os.makedirs(reports_dir)
            logging.info(f"Created reports directory: {reports_dir}")
        
        # Generate reports based on options
        if not args.html_only:
            json_file = os.path.join(reports_dir, f"{args.output}.json")
            reporter.save_json(json_file)
            print(f"{Colors.green('[OK]')} JSON report: {json_file}")
        
        if not args.json_only:
            html_file = os.path.join(reports_dir, f"{args.output}.html")
            reporter.save_html(html_file)
            print(f"{Colors.green('[OK]')} HTML report: {html_file}")
        
        # Also generate text report
        txt_file = os.path.join(reports_dir, f"{args.output}.txt")
        reporter.save_txt(txt_file)
        print(f"{Colors.green('[OK]')} Text report: {txt_file}")
        
        # Summary
        print(f"\n{Colors.cyan('=' * 70)}")
        print(f"{Colors.bold('SCAN SUMMARY')}")
        print(f"{Colors.cyan('=' * 70)}")
        print(f"  Total Findings: {Colors.bold(Colors.red(str(len(all_findings))))}")
        print(f"  Scan Duration: {Colors.bold(f'{scan_duration:.2f}s')}")
        print(f"  URLs Crawled: {Colors.bold(str(len(urls)))}")
        print(f"  Forms Found: {Colors.bold(str(len(forms)))}")
        print(f"{Colors.cyan('=' * 70)}\n")
        
        # Exit with appropriate code
        if all_findings:
            print(f"{Colors.yellow('[!]')} {Colors.bold('Vulnerabilities detected!')}")
            print(f"   Review the reports for detailed information.\n")
            return 1
        else:
            print(f"{Colors.green('[OK]')} {Colors.bold('No vulnerabilities detected.')}\n")
            return 0
    
    except KeyboardInterrupt:
        print(f"\n\n{Colors.yellow('[!]')} Scan interrupted by user.")
        return 130
    
    except Exception as e:
        logging.error(f"Fatal error: {e}", exc_info=args.debug)
        print(f"\n{Colors.red('[ERROR]')} {str(e)}\n")
        return 1


if __name__ == '__main__':
    sys.exit(main())
