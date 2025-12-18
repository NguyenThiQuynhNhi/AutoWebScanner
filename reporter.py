import json
import logging
from datetime import datetime
from pathlib import Path
from typing import List, Dict
from jinja2 import Template

from config import (
    SCANNER_VERSION, REPORT_INCLUDE_TIMESTAMP, REPORT_INCLUDE_METADATA,
    SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW, SEVERITY_INFO
)
from remediation import add_remediation_to_finding


class Reporter:
    """
    Generate comprehensive security reports in multiple formats
    """
    
    def __init__(self, findings: List[Dict], metadata: Dict = None):
        """
        Initialize reporter
        
        Args:
            findings: List of vulnerability findings
            metadata: Additional scan metadata (target, duration, etc.)
        """
        # Ensure all findings have remediation info
        self.findings = [add_remediation_to_finding(f) if 'remediation' not in f else f for f in findings]
        self.metadata = metadata or {}
        
        # Add timestamp
        if REPORT_INCLUDE_TIMESTAMP:
            self.metadata['scan_time'] = datetime.now().isoformat()
            self.metadata['scanner_version'] = SCANNER_VERSION
    
    def _get_severity_order(self, severity: str) -> int:
        """Get numeric order for severity sorting"""
        order = {
            SEVERITY_CRITICAL: 0,
            SEVERITY_HIGH: 1,
            SEVERITY_MEDIUM: 2,
            SEVERITY_LOW: 3,
            SEVERITY_INFO: 4
        }
        return order.get(severity, 999)
    
    def _sort_findings(self) -> List[Dict]:
        """Sort findings by severity"""
        return sorted(self.findings, key=lambda x: self._get_severity_order(x.get('severity', SEVERITY_LOW)))
    
    def _group_findings_by_type(self) -> Dict[str, List[Dict]]:
        """Group findings by vulnerability type for consolidated remediation"""
        grouped = {}
        for finding in self.findings:
            vuln_type = finding.get('vulnerability', 'Unknown')
            if vuln_type not in grouped:
                grouped[vuln_type] = []
            grouped[vuln_type].append(finding)
        return grouped
    
    def _get_statistics(self) -> Dict:
        """Calculate vulnerability statistics"""
        stats = {
            'total': len(self.findings),
            'by_severity': {},
            'by_type': {}
        }
        
        # Count by severity
        for finding in self.findings:
            severity = finding.get('severity', SEVERITY_LOW)
            stats['by_severity'][severity] = stats['by_severity'].get(severity, 0) + 1
        
        # Count by vulnerability type
        for finding in self.findings:
            vuln_type = finding.get('vulnerability', 'Unknown')
            stats['by_type'][vuln_type] = stats['by_type'].get(vuln_type, 0) + 1
        
        return stats
    
    def save_json(self, filename: str = 'report.json') -> None:
        """
        Save report as JSON
        
        Args:
            filename: Output filename
        """
        try:
            report_data = {
                'findings': self._sort_findings(),
                'statistics': self._get_statistics()
            }
            
            if REPORT_INCLUDE_METADATA:
                report_data['metadata'] = self.metadata
            
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(report_data, f, indent=2, ensure_ascii=False)
            
            logging.info(f"JSON report saved to {filename}")
        except Exception as e:
            logging.error(f"Error saving JSON report: {e}")
    
    def save_html(self, filename: str = 'report.html') -> None:
        """
        Save report as HTML
        
        Args:
            filename: Output filename
        """
        try:
            sorted_findings = self._sort_findings()
            grouped_findings = self._group_findings_by_type()
            stats = self._get_statistics()
            
            html_template = self._get_html_template()
            template = Template(html_template)
            
            html = template.render(
                findings=sorted_findings,
                grouped_findings=grouped_findings,
                statistics=stats,
                total_findings=len(self.findings),
                metadata=self.metadata
            )
            
            with open(filename, 'w', encoding='utf-8') as f:
                f.write(html)
            
            logging.info(f"HTML report saved to {filename}")
        except Exception as e:
            logging.error(f"Error saving HTML report: {e}")
    
    def save_txt(self, filename: str = 'report.txt') -> None:
        """
        Save report as plain text
        
        Args:
            filename: Output filename
        """
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                # Header
                f.write("=" * 80 + "\n")
                f.write("AutoWebScanner Security Report\n")
                f.write(f"Version: {SCANNER_VERSION}\n")
                if 'scan_time' in self.metadata:
                    f.write(f"Scan Time: {self.metadata['scan_time']}\n")
                if 'target' in self.metadata:
                    f.write(f"Target: {self.metadata['target']}\n")
                f.write("=" * 80 + "\n\n")
                
                # Statistics
                stats = self._get_statistics()
                f.write("STATISTICS\n")
                f.write("-" * 80 + "\n")
                f.write(f"Total Findings: {stats['total']}\n\n")
                
                f.write("By Severity:\n")
                for severity, count in sorted(stats['by_severity'].items(), 
                                             key=lambda x: self._get_severity_order(x[0])):
                    f.write(f"  {severity}: {count}\n")
                
                f.write("\nBy Type:\n")
                for vuln_type, count in sorted(stats['by_type'].items(), key=lambda x: x[1], reverse=True):
                    f.write(f"  {vuln_type}: {count}\n")
                
                f.write("\n" + "=" * 80 + "\n\n")
                
                # Findings - Grouped by type
                f.write("FINDINGS\n")
                f.write("=" * 80 + "\n\n")
                
                grouped = self._group_findings_by_type()
                finding_counter = 0
                
                for vuln_type, findings_list in grouped.items():
                    # Vulnerability type header
                    f.write(f"\n{'=' * 80}\n")
                    f.write(f"{vuln_type.upper()} ({len(findings_list)} occurrences)\n")
                    f.write(f"{'=' * 80}\n\n")
                    
                    # Individual findings
                    for finding in findings_list:
                        finding_counter += 1
                        f.write(f"[{finding_counter}] {finding.get('vulnerability', 'Unknown Vulnerability')}\n")
                        f.write(f"Severity: {finding.get('severity', 'UNKNOWN')}\n")
                        f.write(f"URL: {finding.get('url', 'N/A')}\n")
                        
                        if 'param' in finding:
                            f.write(f"Parameter: {finding['param']}\n")
                        if 'field' in finding:
                            f.write(f"Field: {finding['field']}\n")
                        if 'filename' in finding:
                            f.write(f"Uploaded Filename: {finding['filename']}\n")
                        
                        # Show PoC - comprehensive or simple
                        if 'poc' in finding:
                            f.write(f"\n{finding['poc']}\n\n")
                        elif 'poc_payload' in finding:
                            f.write(f"\n⚠️  PROOF-OF-CONCEPT EXPLOIT:\n")
                            f.write(f"    Payload: {finding['poc_payload']}\n")
                            if 'poc_url' in finding:
                                f.write(f"    Exploitable URL:\n")
                                f.write(f"    {finding['poc_url']}\n")
                            f.write(f"    ^ This payload will execute JavaScript in victim's browser!\n")
                            f.write(f"    Copy the URL above and paste in browser to verify vulnerability.\n\n")
                        
                        if 'verification' in finding:
                            f.write(f"Verification: {finding['verification']}\n")
                        if 'evidence' in finding:
                            f.write(f"Evidence: {finding['evidence']}\n")
                        
                        if 'payload' in finding:
                            f.write(f"Test Payload: {finding['payload']}\n")
                        if 'payload_type' in finding:
                            f.write(f"Payload Type: {finding['payload_type']}\n")
                        if 'detection_method' in finding:
                            f.write(f"Detection Method: {finding['detection_method']}\n")
                        if 'signature' in finding:
                            f.write(f"SQL Error Signature: {finding['signature']}\n")
                        if 'impact' in finding:
                            f.write(f"Impact: {finding['impact']}\n")
                        if 'exploitation_status' in finding:
                            f.write(f"Exploitation Status: {finding['exploitation_status']}\n")
                        if 'details' in finding:
                            f.write(f"Details: {finding['details']}\n")
                        if 'header' in finding:
                            f.write(f"Header: {finding['header']}\n")
                        if 'issue' in finding:
                            f.write(f"Issue: {finding['issue']}\n")
                        
                        f.write("\n" + "-" * 80 + "\n\n")
                    
                    # Consolidated remediation for this type
                    if findings_list and 'remediation' in findings_list[0]:
                        rem = findings_list[0]['remediation']
                        f.write(f"🔧 HOW TO FIX {vuln_type.upper()}\n")
                        f.write("=" * 80 + "\n\n")
                        f.write(f"Summary: {rem.get('summary', 'N/A')}\n\n")
                        
                        if rem.get('recommendations'):
                            f.write("Recommended Actions:\n")
                            for rec in rem['recommendations']:
                                f.write(f"  • {rec}\n")
                            f.write("\n")
                        
                        if rem.get('code_example'):
                            f.write("Code Example:\n")
                            f.write("-" * 80 + "\n")
                            f.write(rem['code_example'])
                            f.write("\n" + "-" * 80 + "\n\n")
                        
                        if rem.get('references'):
                            f.write("Learn More:\n")
                            for ref in rem['references']:
                                f.write(f"  - {ref}\n")
                            f.write("\n")
                        
                        f.write("\n" + "=" * 80 + "\n\n")
            
            logging.info(f"Text report saved to {filename}")
        except Exception as e:
            logging.error(f"Error saving text report: {e}")
    
    def _get_html_template(self) -> str:
        """Get HTML report template"""
        return """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AutoWebScanner Security Report</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f5f5f5; padding: 20px; }
        .container { max-width: 1200px; margin: 0 auto; background: white; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        
        /* Header */
        .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; }
        .header h1 { font-size: 32px; margin-bottom: 10px; }
        .header p { opacity: 0.9; }
        
        /* Statistics */
        .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; padding: 30px; background: #f9f9f9; border-bottom: 2px solid #e0e0e0; }
        .stat-card { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 5px rgba(0,0,0,0.1); text-align: center; }
        .stat-card .number { font-size: 36px; font-weight: bold; color: #667eea; }
        .stat-card .label { color: #666; margin-top: 5px; }
        
        /* Findings */
        .findings { padding: 30px; }
        .finding { border: 1px solid #ddd; border-radius: 8px; margin-bottom: 20px; overflow: hidden; background: white; }
        .finding-header { padding: 15px 20px; background: #f9f9f9; border-bottom: 1px solid #ddd; display: flex; justify-content: space-between; align-items: center; }
        .finding-title { font-size: 18px; font-weight: bold; color: #333; }
        .finding-body { padding: 20px; }
        .finding-body p { margin-bottom: 10px; line-height: 1.6; }
        .finding-body strong { color: #333; display: inline-block; min-width: 120px; }
        .finding-body pre { background: #f5f5f5; padding: 10px; border-radius: 4px; overflow-x: auto; margin: 10px 0; border-left: 3px solid #667eea; }
        
        /* Vulnerability Type Header */
        .vuln-type-header { margin: 30px 0 15px 0; padding: 15px 20px; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; border-radius: 8px; }
        .vuln-type-header h3 { font-size: 22px; margin: 0; }
        .vuln-type-header .badge { background: rgba(255,255,255,0.2); padding: 4px 12px; border-radius: 12px; font-size: 14px; margin-left: 10px; }
        
        /* Remediation Section - Consolidated */
        .remediation-section { margin: 20px 0 40px 0; padding: 20px; background: #f0f7ff; border: 2px solid #2196f3; border-radius: 8px; }
        .remediation-section h4 { color: #1976d2; margin-bottom: 15px; font-size: 20px; }
        .remediation-content p { margin-bottom: 10px; line-height: 1.6; }
        .remediation-content strong { color: #333; }
        .remediation-content ul { margin: 10px 0; padding-left: 20px; }
        .remediation-content li { margin: 8px 0; line-height: 1.6; }
        .remediation-content .code-example { margin-top: 15px; }
        .remediation-content .code-example pre { background: #2d2d2d; color: #f8f8f2; padding: 15px; border-radius: 6px; overflow-x: auto; }
        .remediation-content .references { margin-top: 15px; padding-top: 15px; border-top: 1px solid #ddd; font-size: 14px; }
        .remediation-content .references div { margin: 5px 0; }
        
        /* Severity badges */
        .severity { padding: 6px 12px; border-radius: 20px; font-size: 12px; font-weight: bold; text-transform: uppercase; }
        .severity.CRITICAL { background: #d32f2f; color: white; }
        .severity.HIGH { background: #f44336; color: white; }
        .severity.MEDIUM { background: #ff9800; color: white; }
        .severity.LOW { background: #2196f3; color: white; }
        .severity.INFO { background: #9e9e9e; color: white; }
        
        /* URL */
        .url { color: #667eea; word-break: break-all; }
        
        /* PoC Payload - Highlighted exploit demonstration */
        .poc-payload { margin: 15px 0; padding: 15px; background: #fff3cd; border: 2px solid #ff9800; border-radius: 8px; }
        .poc-payload h5 { color: #e65100; margin-bottom: 10px; font-size: 16px; }
        .poc-payload pre { background: #2d2d2d; color: #4caf50; padding: 12px; border-radius: 6px; overflow-x: auto; font-weight: bold; border-left: 4px solid #ff9800; }
        .poc-payload .warning { color: #d84315; font-size: 13px; margin-top: 8px; }
        
        /* Footer */
        .footer { padding: 20px; text-align: center; background: #f9f9f9; color: #666; font-size: 14px; }
        
        /* Responsive */
        @media (max-width: 768px) {
            .stats { grid-template-columns: 1fr; }
            .finding-header { flex-direction: column; align-items: flex-start; }
            .severity { margin-top: 10px; }
        }
    </style>
</head>
<body>
    <div class="container">
        <!-- Header -->
        <div class="header">
            <h1>🔒 AutoWebScanner Security Report</h1>
            <p>Comprehensive web application security assessment</p>
            {% if metadata.scan_time %}
            <p>Scan Date: {{ metadata.scan_time }}</p>
            {% endif %}
            {% if metadata.target %}
            <p>Target: {{ metadata.target }}</p>
            {% endif %}
        </div>
        
        <!-- Statistics -->
        <div class="stats">
            <div class="stat-card">
                <div class="number">{{ total_findings }}</div>
                <div class="label">Total Findings</div>
            </div>
            {% for severity, count in statistics.by_severity.items() %}
            <div class="stat-card">
                <div class="number" style="color: {% if severity == 'HIGH' or severity == 'CRITICAL' %}#f44336{% elif severity == 'MEDIUM' %}#ff9800{% else %}#2196f3{% endif %};">{{ count }}</div>
                <div class="label">{{ severity }}</div>
            </div>
            {% endfor %}
        </div>
        
        <!-- Findings -->
        <div class="findings">
            <h2 style="margin-bottom: 20px; color: #333;">Vulnerability Findings</h2>
            
            {% if grouped_findings %}
            {% for vuln_type, findings_list in grouped_findings.items() %}
            
            <!-- Vulnerability Type Header -->
            <div class="vuln-type-header">
                <h3>{{ vuln_type }} <span class="badge">{{ findings_list|length }} occurrences</span></h3>
            </div>
            
            <!-- Individual Findings -->
            {% for finding in findings_list %}
            <div class="finding">
                <div class="finding-header">
                    <div class="finding-title">#{{ loop.index }} - {{ finding.vulnerability | default("Unknown Vulnerability") }}</div>
                    <span class="severity {{ finding.severity | default('LOW') }}">{{ finding.severity | default('LOW') }}</span>
                </div>
                <div class="finding-body">
                    <p><strong>URL:</strong> <span class="url">{{ finding.url }}</span></p>
                    
                    {% if finding.param %}
                    <p><strong>Parameter:</strong> <code>{{ finding.param }}</code></p>
                    {% endif %}
                    
                    {% if finding.field %}
                    <p><strong>Form Field:</strong> <code>{{ finding.field }}</code></p>
                    {% endif %}
                    
                    {% if finding.filename %}
                    <p><strong>Uploaded Filename:</strong> <code style="color: #d32f2f; font-weight: bold;">{{ finding.filename }}</code></p>
                    {% endif %}
                    
                    {% if finding.vector %}
                    <p><strong>Attack Vector:</strong> {{ finding.vector }}</p>
                    {% endif %}
                    
                    {% if finding.method %}
                    <p><strong>HTTP Method:</strong> {{ finding.method }}</p>
                    {% endif %}
                    
                    {% if finding.poc %}
                    <div class="poc-payload">
                        <h5>⚠️ PROOF-OF-CONCEPT EXPLOIT</h5>
                        <pre style="white-space: pre-wrap; font-size: 13px;">{{ finding.poc }}</pre>
                    </div>
                    {% elif finding.poc_payload %}
                    <div class="poc-payload">
                        <h5>⚠️ PROOF-OF-CONCEPT EXPLOIT</h5>
                        <pre>{{ finding.poc_payload }}</pre>
                        {% if finding.poc_url %}
                        <p style="margin-top: 10px;"><strong>Exploitable URL:</strong></p>
                        <pre style="background: #1a1a1a; color: #ff6b6b; font-size: 12px; word-break: break-all;">{{ finding.poc_url }}</pre>
                        {% endif %}
                        <div class="warning">⚠️ This payload will execute JavaScript code in victim's browser! Copy the URL above to verify the vulnerability.</div>
                    </div>
                    {% endif %}
                    
                    {% if finding.verification %}
                    <p><strong>Verification:</strong> 
                        <span style="padding: 4px 8px; border-radius: 4px; font-weight: bold; background: #c8e6c9; color: #2e7d32;">
                            {{ finding.verification }}
                        </span>
                    </p>
                    {% endif %}
                    
                    {% if finding.evidence %}
                    <p><strong>Evidence from Response:</strong></p>
                    <pre style="background: #f5f5f5; color: #333; padding: 10px; border-left: 3px solid #ff9800; font-size: 12px;">{{ finding.evidence }}</pre>
                    {% endif %}
                    
                    {% if finding.payload %}
                    <p><strong>Test Payload Used:</strong></p>
                    <pre>{{ finding.payload }}</pre>
                    {% endif %}
                    
                    {% if finding.payload_type %}
                    <p><strong>Payload Type:</strong> <span style="color: #e65100;">{{ finding.payload_type }}</span></p>
                    {% endif %}
                    
                    {% if finding.signature %}
                    <p><strong>SQL Error Signature:</strong> <code style="background: #ffebee; color: #c62828; padding: 2px 6px; border-radius: 3px;">{{ finding.signature }}</code></p>
                    {% endif %}
                    
                    {% if finding.impact %}
                    <p><strong>Potential Impact:</strong> <span style="color: #d84315;">{{ finding.impact }}</span></p>
                    {% endif %}
                    
                    {% if finding.exploitation_status %}
                    <p><strong>Exploitation Status:</strong> 
                        <span style="padding: 4px 8px; border-radius: 4px; font-weight: bold; 
                        {% if 'Successfully exploited' in finding.exploitation_status %}
                            background: #c8e6c9; color: #2e7d32;
                        {% elif 'not confirmed' in finding.exploitation_status %}
                            background: #fff3cd; color: #856404;
                        {% else %}
                            background: #ffebee; color: #c62828;
                        {% endif %}
                        ">{{ finding.exploitation_status }}</span>
                    </p>
                    {% endif %}
                    
                    {% if finding.detection_method %}
                    <p><strong>Detection Method:</strong> {{ finding.detection_method }}</p>
                    {% endif %}
                    
                    {% if finding.elapsed_time %}
                    <p><strong>Response Time:</strong> {{ finding.elapsed_time }}</p>
                    {% endif %}
                    
                    {% if finding.details %}
                    <p><strong>Details:</strong> {{ finding.details }}</p>
                    {% endif %}
                    
                    {% if finding.header %}
                    <p><strong>Header:</strong> {{ finding.header }}</p>
                    {% endif %}
                    
                    {% if finding.issue %}
                    <p><strong>Issue:</strong> {{ finding.issue }}</p>
                    {% endif %}
                </div>
            </div>
            {% endfor %}
            
            <!-- Consolidated Remediation for this vulnerability type -->
            {% if findings_list[0].remediation %}
            <div class="remediation-section">
                <h4>🔧 How to Fix {{ vuln_type }}</h4>
                <div class="remediation-content">
                    <p><strong>Summary:</strong> {{ findings_list[0].remediation.summary }}</p>
                    
                    {% if findings_list[0].remediation.recommendations %}
                    <p><strong>Recommended Actions:</strong></p>
                    <ul>
                    {% for rec in findings_list[0].remediation.recommendations %}
                        <li>{{ rec }}</li>
                    {% endfor %}
                    </ul>
                    {% endif %}
                    
                    {% if findings_list[0].remediation.code_example %}
                    <div class="code-example">
                        <p><strong>Code Example:</strong></p>
                        <pre>{{ findings_list[0].remediation.code_example }}</pre>
                    </div>
                    {% endif %}
                    
                    {% if findings_list[0].remediation.references %}
                    <div class="references">
                        <p><strong>Learn More:</strong></p>
                        {% for ref in findings_list[0].remediation.references %}
                        <div>• {{ ref }}</div>
                        {% endfor %}
                    </div>
                    {% endif %}
                </div>
            </div>
            {% endif %}
            
            {% endfor %}
            {% else %}
            <div style="text-align: center; padding: 40px; color: #666;">
                <h3>✅ No vulnerabilities found</h3>
                <p>The scan did not detect any security issues.</p>
            </div>
            {% endif %}
        </div>
        
        <!-- Footer -->
        <div class="footer">
            <p>Generated by AutoWebScanner v{{ metadata.scanner_version | default('2.0') }}</p>
            <p>This report is for authorized security testing only.</p>
        </div>
    </div>
</body>
</html>
        """
