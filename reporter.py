import json
from jinja2 import Template
import logging

class Reporter:
    def __init__(self, results):
        self.results = results

    def save_json(self, filename):
        """Lưu kết quả dưới dạng JSON."""
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(self.results, f, indent=2, ensure_ascii=False)
            logging.info(f"Report JSON saved to {filename}")
        except Exception as e:
            logging.error(f"Error saving JSON report: {e}")

    def save_html(self, filename):
        """Lưu kết quả dưới dạng HTML với định dạng tối thiểu."""
        
        html_template = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>AutoWebScanner Security Report</title>
    <style>
        body { font-family: Arial, sans-serif; background-color: #f4f4f4; margin: 0; padding: 20px; }
        .container { max-width: 1000px; margin: auto; background: #fff; padding: 20px; box-shadow: 0 0 10px rgba(0,0,0,0.1); }
        h1 { color: #333; border-bottom: 2px solid #ccc; padding-bottom: 10px; }
        .finding { border: 1px solid #ddd; border-radius: 5px; margin-bottom: 15px; padding: 15px; background-color: #fff; }
        .finding-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }
        .severity { padding: 5px 10px; border-radius: 4px; color: white; font-weight: bold; }
        .severity.HIGH { background-color: #e74c3c; }
        .severity.MEDIUM { background-color: #f39c12; }
        .severity.LOW { background-color: #3498db; }
        pre { background-color: #eee; padding: 10px; border-radius: 4px; overflow-x: auto; white-space: pre-wrap; word-wrap: break-word; }
    </style>
</head>
<body>
    <div class="container">
        <h1>AutoWebScanner Security Report ({{ total_findings }} Findings)</h1>
        {% for r in results %}
        <div class="finding">
            <div class="finding-header">
                <h2>{{ r.vulnerability | default("Unknown Vulnerability") }}</h2>
                <span class="severity {{ r.severity | default('LOW') }}">{{ r.severity | default('LOW') }}</span>
            </div>
            <p><strong>URL:</strong> <a href="{{ r.url }}">{{ r.url }}</a></p>
            {% if r.param %}
            <p><strong>Tham số/Trường:</strong> <code>{{ r.param | default('N/A') }}</code></p>
            {% endif %}
            {% if r.field %}
            <p><strong>Tham số/Trường:</strong> <code>{{ r.field | default('N/A') }}</code></p>
            {% endif %}
            {% if r.payload %}
            <p><strong>Payload được tiêm:</strong> <pre>{{ r.payload }}</pre></p>
            {% endif %}
            {% if r.signature %}
            <p><strong>Dấu hiệu:</strong> {{ r.signature }}</p>
            {% endif %}
            {% if r.elapsed_time %}
            <p><strong>Thời gian trễ:</strong> {{ r.elapsed_time }}</p>
            {% endif %}
            {% if r.details %}
            <p><strong>Chi tiết:</strong> {{ r.details }}</p>
            {% endif %}
        </div>
        {% endfor %}
    </div>
</body>
</html>
        """
        try:
            template = Template(html_template)
            html = template.render(results=self.results, total_findings=len(self.results))
            with open(filename, 'w', encoding='utf-8') as f:
                f.write(html)
            logging.info(f"Report HTML saved to {filename}")
        except Exception as e:
            logging.error(f"Error saving HTML report: {e}")