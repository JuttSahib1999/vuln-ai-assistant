"""
Report generation module for various output formats
"""

import json
import os
from datetime import datetime
from typing import Dict

class ReportGenerator:
    """Generate vulnerability reports in various formats"""
    
    def __init__(self, config: Dict):
        self.config = config
        self.output_dir = config['output']['report_directory']
        os.makedirs(self.output_dir, exist_ok=True)
    
    def generate_console_report(self, cve_id: str, cve_data: Dict, metrics: Dict, 
                                analysis: Dict) -> str:
        """Generate colored console report"""
        from rich.console import Console
        from rich.table import Table
        from rich.panel import Panel
        from rich.text import Text
        from rich import box
        
        console = Console()
        
        # Header
        console.print()
        console.print(Panel.fit(
            "[bold cyan]VulnAI Assistant - CVE Analysis[/bold cyan]",
            border_style="cyan"
        ))
        console.print(f"[green]✓[/green] CVE Found: [bold yellow]{cve_id}[/bold yellow]")
        console.print()
        
        # Basic Information
        basic_table = Table(title="Basic Information", box=box.ROUNDED, title_style="bold blue")
        basic_table.add_column("Field", style="cyan", no_wrap=True)
        basic_table.add_column("Value", style="white")
        
        description = analysis.get('summary', 'N/A')
        published = cve_data.get('published', 'N/A')
        modified = cve_data.get('lastModified', 'N/A')
        
        basic_table.add_row("Description", description[:100] + "..." if len(description) > 100 else description)
        basic_table.add_row("Published Date", published)
        basic_table.add_row("Last Modified", modified)
        
        console.print(basic_table)
        console.print()
        
        # Severity Analysis
        severity_color = self._get_severity_color(metrics.get('severity', 'N/A'))
        severity_table = Table(title="Severity Analysis", box=box.ROUNDED, title_style="bold red")
        severity_table.add_column("Metric", style="cyan")
        severity_table.add_column("Value", style="white")
        
        severity_table.add_row("CVSS Score", f"[{severity_color}]{metrics.get('cvss_score', 'N/A')}[/{severity_color}]")
        severity_table.add_row("Severity", f"[{severity_color}]{metrics.get('severity', 'N/A')}[/{severity_color}]")
        severity_table.add_row("Attack Vector", metrics.get('attack_vector', 'N/A'))
        severity_table.add_row("Attack Complexity", metrics.get('attack_complexity', 'N/A'))
        severity_table.add_row("Privileges Required", metrics.get('privileges_required', 'N/A'))
        severity_table.add_row("User Interaction", metrics.get('user_interaction', 'N/A'))
        severity_table.add_row("Scope", metrics.get('scope', 'N/A'))
        
        console.print(severity_table)
        console.print()
        
        # Impact Assessment
        impact = analysis.get('impact_assessment', {})
        impact_table = Table(title="AI Impact Assessment", box=box.ROUNDED, title_style="bold magenta")
        impact_table.add_column("Category", style="cyan")
        impact_table.add_column("Impact Level", style="white")
        
        impact_table.add_row("Confidentiality", impact.get('confidentiality', 'N/A'))
        impact_table.add_row("Integrity", impact.get('integrity', 'N/A'))
        impact_table.add_row("Availability", impact.get('availability', 'N/A'))
        impact_table.add_row("Overall Impact", f"[bold]{impact.get('overall', 'N/A')}[/bold]")
        
        console.print(impact_table)
        console.print()
        
        # Exploitation Risk
        risk = analysis.get('exploitation_risk', {})
        risk_color = self._get_severity_color(risk.get('level', 'LOW'))
        
        risk_panel = Panel(
            f"[{risk_color}]Risk Level: {risk.get('level', 'N/A')}[/{risk_color}]\n\n" +
            "Risk Factors:\n" + 
            "\n".join([f"  * {factor}" for factor in risk.get('factors', ['No specific factors identified'])]),
            title="Exploitation Risk Assessment",
            border_style=risk_color
        )
        console.print(risk_panel)
        console.print()
        
        # Vulnerability Types
        vuln_types = analysis.get('vulnerability_type', ['Unknown'])
        console.print(f"Vulnerability Type: [bold]{', '.join(vuln_types)}[/bold]")
        console.print()
        
        # Affected Systems
        affected = analysis.get('affected_systems', ['Unknown'])
        systems_panel = Panel(
            "\n".join([f"  * {system}" for system in affected]),
            title="Affected Systems",
            border_style="yellow"
        )
        console.print(systems_panel)
        console.print()
        
        # Remediation Steps
        remediation = analysis.get('remediation_steps', [])
        remediation_text = "\n".join([f"{i+1}. {step}" for i, step in enumerate(remediation)])
        remediation_panel = Panel(
            remediation_text,
            title="Remediation Steps",
            border_style="green"
        )
        console.print(remediation_panel)
        console.print()
        
        # References
        if 'references' in cve_data:
            refs = cve_data['references'][:5]  # Show first 5 references
            if refs:
                ref_text = "\n".join([f"  * {ref}" for ref in refs])
                ref_panel = Panel(
                    ref_text,
                    title="References",
                    border_style="blue"
                )
                console.print(ref_panel)
        
        return ""
    
    def generate_json_report(self, cve_id: str, cve_data: Dict, metrics: Dict, 
                            analysis: Dict) -> Dict:
        """Generate JSON report"""
        report = {
            'cve_id': cve_id,
            'analysis_timestamp': datetime.now().isoformat(),
            'basic_info': {
                'description': analysis.get('summary', 'N/A'),
                'published_date': cve_data.get('published', 'N/A'),
                'last_modified': cve_data.get('lastModified', 'N/A')
            },
            'severity': metrics,
            'impact_assessment': analysis.get('impact_assessment', {}),
            'exploitation_risk': analysis.get('exploitation_risk', {}),
            'vulnerability_type': analysis.get('vulnerability_type', []),
            'affected_systems': analysis.get('affected_systems', []),
            'remediation_steps': analysis.get('remediation_steps', []),
            'references': cve_data.get('references', [])
        }
        
        return report
    
    def save_json_report(self, report: Dict, filename: str = None) -> str:
        """Save JSON report to file"""
        if filename is None:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"cve_report_{timestamp}.json"
        
        filepath = os.path.join(self.output_dir, filename)
        
        # Ensure output directory exists
        os.makedirs(self.output_dir, exist_ok=True)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        
        return filepath
    
    def generate_html_report(self, cve_id: str, cve_data: Dict, metrics: Dict, 
                            analysis: Dict) -> str:
        """Generate HTML report"""
        template_path = os.path.join(os.path.dirname(__file__), '..', 'templates', 'report_template.html')
        
        # Try to read the template file
        template = None
        if os.path.exists(template_path):
            try:
                with open(template_path, 'r', encoding='utf-8') as f:
                    template = f.read()
            except (UnicodeDecodeError, Exception):
                # If reading fails, use default template
                pass
        
        # Use default template if file not found or couldn't be read
        if template is None:
            template = self._get_default_html_template()
        
        # Get severity class for CSS
        severity = metrics.get('severity', 'N/A')
        severity_class = severity.lower() if severity != 'N/A' else 'unknown'
        
        # Get risk level and class
        risk = analysis.get('exploitation_risk', {})
        risk_level = risk.get('level', 'N/A')
        risk_class = risk_level.lower() if risk_level != 'N/A' else 'unknown'
        risk_factors = risk.get('factors', ['No specific factors identified'])
        
        # Get affected systems
        affected_systems = analysis.get('affected_systems', ['Unknown'])
        
        # Get remediation steps
        remediation = analysis.get('remediation_steps', ['No specific steps available'])
        
        # Get vulnerability types
        vuln_types = analysis.get('vulnerability_type', ['Unknown'])
        
        # Get impact assessment
        impact = analysis.get('impact_assessment', {})
        
        # Extract CVE description from data
        cve_description = "No description available"
        if 'descriptions' in cve_data:
            for desc in cve_data['descriptions']:
                if desc.get('lang') == 'en':
                    cve_description = desc.get('value', 'No description available')
                    break
        
        # Format dates
        published_date = cve_data.get('published', 'N/A')
        last_modified = cve_data.get('lastModified', 'N/A')
        
        # Get references
        references = cve_data.get('references', [])
        
        # Replace all placeholders in template
        html = template.replace('{{CVE_ID}}', cve_id)
        html = html.replace('{{DESCRIPTION}}', cve_description)
        html = html.replace('{{AI_SUMMARY}}', analysis.get('summary', 'N/A'))
        html = html.replace('{{CVSS_SCORE}}', str(metrics.get('cvss_score', 'N/A')))
        html = html.replace('{{SEVERITY}}', severity)
        html = html.replace('{{SEVERITY_CLASS}}', severity_class)
        html = html.replace('{{TIMESTAMP}}', datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
        html = html.replace('{{RISK_CLASS}}', risk_class)
        html = html.replace('{{RISK_LEVEL}}', risk_level)
        html = html.replace('{{PUBLISHED_DATE}}', published_date)
        html = html.replace('{{LAST_MODIFIED}}', last_modified)
        html = html.replace('{{ATTACK_VECTOR}}', metrics.get('attack_vector', 'N/A'))
        html = html.replace('{{ATTACK_COMPLEXITY}}', metrics.get('attack_complexity', 'N/A'))
        html = html.replace('{{PRIVILEGES_REQUIRED}}', metrics.get('privileges_required', 'N/A'))
        html = html.replace('{{USER_INTERACTION}}', metrics.get('user_interaction', 'N/A'))
        html = html.replace('{{SCOPE}}', metrics.get('scope', 'N/A'))
        html = html.replace('{{CONFIDENTIALITY_IMPACT}}', metrics.get('confidentiality_impact', 'N/A'))
        html = html.replace('{{INTEGRITY_IMPACT}}', metrics.get('integrity_impact', 'N/A'))
        html = html.replace('{{AVAILABILITY_IMPACT}}', metrics.get('availability_impact', 'N/A'))
        
        # Generate HTML for tables and lists
        impact_html = self._generate_impact_html(impact)
        html = html.replace('{{IMPACT_TABLE}}', impact_html)
        
        affected_html = self._generate_list_html(affected_systems)
        html = html.replace('{{AFFECTED_SYSTEMS}}', affected_html)
        
        risk_factors_html = self._generate_list_html(risk_factors)
        html = html.replace('{{RISK_FACTORS}}', risk_factors_html)
        
        remediation_html = self._generate_ordered_list_html(remediation)
        html = html.replace('{{REMEDIATION_STEPS}}', remediation_html)
        
        vuln_types_html = self._generate_list_html(vuln_types)
        html = html.replace('{{VULNERABILITY_TYPES}}', vuln_types_html)
        
        references_html = self._generate_references_html(references[:10])
        html = html.replace('{{REFERENCES}}', references_html)
        
        # Add CVSS vector string
        html = html.replace('{{VECTOR_STRING}}', metrics.get('vector_string', 'N/A'))
        
        return html
    
    def _generate_impact_html(self, impact: Dict) -> str:
        """Generate HTML for impact assessment table"""
        if not impact:
            return '<tr><td colspan="2">No impact data available</td></tr>'
        
        rows = []
        categories = {
            'confidentiality': 'Confidentiality',
            'integrity': 'Integrity',
            'availability': 'Availability'
        }
        
        for key, label in categories.items():
            value = impact.get(key, 'N/A')
            css_class = self._get_impact_class(value)
            rows.append(f'<tr><td>{label}</td><td class="{css_class}">{value}</td></tr>')
        
        # Overall impact
        overall = impact.get('overall', 'N/A')
        overall_class = self._get_impact_class(overall)
        rows.append(f'<tr><td><strong>Overall Impact</strong></td><td class="{overall_class}"><strong>{overall}</strong></td></tr>')
        
        return '\n'.join(rows)
    
    def _generate_list_html(self, items: list) -> str:
        """Generate HTML for unordered list"""
        if not items:
            return '<li>No data available</li>'
        
        return '\n'.join([f'<li>{item}</li>' for item in items])
    
    def _generate_ordered_list_html(self, items: list) -> str:
        """Generate HTML for ordered list"""
        if not items:
            return '<li>No data available</li>'
        
        return '\n'.join([f'<li>{item}</li>' for item in items])
    
    def _generate_references_html(self, references: list) -> str:
        """Generate HTML for references"""
        if not references:
            return '<li>No references available</li>'
        
        ref_items = []
        for i, ref in enumerate(references, 1):
            # Truncate long URLs for display
            display_url = ref if len(ref) <= 80 else ref[:77] + '...'
            ref_items.append(f'<li><a href="{ref}" target="_blank">{display_url}</a></li>')
        
        return '\n'.join(ref_items)
    
    def _get_impact_class(self, impact_level: str) -> str:
        """Get CSS class for impact level"""
        impact_level = impact_level.upper() if impact_level else 'UNKNOWN'
        
        class_map = {
            'CRITICAL': 'severity-critical',
            'HIGH': 'severity-high',
            'MEDIUM': 'severity-medium',
            'LOW': 'severity-low',
            'MODERATE': 'severity-medium',
            'NONE': 'severity-low'
        }
        
        return class_map.get(impact_level, '')
    
    def save_html_report(self, html_content: str, filename: str = None) -> str:
        """Save HTML report to file"""
        if filename is None:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            cve_id_safe = "CVE-Unknown"
            filename = f"cve_report_{timestamp}.html"
        
        filepath = os.path.join(self.output_dir, filename)
        
        # Ensure output directory exists
        os.makedirs(self.output_dir, exist_ok=True)
        
        # Write with UTF-8 encoding
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        return filepath
    
    def _get_severity_color(self, severity: str) -> str:
        """Get color code for severity level"""
        severity_colors = {
            'CRITICAL': 'bold red',
            'HIGH': 'red',
            'MEDIUM': 'yellow',
            'LOW': 'green',
            'N/A': 'white'
        }
        return severity_colors.get(severity.upper(), 'white')
    
    def _get_default_html_template(self) -> str:
        """Default HTML template for reports (fallback if template file not found)"""
        return """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CVE Analysis Report - {{CVE_ID}}</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            background: #f5f5f5;
        }
        
        .container {
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
        }
        
        .header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 40px;
            border-radius: 10px;
            margin-bottom: 30px;
        }
        
        .header h1 {
            font-size: 2.5em;
            margin-bottom: 10px;
        }
        
        .header h2 {
            font-size: 1.8em;
            opacity: 0.9;
        }
        
        .section {
            background: white;
            padding: 30px;
            margin-bottom: 20px;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }
        
        .section h3 {
            color: #667eea;
            margin-bottom: 15px;
            font-size: 1.5em;
            border-bottom: 2px solid #667eea;
            padding-bottom: 10px;
        }
        
        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 10px;
        }
        
        td, th {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }
        
        th {
            background-color: #f8f9fa;
            font-weight: 600;
            color: #667eea;
        }
        
        tr:hover {
            background-color: #f5f5f5;
        }
        
        .severity-critical {
            color: #dc3545;
            font-weight: bold;
        }
        
        .severity-high {
            color: #fd7e14;
            font-weight: bold;
        }
        
        .severity-medium {
            color: #ffc107;
            font-weight: bold;
        }
        
        .severity-low {
            color: #28a745;
            font-weight: bold;
        }
        
        ul, ol {
            margin-left: 20px;
        }
        
        li {
            margin-bottom: 10px;
        }
        
        .badge {
            display: inline-block;
            padding: 5px 10px;
            border-radius: 5px;
            color: white;
            font-weight: bold;
        }
        
        .badge-critical {
            background-color: #dc3545;
        }
        
        .badge-high {
            background-color: #fd7e14;
        }
        
        .badge-medium {
            background-color: #ffc107;
            color: #333;
        }
        
        .badge-low {
            background-color: #28a745;
        }
        
        .info-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 10px;
        }
        
        .info-item {
            padding: 10px;
            background: #f8f9fa;
            border-radius: 5px;
        }
        
        .info-label {
            font-weight: bold;
            color: #667eea;
        }
        
        .footer {
            text-align: center;
            padding: 20px;
            color: #666;
            margin-top: 30px;
            border-top: 1px solid #ddd;
        }
        
        .footer a {
            color: #667eea;
            text-decoration: none;
        }
        
        .footer a:hover {
            text-decoration: underline;
        }
        
        @media (max-width: 768px) {
            .header {
                padding: 20px;
            }
            
            .header h1 {
                font-size: 1.8em;
            }
            
            .section {
                padding: 20px;
            }
            
            .info-grid {
                grid-template-columns: 1fr;
            }
        }
        
        @media print {
            body {
                background: white;
            }
            
            .section {
                box-shadow: none;
                border: 1px solid #ddd;
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>VulnAI Assistant - Security Analysis Report</h1>
            <h2>{{CVE_ID}}</h2>
            <p style="margin-top: 10px; opacity: 0.9;">AI-Powered Vulnerability Assessment</p>
        </div>
        
        <div class="section">
            <h3>Vulnerability Description</h3>
            <p>{{DESCRIPTION}}</p>
        </div>
        
        <div class="section">
            <h3>AI Analysis Summary</h3>
            <p>{{AI_SUMMARY}}</p>
        </div>
        
        <div class="section">
            <h3>Severity Information</h3>
            <div class="info-grid">
                <div class="info-item">
                    <span class="info-label">CVSS Score:</span>
                    <span class="badge badge-{{SEVERITY_CLASS}}">{{CVSS_SCORE}}</span>
                </div>
                <div class="info-item">
                    <span class="info-label">Severity Level:</span>
                    <span class="severity-{{SEVERITY_CLASS}}">{{SEVERITY}}</span>
                </div>
                <div class="info-item">
                    <span class="info-label">Attack Vector:</span>
                    <span>{{ATTACK_VECTOR}}</span>
                </div>
                <div class="info-item">
                    <span class="info-label">Attack Complexity:</span>
                    <span>{{ATTACK_COMPLEXITY}}</span>
                </div>
                <div class="info-item">
                    <span class="info-label">Privileges Required:</span>
                    <span>{{PRIVILEGES_REQUIRED}}</span>
                </div>
                <div class="info-item">
                    <span class="info-label">User Interaction:</span>
                    <span>{{USER_INTERACTION}}</span>
                </div>
                <div class="info-item">
                    <span class="info-label">Scope:</span>
                    <span>{{SCOPE}}</span>
                </div>
                <div class="info-item">
                    <span class="info-label">CVSS Vector:</span>
                    <span style="font-size: 0.9em;">{{VECTOR_STRING}}</span>
                </div>
            </div>
        </div>
        
        <div class="section">
            <h3>Impact Assessment</h3>
            <table>
                <thead>
                    <tr>
                        <th>Category</th>
                        <th>Impact Level</th>
                    </tr>
                </thead>
                <tbody>
                    {{IMPACT_TABLE}}
                </tbody>
            </table>
        </div>
        
        <div class="section">
            <h3>Vulnerability Types Identified</h3>
            <ul>
                {{VULNERABILITY_TYPES}}
            </ul>
        </div>
        
        <div class="section">
            <h3>Affected Systems</h3>
            <ul>
                {{AFFECTED_SYSTEMS}}
            </ul>
        </div>
        
        <div class="section">
            <h3>Exploitation Risk Assessment</h3>
            <p>
                <strong>Overall Risk Level:</strong> 
                <span class="severity-{{RISK_CLASS}}">{{RISK_LEVEL}}</span>
            </p>
            <h4 style="margin-top: 15px; color: #666;">Risk Factors:</h4>
            <ul>
                {{RISK_FACTORS}}
            </ul>
        </div>
        
        <div class="section">
            <h3>Recommended Remediation Steps</h3>
            <ol>
                {{REMEDIATION_STEPS}}
            </ol>
        </div>
        
        <div class="section">
            <h3>References</h3>
            <ul>
                {{REFERENCES}}
            </ul>
        </div>
        
        <div class="section">
            <h3>Timeline</h3>
            <div class="info-grid">
                <div class="info-item">
                    <span class="info-label">Published Date:</span>
                    <span>{{PUBLISHED_DATE}}</span>
                </div>
                <div class="info-item">
                    <span class="info-label">Last Modified:</span>
                    <span>{{LAST_MODIFIED}}</span>
                </div>
            </div>
        </div>
        
        <div class="footer">
            <p><strong>VulnAI Assistant v1.0.0</strong></p>
            <p>Developed by <strong>Abdul Muqeet Tabraiz</strong></p>
            <p>Report Generated: {{TIMESTAMP}}</p>
            <p style="margin-top: 10px;">
                <a href="https://github.com/JuttSahib1999/vuln-ai-assistant" target="_blank">GitHub Repository</a> | 
                <a href="https://www.linkedin.com/in/abdul-muqeet-tabraiz/" target="_blank">LinkedIn Profile</a>
            </p>
            <p style="margin-top: 15px; font-size: 0.9em;">
                <em>This report is generated using AI-powered analysis of NVD data. 
                Always verify findings with official sources.</em>
            </p>
        </div>
    </div>
</body>
</html>"""