"""
AI-powered vulnerability analyzer
"""

import re
from typing import Dict, List, Tuple

class AIAnalyzer:
    """AI engine for vulnerability analysis"""
    
    def __init__(self, config: Dict):
        self.thresholds = config['ai_engine']['risk_thresholds']
        self.categories = config['ai_engine']['analysis_categories']
        
        # Vulnerability patterns for analysis
        self.vuln_patterns = {
            'rce': re.compile(r'remote\s+code\s+execution|arbitrary\s+code\s+execution', re.IGNORECASE),
            'sqli': re.compile(r'sql\s+injection', re.IGNORECASE),
            'xss': re.compile(r'cross[\s-]site\s+scripting|xss', re.IGNORECASE),
            'dos': re.compile(r'denial\s+of\s+service|dos', re.IGNORECASE),
            'privilege_escalation': re.compile(r'privilege\s+escalation|elevation\s+of\s+privilege', re.IGNORECASE),
            'auth_bypass': re.compile(r'authentication\s+bypass|bypass\s+authentication', re.IGNORECASE),
            'info_disclosure': re.compile(r'information\s+disclosure|data\s+leak|exposure', re.IGNORECASE),
            'buffer_overflow': re.compile(r'buffer\s+overflow|buffer\s+overrun', re.IGNORECASE),
        }
        
        # Affected systems knowledge base
        self.system_patterns = {
            'windows': re.compile(r'windows|microsoft|\.net|active\s+directory', re.IGNORECASE),
            'linux': re.compile(r'linux|ubuntu|red\s*hat|centos|debian|kernel', re.IGNORECASE),
            'macos': re.compile(r'macos|mac\s+os|apple|ios', re.IGNORECASE),
            'android': re.compile(r'android|google\s+pixel|samsung', re.IGNORECASE),
            'network': re.compile(r'router|switch|firewall|network|cisco|juniper', re.IGNORECASE),
            'cloud': re.compile(r'aws|azure|gcp|cloud|kubernetes|docker|container', re.IGNORECASE),
            'web': re.compile(r'web|browser|javascript|html|css|http|apache|nginx|iis', re.IGNORECASE),
            'database': re.compile(r'database|sql|mysql|postgresql|oracle|mongodb|redis', re.IGNORECASE),
        }
    
    def analyze(self, cve_data: Dict, metrics: Dict, description: str) -> Dict:
        """
        Perform AI analysis on vulnerability
        
        Returns:
            Dictionary with analysis results
        """
        analysis = {
            'impact_assessment': self._assess_impact(metrics, description),
            'affected_systems': self._identify_affected_systems(description, cve_data),
            'exploitation_risk': self._calculate_exploitation_risk(metrics, description),
            'remediation_steps': self._generate_remediation(description, metrics),
            'vulnerability_type': self._identify_vulnerability_type(description),
            'summary': self._generate_summary(metrics, description)
        }
        
        return analysis
    
    def _assess_impact(self, metrics: Dict, description: str) -> Dict:
        """Assess the impact of the vulnerability"""
        impact = {
            'confidentiality': 'LOW',
            'integrity': 'LOW',
            'availability': 'LOW',
            'overall': 'LOW'
        }
        
        # Use CVSS metrics if available
        if metrics.get('confidentiality_impact') != 'N/A':
            impact['confidentiality'] = metrics['confidentiality_impact']
            impact['integrity'] = metrics['integrity_impact']
            impact['availability'] = metrics['availability_impact']
        
        # Determine overall impact
        impacts = [impact['confidentiality'], impact['integrity'], impact['availability']]
        if 'HIGH' in impacts:
            impact['overall'] = 'HIGH'
        elif 'MEDIUM' in impacts or 'MODERATE' in impacts:
            impact['overall'] = 'MEDIUM'
        
        # Enhance with description analysis
        if any(pattern.search(description) for pattern in [
            self.vuln_patterns['rce'],
            self.vuln_patterns['privilege_escalation']
        ]):
            impact['overall'] = 'CRITICAL'
        
        return impact
    
    def _identify_affected_systems(self, description: str, cve_data: Dict) -> List[str]:
        """Identify potentially affected systems"""
        affected_systems = []
        
        # Check description for system mentions
        for system, pattern in self.system_patterns.items():
            if pattern.search(description):
                affected_systems.append(system.capitalize())
        
        # Check CVE configurations
        configurations = cve_data.get('configurations', [])
        for config in configurations:
            nodes = config.get('nodes', [])
            for node in nodes:
                cpe_matches = node.get('cpeMatch', [])
                for match in cpe_matches:
                    criteria = match.get('criteria', '')
                    for system, pattern in self.system_patterns.items():
                        if pattern.search(criteria) and system.capitalize() not in affected_systems:
                            affected_systems.append(system.capitalize())
        
        return affected_systems if affected_systems else ['Multiple platforms - check vendor advisory']
    
    def _calculate_exploitation_risk(self, metrics: Dict, description: str) -> Dict:
        """Calculate exploitation risk level"""
        risk = {
            'level': 'LOW',
            'factors': []
        }
        
        # CVSS Score based risk
        cvss_score = metrics.get('cvss_score', 'N/A')
        if cvss_score != 'N/A':
            score = float(cvss_score)
            if score >= self.thresholds['critical']:
                risk['level'] = 'CRITICAL'
                risk['factors'].append(f'Critical CVSS score: {score}')
            elif score >= self.thresholds['high']:
                risk['level'] = 'HIGH'
                risk['factors'].append(f'High CVSS score: {score}')
            elif score >= self.thresholds['medium']:
                risk['level'] = 'MEDIUM'
                risk['factors'].append(f'Medium CVSS score: {score}')
        
        # Attack vector analysis
        if metrics.get('attack_vector') == 'NETWORK':
            risk['factors'].append('Network exploitable')
            if risk['level'] == 'LOW':
                risk['level'] = 'MEDIUM'
        
        # Complexity factors
        if metrics.get('attack_complexity') == 'LOW':
            risk['factors'].append('Low attack complexity')
            if risk['level'] in ['LOW', 'MEDIUM']:
                risk['level'] = 'HIGH'
        
        # Privileges required
        if metrics.get('privileges_required') == 'NONE':
            risk['factors'].append('No privileges required')
        
        # Check for known exploitation patterns
        if self.vuln_patterns['rce'].search(description):
            risk['factors'].append('Remote code execution possible')
            risk['level'] = 'CRITICAL'
        
        return risk
    
    def _generate_remediation(self, description: str, metrics: Dict) -> List[str]:
        """Generate remediation recommendations"""
        remediation = []
        
        # Generic remediation steps
        remediation.append("Apply vendor security patches immediately")
        
        # Severity-based recommendations
        cvss_score = metrics.get('cvss_score', 'N/A')
        if cvss_score != 'N/A':
            score = float(cvss_score)
            if score >= self.thresholds['critical']:
                remediation.append("URGENT: Deploy emergency patch procedures")
                remediation.append("Implement temporary mitigation measures until patch is applied")
        
        # Vulnerability type specific recommendations
        if self.vuln_patterns['rce'].search(description):
            remediation.append("Implement network segmentation to limit exposure")
            remediation.append("Enable application whitelisting")
            remediation.append("Monitor for suspicious network activity")
        
        if self.vuln_patterns['sqli'].search(description):
            remediation.append("Implement parameterized queries")
            remediation.append("Deploy Web Application Firewall (WAF) rules")
            remediation.append("Conduct code review for SQL injection vulnerabilities")
        
        if self.vuln_patterns['xss'].search(description):
            remediation.append("Implement content security policy (CSP)")
            remediation.append("Sanitize user inputs")
            remediation.append("Encode output properly")
        
        if self.vuln_patterns['dos'].search(description):
            remediation.append("Implement rate limiting")
            remediation.append("Deploy DDoS mitigation services")
            remediation.append("Configure resource limits")
        
        # General best practices
        remediation.append("Update affected software to the latest version")
        remediation.append("Perform security assessment after patching")
        remediation.append("Monitor vendor advisories for updates")
        
        return list(dict.fromkeys(remediation))  # Remove duplicates
    
    def _identify_vulnerability_type(self, description: str) -> List[str]:
        """Identify vulnerability categories"""
        vuln_types = []
        
        for vuln_type, pattern in self.vuln_patterns.items():
            if pattern.search(description):
                vuln_types.append(vuln_type.replace('_', ' ').title())
        
        return vuln_types if vuln_types else ['Unknown']
    
    def _generate_summary(self, metrics: Dict, description: str) -> str:
        """Generate human-readable summary"""
        severity = metrics.get('severity', 'Unknown')
        score = metrics.get('cvss_score', 'N/A')
        
        if score != 'N/A':
            score = float(score)
            if score >= self.thresholds['critical']:
                urgency = "CRITICAL - Immediate action required"
            elif score >= self.thresholds['high']:
                urgency = "HIGH - Prompt action recommended"
            elif score >= self.thresholds['medium']:
                urgency = "MEDIUM - Schedule remediation"
            else:
                urgency = "LOW - Address during regular maintenance"
        else:
            urgency = "UNKNOWN - Review vulnerability details"
        
        return f"{urgency}. This vulnerability has a {severity} severity rating."