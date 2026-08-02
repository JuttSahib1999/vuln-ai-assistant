"""
NVD API Client for fetching CVE data
"""

import requests
import time
import logging
from typing import Dict, Optional

logger = logging.getLogger(__name__)

class NVDClient:
    """Client for interacting with NVD API"""
    
    def __init__(self, config: Dict):
        self.base_url = config['nvd']['api_url']
        self.api_key = config['nvd'].get('api_key', '')
        self.timeout = config['nvd']['timeout']
        self.retry_attempts = config['nvd']['retry_attempts']
        self.session = requests.Session()
        
        if self.api_key:
            self.session.headers.update({'apiKey': self.api_key})
    
    def fetch_cve(self, cve_id: str) -> Optional[Dict]:
        """
        Fetch CVE details from NVD
        
        Args:
            cve_id: CVE identifier (e.g., CVE-2021-44228)
            
        Returns:
            Dictionary containing CVE data or None if not found
        """
        url = f"{self.base_url}?cveId={cve_id}"
        
        for attempt in range(self.retry_attempts):
            try:
                response = self.session.get(url, timeout=self.timeout)
                
                if response.status_code == 200:
                    data = response.json()
                    vulnerabilities = data.get('vulnerabilities', [])
                    
                    if vulnerabilities:
                        return vulnerabilities[0].get('cve', {})
                    else:
                        logger.warning(f"CVE {cve_id} not found in NVD")
                        return None
                
                elif response.status_code == 404:
                    logger.error(f"CVE {cve_id} not found (404)")
                    return None
                
                elif response.status_code == 403:
                    logger.error("API rate limit exceeded. Consider using an API key.")
                    if attempt < self.retry_attempts - 1:
                        time.sleep(2 ** attempt)
                        continue
                    return None
                
                else:
                    logger.error(f"NVD API error: {response.status_code}")
                    if attempt < self.retry_attempts - 1:
                        time.sleep(2 ** attempt)
                        continue
                    return None
                    
            except requests.exceptions.Timeout:
                logger.error(f"Timeout fetching {cve_id}")
                if attempt < self.retry_attempts - 1:
                    time.sleep(2 ** attempt)
                    continue
                return None
                
            except Exception as e:
                logger.error(f"Error fetching {cve_id}: {str(e)}")
                if attempt < self.retry_attempts - 1:
                    time.sleep(2 ** attempt)
                    continue
                return None
        
        return None
    
    def extract_metrics(self, cve_data: Dict) -> Dict:
        """Extract CVSS metrics from CVE data"""
        metrics = {
            'cvss_score': 'N/A',
            'severity': 'N/A',
            'vector_string': 'N/A',
            'attack_vector': 'N/A',
            'attack_complexity': 'N/A',
            'privileges_required': 'N/A',
            'user_interaction': 'N/A',
            'scope': 'N/A',
            'confidentiality_impact': 'N/A',
            'integrity_impact': 'N/A',
            'availability_impact': 'N/A'
        }
        
        try:
            # Try CVSS v3.1 first
            metric_data = cve_data.get('metrics', {})
            
            if 'cvssMetricV31' in metric_data:
                cvss_data = metric_data['cvssMetricV31'][0]['cvssData']
                metrics.update({
                    'cvss_score': cvss_data.get('baseScore', 'N/A'),
                    'severity': cvss_data.get('baseSeverity', 'N/A'),
                    'vector_string': cvss_data.get('vectorString', 'N/A'),
                    'attack_vector': cvss_data.get('attackVector', 'N/A'),
                    'attack_complexity': cvss_data.get('attackComplexity', 'N/A'),
                    'privileges_required': cvss_data.get('privilegesRequired', 'N/A'),
                    'user_interaction': cvss_data.get('userInteraction', 'N/A'),
                    'scope': cvss_data.get('scope', 'N/A'),
                    'confidentiality_impact': cvss_data.get('confidentialityImpact', 'N/A'),
                    'integrity_impact': cvss_data.get('integrityImpact', 'N/A'),
                    'availability_impact': cvss_data.get('availabilityImpact', 'N/A')
                })
            
            # Fallback to CVSS v3.0
            elif 'cvssMetricV30' in metric_data:
                cvss_data = metric_data['cvssMetricV30'][0]['cvssData']
                metrics.update({
                    'cvss_score': cvss_data.get('baseScore', 'N/A'),
                    'severity': cvss_data.get('baseSeverity', 'N/A'),
                    'vector_string': cvss_data.get('vectorString', 'N/A'),
                    'attack_vector': cvss_data.get('attackVector', 'N/A'),
                    'attack_complexity': cvss_data.get('attackComplexity', 'N/A'),
                    'privileges_required': cvss_data.get('privilegesRequired', 'N/A'),
                    'user_interaction': cvss_data.get('userInteraction', 'N/A'),
                    'scope': cvss_data.get('scope', 'N/A'),
                    'confidentiality_impact': cvss_data.get('confidentialityImpact', 'N/A'),
                    'integrity_impact': cvss_data.get('integrityImpact', 'N/A'),
                    'availability_impact': cvss_data.get('availabilityImpact', 'N/A')
                })
            
            # Fallback to CVSS v2.0
            elif 'cvssMetricV2' in metric_data:
                cvss_data = metric_data['cvssMetricV2'][0]['cvssData']
                metrics.update({
                    'cvss_score': cvss_data.get('baseScore', 'N/A'),
                    'severity': metric_data['cvssMetricV2'][0].get('baseSeverity', 'N/A'),
                    'vector_string': cvss_data.get('vectorString', 'N/A'),
                    'attack_vector': cvss_data.get('accessVector', 'N/A'),
                    'attack_complexity': cvss_data.get('accessComplexity', 'N/A'),
                    'privileges_required': cvss_data.get('authentication', 'N/A')
                })
                
        except Exception as e:
            logger.error(f"Error extracting metrics: {str(e)}")
        
        return metrics
    
    def extract_descriptions(self, cve_data: Dict) -> str:
        """Extract English description from CVE data"""
        descriptions = cve_data.get('descriptions', [])
        for desc in descriptions:
            if desc.get('lang') == 'en':
                return desc.get('value', 'No description available')
        return 'No description available'
    
    def extract_references(self, cve_data: Dict) -> list:
        """Extract reference URLs from CVE data"""
        references = cve_data.get('references', [])
        return [ref.get('url') for ref in references[:10]]  # Limit to 10 references