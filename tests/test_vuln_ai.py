"""
Unit tests for VulnAI Assistant
"""

import unittest
import yaml
from unittest.mock import patch, MagicMock
import sys
sys.path.append('..')

from utils.nvd_client import NVDClient
from utils.ai_analyzer import AIAnalyzer


class TestNVDClient(unittest.TestCase):
    
    def setUp(self):
        self.config = {
            'nvd': {
                'api_url': 'https://services.nvd.nist.gov/rest/json/cves/2.0',
                'api_key': '',
                'timeout': 30,
                'retry_attempts': 3
            }
        }
        self.client = NVDClient(self.config)
    
    def test_client_initialization(self):
        """Test NVD client initialization"""
        self.assertIsNotNone(self.client)
        self.assertEqual(self.client.base_url, 'https://services.nvd.nist.gov/rest/json/cves/2.0')
    
    @patch('requests.Session.get')
    def test_fetch_cve_success(self, mock_get):
        """Test successful CVE fetch"""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            'vulnerabilities': [{
                'cve': {
                    'id': 'CVE-2021-44228',
                    'descriptions': [{'lang': 'en', 'value': 'Test vulnerability'}]
                }
            }]
        }
        mock_get.return_value = mock_response
        
        result = self.client.fetch_cve('CVE-2021-44228')
        self.assertIsNotNone(result)
        self.assertEqual(result['id'], 'CVE-2021-44228')
    
    @patch('requests.Session.get')
    def test_fetch_cve_not_found(self, mock_get):
        """Test CVE not found"""
        mock_response = MagicMock()
        mock_response.status_code = 404
        mock_get.return_value = mock_response
        
        result = self.client.fetch_cve('CVE-INVALID')
        self.assertIsNone(result)


class TestAIAnalyzer(unittest.TestCase):
    
    def setUp(self):
        self.config = {
            'ai_engine': {
                'risk_thresholds': {
                    'critical': 9.0,
                    'high': 7.0,
                    'medium': 4.0,
                    'low': 0.1
                },
                'analysis_categories': [
                    'network_exposure',
                    'privilege_escalation',
                    'data_confidentiality',
                    'system_integrity',
                    'availability_impact'
                ]
            }
        }
        self.analyzer = AIAnalyzer(self.config)
    
    def test_analyzer_initialization(self):
        """Test AI analyzer initialization"""
        self.assertIsNotNone(self.analyzer)
        self.assertEqual(self.analyzer.thresholds['critical'], 9.0)
    
    def test_vulnerability_type_detection(self):
        """Test vulnerability type identification"""
        description = "Remote code execution vulnerability in Apache Log4j"
        vuln_types = self.analyzer._identify_vulnerability_type(description)
        self.assertIn('Rce', vuln_types)
    
    def test_remediation_generation(self):
        """Test remediation steps generation"""
        description = "SQL injection vulnerability"
        metrics = {'cvss_score': '8.5'}
        remediation = self.analyzer._generate_remediation(description, metrics)
        self.assertTrue(len(remediation) > 0)
        self.assertTrue(any('SQL injection' in step.lower() for step in remediation))


if __name__ == '__main__':
    unittest.main()