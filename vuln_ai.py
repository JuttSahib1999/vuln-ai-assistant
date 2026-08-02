#!/usr/bin/env python3
"""
VulnAI Assistant - AI-Powered CVE Vulnerability Analysis Tool
Author: Abdul Muqeet Tabraiz
GitHub: https://github.com/JuttSahib1999
"""

import sys
import argparse
import logging
import yaml
from pathlib import Path
from typing import Dict

from utils.nvd_client import NVDClient
from utils.ai_analyzer import AIAnalyzer
from utils.report_generator import ReportGenerator

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def load_config(config_path: str = 'config.yaml') -> Dict:
    """Load configuration from YAML file"""
    try:
        with open(config_path, 'r') as f:
            config = yaml.safe_load(f)
        return config
    except FileNotFoundError:
        logger.error(f"Configuration file not found: {config_path}")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Error loading configuration: {str(e)}")
        sys.exit(1)


def parse_arguments():
    """Parse command line arguments"""
    parser = argparse.ArgumentParser(
        description='VulnAI Assistant - AI-Powered CVE Vulnerability Analysis',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s CVE-2021-44228
  %(prog)s CVE-2021-44228 --output json
  %(prog)s CVE-2021-44228 --output html --save report.html
  %(prog)s --batch cve_list.txt
        """
    )
    
    parser.add_argument(
        'cve_id',
        nargs='?',
        help='CVE ID to analyze (e.g., CVE-2021-44228)'
    )
    
    parser.add_argument(
        '--output', '-o',
        choices=['console', 'json', 'html'],
        default='console',
        help='Output format (default: console)'
    )
    
    parser.add_argument(
        '--save', '-s',
        metavar='FILENAME',
        help='Save output to file'
    )
    
    parser.add_argument(
        '--batch', '-b',
        metavar='FILE',
        help='Batch process multiple CVEs from file'
    )
    
    parser.add_argument(
        '--quiet', '-q',
        action='store_true',
        help='Suppress verbose output'
    )
    
    parser.add_argument(
        '--config', '-c',
        default='config.yaml',
        help='Configuration file path'
    )
    
    return parser.parse_args()


def analyze_cve(cve_id: str, config: Dict, args) -> bool:
    """Analyze a single CVE"""
    # Initialize components
    nvd_client = NVDClient(config)
    ai_analyzer = AIAnalyzer(config)
    report_generator = ReportGenerator(config)
    
    if not args.quiet:
        logger.info(f"Fetching data for {cve_id}...")
    
    # Fetch CVE data
    cve_data = nvd_client.fetch_cve(cve_id)
    
    if not cve_data:
        logger.error(f"Failed to fetch data for {cve_id}")
        return False
    
    # Extract information
    description = nvd_client.extract_descriptions(cve_data)
    metrics = nvd_client.extract_metrics(cve_data)
    references = nvd_client.extract_references(cve_data)
    
    # Add references to cve_data
    cve_data['references'] = references
    
    # Perform AI analysis
    analysis = ai_analyzer.analyze(cve_data, metrics, description)
    
    # Generate output based on format
    if args.output == 'console':
        report_generator.generate_console_report(cve_id, cve_data, metrics, analysis)
    
    elif args.output == 'json':
        json_report = report_generator.generate_json_report(cve_id, cve_data, metrics, analysis)
        
        if args.save:
            filepath = report_generator.save_json_report(json_report, args.save)
            if not args.quiet:
                logger.info(f"Report saved to: {filepath}")
        else:
            import json
            print(json.dumps(json_report, indent=2))
    
    elif args.output == 'html':
        html_report = report_generator.generate_html_report(cve_id, cve_data, metrics, analysis)
        
        if args.save:
            filepath = report_generator.save_html_report(html_report, args.save)
            if not args.quiet:
                logger.info(f"Report saved to: {filepath}")
        else:
            # Save to default file
            filepath = report_generator.save_html_report(html_report)
            if not args.quiet:
                logger.info(f"Report saved to: {filepath}")
    
    return True


def batch_analyze(file_path: str, config: Dict, args):
    """Analyze multiple CVEs from file"""
    try:
        with open(file_path, 'r') as f:
            cve_list = [line.strip() for line in f if line.strip()]
        
        if not cve_list:
            logger.error("No CVEs found in file")
            return
        
        logger.info(f"Processing {len(cve_list)} CVEs...")
        
        success_count = 0
        for cve_id in cve_list:
            logger.info(f"\n{'='*60}")
            if analyze_cve(cve_id, config, args):
                success_count += 1
        
        logger.info(f"\nCompleted: {success_count}/{len(cve_list)} CVEs analyzed successfully")
        
    except FileNotFoundError:
        logger.error(f"Batch file not found: {file_path}")
    except Exception as e:
        logger.error(f"Error processing batch file: {str(e)}")


def main():
    """Main entry point"""
    args = parse_arguments()
    
    # Load configuration
    config = load_config(args.config)
    
    # Display banner
    if not args.quiet:
        print("""
╔══════════════════════════════════════════════════════════════╗
║          VulnAI Assistant v1.0.0 - CVE Analysis              ║
║          Author: Abdul Muqeet Tabraiz                        ║
╚══════════════════════════════════════════════════════════════╝
        """)
    
    # Process CVEs
    if args.batch:
        batch_analyze(args.batch, config, args)
    elif args.cve_id:
        # Validate CVE ID format
        if not args.cve_id.upper().startswith('CVE-'):
            logger.warning("CVE ID should start with 'CVE-' prefix")
            logger.info("Attempting analysis anyway...")
        
        success = analyze_cve(args.cve_id, config, args)
        if not success:
            sys.exit(1)
    else:
        logger.error("Please provide a CVE ID or use --batch for batch processing")
        sys.exit(1)


if __name__ == '__main__':
    main()