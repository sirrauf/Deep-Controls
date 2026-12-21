import os
import json
import logging
from datetime import datetime

# Configuration and Logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[logging.FileHandler("forensic_scan.log"), logging.StreamHandler()]
)
logger = logging.getLogger("MobileForensicScanner")

class MobileForensicScanner:
    def __init__(self, signatures_file='signatures.json'):
        self.signatures = self._load_signatures(signatures_file)
        self.scan_results = {
            "timestamp": datetime.now().isoformat(),
            "hidden_files": [],
            "spyware_detected": [],
            "suspicious_paths": [],
            "total_files_scanned": 0
        }

    def _load_signatures(self, file_path):
        try:
            with open(file_path, 'r') as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"Failed to load signatures: {e}")
            return {"spyware_signatures": {}, "suspicious_paths": [], "hidden_patterns": []}

    def is_hidden(self, filename):
        # Unix-style hidden files start with '.'
        return filename.startswith('.')

    def check_spyware(self, path, filename):
        # Check against known spyware signatures
        found_spyware = []
        for spyware_name, patterns in self.signatures.get("spyware_signatures", {}).items():
            for pattern in patterns:
                if pattern in path or pattern in filename:
                    found_spyware.append(spyware_name)
        return found_spyware

    def scan_directory(self, root_path):
        logger.info(f"Starting forensic scan of: {root_path}")
        
        for root, dirs, files in os.walk(root_path):
            # Log suspicious root paths
            if any(susp_path in root for susp_path in self.signatures.get("suspicious_paths", [])):
                self.scan_results["suspicious_paths"].append(root)

            for name in files + dirs:
                self.scan_results["total_files_scanned"] += 1
                full_path = os.path.join(root, name)
                
                # 1. Hidden File Scanning
                if self.is_hidden(name):
                    self.scan_results["hidden_files"].append(full_path)
                
                # 2. Spyware Scanning (Pattern Matching)
                spyware_found = self.check_spyware(full_path, name)
                if spyware_found:
                    self.scan_results["spyware_detected"].append({
                        "path": full_path,
                        "threats": spyware_found
                    })

    def generate_report(self, output_file="forensic_report.json"):
        try:
            with open(output_file, 'w') as f:
                json.dump(self.scan_results, f, indent=4)
            logger.info(f"Scan complete. Report saved to {output_file}")
        except Exception as e:
            logger.error(f"Failed to save report: {e}")

if __name__ == "__main__":
    # In a real mobile scenario, target paths would be /data or /system
    # Here we use current directory for demonstration if not specified
    target_dir = "." 
    
    scanner = MobileForensicScanner()
    scanner.scan_directory(target_dir)
    scanner.generate_report()
    
    print("\n--- Forensic Scan Summary ---")
    print(f"Total files scanned: {scanner.scan_results['total_files_scanned']}")
    print(f"Hidden files found: {len(scanner.scan_results['hidden_files'])}")
    print(f"Spyware indicators found: {len(scanner.scan_results['spyware_detected'])}")
    print("Detailed report saved to forensic_report.json")
