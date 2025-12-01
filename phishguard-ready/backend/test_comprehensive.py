"""
PhishGuard Unified Testing Framework

This comprehensive testing suite consolidates all testing functionality:
- False positive/negative detection
- Model performance validation
- API endpoint testing
- Edge case handling
- Comprehensive accuracy testing

Replaces multiple scattered test files with a single, organized testing system.
"""

import sys
import os
import time
import requests
import json
import threading
import subprocess
from datetime import datetime
from typing import Dict, List, Tuple, Any
import logging

# Import the core system for direct testing
try:
    from phishguard_core import phishguard, predict_url, get_system_status
    CORE_AVAILABLE = True
    print("✅ PhishGuard Core imported for direct testing")
except ImportError:
    CORE_AVAILABLE = False
    print("⚠️ PhishGuard Core not available, will test API only")

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class PhishGuardTestSuite:
    """Comprehensive testing framework for PhishGuard system"""
    
    def __init__(self, api_base_url: str = "http://127.0.0.1:5000"):
        self.api_base_url = api_base_url
        self.test_results = {}
        self.start_time = None
        self.server_process = None
        
        # Comprehensive test datasets
        self.legitimate_urls = [
            # Major Tech Companies
            ("https://www.google.com", "Google"),
            ("https://github.com", "GitHub"),
            ("https://stackoverflow.com", "Stack Overflow"),
            ("https://www.microsoft.com", "Microsoft"),
            ("https://www.amazon.com", "Amazon"),
            ("https://www.apple.com", "Apple"),
            ("https://www.netflix.com", "Netflix"),
            ("https://www.spotify.com", "Spotify"),
            
            # Social Media
            ("https://www.facebook.com", "Facebook"),
            ("https://www.twitter.com", "Twitter"),
            ("https://www.linkedin.com", "LinkedIn"),
            ("https://www.youtube.com", "YouTube"),
            ("https://www.instagram.com", "Instagram"),
            ("https://www.reddit.com", "Reddit"),
            
            # Development Tools
            ("https://www.npmjs.com", "NPM"),
            ("https://pypi.org", "PyPI"),
            ("https://docker.com", "Docker"),
            ("https://gitlab.com", "GitLab"),
            ("https://bitbucket.org", "Bitbucket"),
            
            # Cloud Services
            ("https://aws.amazon.com", "AWS"),
            ("https://azure.microsoft.com", "Azure"),
            ("https://cloud.google.com", "Google Cloud"),
            ("https://cloudflare.com", "Cloudflare"),
            ("https://digitalocean.com", "DigitalOcean"),
            
            # Educational & Government
            ("https://www.wikipedia.org", "Wikipedia"),
            ("https://www.mozilla.org", "Mozilla"),
            ("https://www.harvard.edu", "Harvard University"),
            ("https://www.mit.edu", "MIT"),
            ("https://www.nih.gov", "NIH Government"),
            
            # E-commerce & Finance
            ("https://www.paypal.com", "PayPal"),
            ("https://www.stripe.com", "Stripe"),
            ("https://www.ebay.com", "eBay"),
            ("https://www.etsy.com", "Etsy"),
            
            # Development & Local Testing
            ("https://example.com", "Example.com"),
            ("https://example.org", "Example.org"),
            ("http://localhost:3000", "Localhost"),
            ("http://127.0.0.1:8080", "Local IP"),
            
            # Subdomains of legitimate sites
            ("https://mail.google.com", "Gmail"),
            ("https://docs.microsoft.com", "Microsoft Docs"),
            ("https://api.github.com", "GitHub API"),
            ("https://www.cdn.jsdelivr.net", "JSDelivr CDN"),
            
            # International & Various TLDs
            ("https://www.bbc.co.uk", "BBC UK"),
            ("https://www.gov.uk", "UK Government"),
            ("https://www.canada.ca", "Canada Government"),
            
            # User-specific domains
            ("http://110.172.151.102/LMS/index.html", "LMS Server"),
            ("http://110.172.151.102/login", "LMS Login"),
            ("http://110.172.151.102/course/view.php?id=123", "LMS Course"),
        ]
        
        self.phishing_urls = [
            # Obvious phishing patterns
            ("http://google-security-alert.tk/verify", "Fake Google Security"),
            ("https://paypal-verification.cf/login", "Fake PayPal Verification"),
            ("http://amazon-security-update.ml/account", "Fake Amazon Security"),
            ("https://microsoft-account-suspended.ga/verify", "Fake Microsoft Suspension"),
            ("http://apple-id-locked.top/unlock", "Fake Apple ID"),
            ("https://secure-login-facebook.click/auth", "Fake Facebook"),
            ("http://twitter-verify-account.download/check", "Fake Twitter"),
            ("https://netflix-payment-failed.zip/update", "Fake Netflix"),
            
            # Domain spoofing attempts
            ("http://goog1e.com/security", "Google Typosquatting"),
            ("https://micr0soft.com/verify", "Microsoft Typosquatting"),
            ("http://payp4l.com/login", "PayPal Typosquatting"),
            ("https://amaz0n.com/account", "Amazon Typosquatting"),
            
            # Suspicious TLD phishing
            ("http://bank-security.tk/login", "Fake Banking"),
            ("https://account-verify.ml/update", "Generic Account Phishing"),
            ("http://security-alert.ga/verify", "Security Alert Phishing"),
            ("https://login-required.cf/auth", "Login Phishing"),
            
            # URL shortener abuse (common in phishing)
            ("http://bit.ly/fake-bank-login", "Shortened Phishing URL"),
            ("http://tinyurl.com/phish-attempt", "Tiny URL Phishing"),
            
            # Long suspicious URLs
            ("http://totally-legitimate-bank.example.tk/very/long/path/to/login/page/that/looks/suspicious", "Long Phishing URL"),
            
            # Special character obfuscation
            ("http://goo%67le.com/login", "Obfuscated Google"),
            ("https://pay&#112;al.com/verify", "Obfuscated PayPal"),
        ]
        
        self.edge_cases = [
            # Empty and invalid URLs
            ("", "Empty URL"),
            ("   ", "Whitespace URL"),
            ("not-a-url", "Invalid URL"),
            ("javascript:alert('xss')", "JavaScript URL"),
            ("data:text/html,<script>alert('xss')</script>", "Data URL"),
            
            # Very long URLs
            ("http://example.com/" + "a" * 2000, "Extremely Long URL"),
            
            # Special characters
            ("http://example.com/path?param=value&other=value2", "Query Parameters"),
            ("http://user:pass@example.com/path", "URL with Credentials"),
            ("ftp://example.com/file.txt", "FTP Protocol"),
            
            # International domains
            ("http://例え.テスト", "Japanese Domain"),
            ("http://пример.испытание", "Cyrillic Domain"),
            
            # IP addresses
            ("http://192.168.1.1/admin", "Private IP"),
            ("http://8.8.8.8/", "Public IP"),
            ("http://[::1]/", "IPv6 Localhost"),
        ]
    
    def start_server_if_needed(self) -> bool:
        """Start the PhishGuard server if it's not running"""
        try:
            # Check if server is already running
            response = requests.get(f"{self.api_base_url}/health", timeout=2)
            if response.status_code == 200:
                logger.info("✅ Server already running")
                return True
        except requests.exceptions.ConnectionError:
            pass
        
        # Try to start the server
        logger.info("🚀 Starting PhishGuard server for testing...")
        try:
            # Use the enhanced server
            server_script = os.path.join(os.path.dirname(__file__), "app_enhanced.py")
            if not os.path.exists(server_script):
                server_script = os.path.join(os.path.dirname(__file__), "app.py")
            
            self.server_process = subprocess.Popen(
                [sys.executable, server_script],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                cwd=os.path.dirname(__file__)
            )
            
            # Wait for server to start
            for attempt in range(30):  # 30 seconds timeout
                try:
                    response = requests.get(f"{self.api_base_url}/health", timeout=1)
                    if response.status_code == 200:
                        logger.info("✅ Server started successfully")
                        return True
                except requests.exceptions.ConnectionError:
                    time.sleep(1)
            
            logger.error("❌ Server failed to start within 30 seconds")
            return False
            
        except Exception as e:
            logger.error(f"❌ Failed to start server: {str(e)}")
            return False
    
    def stop_server(self):
        """Stop the test server if we started it"""
        if self.server_process:
            logger.info("🛑 Stopping test server...")
            self.server_process.terminate()
            self.server_process.wait(timeout=10)
            self.server_process = None
    
    def test_api_endpoint(self, endpoint: str, method: str = "GET", data: dict = None) -> dict:
        """Test a specific API endpoint"""
        try:
            url = f"{self.api_base_url}{endpoint}"
            
            if method == "GET":
                response = requests.get(url, timeout=10)
            elif method == "POST":
                response = requests.post(url, json=data, timeout=10)
            else:
                return {"error": f"Unsupported method: {method}"}
            
            return {
                "status_code": response.status_code,
                "success": 200 <= response.status_code < 300,
                "response": response.json() if response.headers.get('content-type', '').startswith('application/json') else response.text,
                "response_time": response.elapsed.total_seconds()
            }
            
        except Exception as e:
            return {"error": str(e), "success": False}
    
    def test_prediction_accuracy(self, test_name: str, test_urls: List[Tuple[str, str]], expected_result: str) -> Dict[str, Any]:
        """Test prediction accuracy for a set of URLs"""
        logger.info(f"🧪 Testing {test_name}...")
        
        results = {
            "test_name": test_name,
            "total_urls": len(test_urls),
            "correct_predictions": 0,
            "incorrect_predictions": 0,
            "errors": 0,
            "accuracy": 0.0,
            "details": [],
            "response_times": []
        }
        
        for url, description in test_urls:
            try:
                start_time = time.time()
                
                # Test via API
                api_result = self.test_api_endpoint("/predict", "POST", {"url": url})
                response_time = time.time() - start_time
                results["response_times"].append(response_time)
                
                if api_result.get("success") and "response" in api_result:
                    response = api_result["response"]
                    prediction = response.get("result", "unknown").lower()
                    
                    is_correct = prediction == expected_result
                    if is_correct:
                        results["correct_predictions"] += 1
                        status = "✅ CORRECT"
                    else:
                        results["incorrect_predictions"] += 1
                        status = "❌ INCORRECT"
                    
                    results["details"].append({
                        "url": url,
                        "description": description,
                        "predicted": prediction,
                        "expected": expected_result,
                        "correct": is_correct,
                        "confidence": response.get("confidence", 0),
                        "method": response.get("method", "unknown"),
                        "reason": response.get("reason", ""),
                        "response_time": response_time
                    })
                    
                    logger.info(f"{status} {description:<30} | Predicted: {prediction:<8} | Expected: {expected_result}")
                
                else:
                    results["errors"] += 1
                    results["details"].append({
                        "url": url,
                        "description": description,
                        "error": api_result.get("error", "API call failed"),
                        "response_time": response_time
                    })
                    logger.error(f"❌ ERROR {description:<30} | {api_result.get('error', 'Unknown error')}")
                
            except Exception as e:
                results["errors"] += 1
                results["details"].append({
                    "url": url,
                    "description": description,
                    "error": str(e),
                    "response_time": 0
                })
                logger.error(f"❌ EXCEPTION {description:<30} | {str(e)}")
        
        # Calculate accuracy
        total_valid = results["correct_predictions"] + results["incorrect_predictions"]
        results["accuracy"] = (results["correct_predictions"] / total_valid * 100) if total_valid > 0 else 0
        results["error_rate"] = (results["errors"] / len(test_urls) * 100) if test_urls else 0
        results["avg_response_time"] = sum(results["response_times"]) / len(results["response_times"]) if results["response_times"] else 0
        
        return results
    
    def test_core_system_direct(self) -> Dict[str, Any]:
        """Test the core system directly (if available)"""
        if not CORE_AVAILABLE:
            return {"error": "Core system not available for direct testing"}
        
        logger.info("🔧 Testing core system directly...")
        
        test_results = {
            "core_system_available": True,
            "model_loaded": phishguard.model is not None,
            "data_loaded": phishguard.data is not None,
            "prediction_tests": []
        }
        
        # Test a few predictions directly
        test_cases = [
            ("https://www.google.com", "safe"),
            ("http://google-security-alert.tk/verify", "phishing"),
            ("http://110.172.151.102/LMS/index.html", "safe")
        ]
        
        for url, expected in test_cases:
            try:
                result = predict_url(url)
                is_correct = result.get("prediction") == expected
                
                test_results["prediction_tests"].append({
                    "url": url,
                    "expected": expected,
                    "predicted": result.get("prediction"),
                    "correct": is_correct,
                    "confidence": result.get("confidence", 0),
                    "method": result.get("method")
                })
                
                logger.info(f"{'✅' if is_correct else '❌'} Direct test: {url} -> {result.get('prediction')} (expected: {expected})")
                
            except Exception as e:
                test_results["prediction_tests"].append({
                    "url": url,
                    "error": str(e)
                })
                logger.error(f"❌ Direct test error for {url}: {str(e)}")
        
        return test_results
    
    def test_api_endpoints(self) -> Dict[str, Any]:
        """Test all API endpoints"""
        logger.info("🌐 Testing API endpoints...")
        
        endpoint_tests = {
            "health": self.test_api_endpoint("/health"),
            "status": self.test_api_endpoint("/status"),
            "metrics": self.test_api_endpoint("/metrics"),
            "predict_get": self.test_api_endpoint("/predict?url=https://www.google.com"),
            "predict_post": self.test_api_endpoint("/predict", "POST", {"url": "https://www.google.com"}),
        }
        
        # Test invalid endpoints
        endpoint_tests["invalid_endpoint"] = self.test_api_endpoint("/nonexistent")
        
        # Test invalid predict requests
        endpoint_tests["predict_no_url"] = self.test_api_endpoint("/predict", "POST", {})
        endpoint_tests["predict_empty_url"] = self.test_api_endpoint("/predict", "POST", {"url": ""})
        
        return endpoint_tests
    
    def test_edge_cases(self) -> Dict[str, Any]:
        """Test edge cases and error handling"""
        logger.info("🎯 Testing edge cases...")
        
        edge_case_results = []
        
        for url, description in self.edge_cases:
            try:
                result = self.test_api_endpoint("/predict", "POST", {"url": url})
                
                # For edge cases, we mainly care that the system handles them gracefully
                handled_gracefully = (
                    result.get("success") or  # Successful prediction
                    result.get("status_code") == 400  # Expected bad request
                )
                
                edge_case_results.append({
                    "url": url,
                    "description": description,
                    "handled_gracefully": handled_gracefully,
                    "status_code": result.get("status_code"),
                    "response": result.get("response"),
                    "error": result.get("error")
                })
                
                status = "✅ HANDLED" if handled_gracefully else "❌ NOT HANDLED"
                logger.info(f"{status} {description:<30}")
                
            except Exception as e:
                edge_case_results.append({
                    "url": url,
                    "description": description,
                    "handled_gracefully": False,
                    "error": str(e)
                })
                logger.error(f"❌ EXCEPTION {description:<30} | {str(e)}")
        
        gracefully_handled = sum(1 for r in edge_case_results if r.get("handled_gracefully", False))
        
        return {
            "total_edge_cases": len(edge_case_results),
            "gracefully_handled": gracefully_handled,
            "graceful_handling_rate": (gracefully_handled / len(edge_case_results) * 100) if edge_case_results else 0,
            "details": edge_case_results
        }
    
    def run_comprehensive_test(self) -> Dict[str, Any]:
        """Run the complete test suite"""
        self.start_time = datetime.now()
        logger.info("🚀 Starting PhishGuard Comprehensive Test Suite")
        logger.info("=" * 80)
        
        # Start server if needed
        server_started = self.start_server_if_needed()
        
        if not server_started:
            return {"error": "Failed to start server for testing"}
        
        try:
            # Run all test categories
            self.test_results = {
                "test_suite": "PhishGuard Comprehensive Testing",
                "start_time": self.start_time.isoformat(),
                "server_started_for_test": server_started,
                
                # Core system tests
                "core_system": self.test_core_system_direct(),
                
                # API endpoint tests
                "api_endpoints": self.test_api_endpoints(),
                
                # Accuracy tests
                "legitimate_sites": self.test_prediction_accuracy("Legitimate Sites", self.legitimate_urls, "safe"),
                "phishing_sites": self.test_prediction_accuracy("Phishing Sites", self.phishing_urls, "phishing"),
                
                # Edge case tests
                "edge_cases": self.test_edge_cases(),
            }
            
            # Calculate overall statistics
            self.test_results["overall_statistics"] = self.calculate_overall_stats()
            self.test_results["end_time"] = datetime.now().isoformat()
            self.test_results["total_duration"] = (datetime.now() - self.start_time).total_seconds()
            
            return self.test_results
            
        finally:
            # Clean up
            self.stop_server()
    
    def calculate_overall_stats(self) -> Dict[str, Any]:
        """Calculate overall test statistics"""
        stats = {
            "total_legitimate_tested": self.test_results["legitimate_sites"]["total_urls"],
            "total_phishing_tested": self.test_results["phishing_sites"]["total_urls"],
            "legitimate_accuracy": self.test_results["legitimate_sites"]["accuracy"],
            "phishing_accuracy": self.test_results["phishing_sites"]["accuracy"],
            "false_positive_rate": 0.0,  # Legitimate flagged as phishing
            "false_negative_rate": 0.0,  # Phishing flagged as safe
            "overall_accuracy": 0.0,
            "edge_case_handling": self.test_results["edge_cases"]["graceful_handling_rate"]
        }
        
        # Calculate false positive rate (legitimate sites flagged as phishing)
        legitimate_incorrect = self.test_results["legitimate_sites"]["incorrect_predictions"]
        legitimate_total = self.test_results["legitimate_sites"]["total_urls"]
        stats["false_positive_rate"] = (legitimate_incorrect / legitimate_total * 100) if legitimate_total > 0 else 0
        
        # Calculate false negative rate (phishing sites flagged as safe)
        phishing_incorrect = self.test_results["phishing_sites"]["incorrect_predictions"]
        phishing_total = self.test_results["phishing_sites"]["total_urls"]
        stats["false_negative_rate"] = (phishing_incorrect / phishing_total * 100) if phishing_total > 0 else 0
        
        # Calculate overall accuracy
        total_correct = (self.test_results["legitimate_sites"]["correct_predictions"] + 
                        self.test_results["phishing_sites"]["correct_predictions"])
        total_tested = legitimate_total + phishing_total
        stats["overall_accuracy"] = (total_correct / total_tested * 100) if total_tested > 0 else 0
        
        return stats
    
    def print_test_report(self):
        """Print a comprehensive test report"""
        if not self.test_results:
            print("❌ No test results available")
            return
        
        print("\n" + "="*80)
        print("📊 PHISHGUARD COMPREHENSIVE TEST REPORT")
        print("="*80)
        
        # Overall statistics
        stats = self.test_results.get("overall_statistics", {})
        print(f"\n🎯 OVERALL PERFORMANCE:")
        print(f"   Overall Accuracy:           {stats.get('overall_accuracy', 0):.1f}%")
        print(f"   Legitimate Sites Accuracy:  {stats.get('legitimate_accuracy', 0):.1f}%")
        print(f"   Phishing Sites Accuracy:    {stats.get('phishing_accuracy', 0):.1f}%")
        print(f"   False Positive Rate:        {stats.get('false_positive_rate', 0):.1f}%")
        print(f"   False Negative Rate:        {stats.get('false_negative_rate', 0):.1f}%")
        print(f"   Edge Case Handling:         {stats.get('edge_case_handling', 0):.1f}%")
        
        # Detailed results
        print(f"\n📈 DETAILED RESULTS:")
        
        # Legitimate sites
        legit = self.test_results.get("legitimate_sites", {})
        print(f"   Legitimate Sites: {legit.get('correct_predictions', 0)}/{legit.get('total_urls', 0)} correct")
        print(f"   Average Response Time: {legit.get('avg_response_time', 0):.3f}s")
        
        # Phishing sites  
        phish = self.test_results.get("phishing_sites", {})
        print(f"   Phishing Sites: {phish.get('correct_predictions', 0)}/{phish.get('total_urls', 0)} correct")
        print(f"   Average Response Time: {phish.get('avg_response_time', 0):.3f}s")
        
        # API endpoints
        api = self.test_results.get("api_endpoints", {})
        api_success = sum(1 for result in api.values() if isinstance(result, dict) and result.get("success", False))
        print(f"   API Endpoints: {api_success}/{len(api)} working")
        
        # Performance evaluation
        print(f"\n🏆 PERFORMANCE EVALUATION:")
        overall_acc = stats.get('overall_accuracy', 0)
        false_neg_rate = stats.get('false_negative_rate', 0)
        false_pos_rate = stats.get('false_positive_rate', 0)
        
        if overall_acc >= 95 and false_neg_rate <= 2 and false_pos_rate <= 5:
            print("🎉 EXCELLENT: Outstanding performance!")
        elif overall_acc >= 90 and false_neg_rate <= 5 and false_pos_rate <= 10:
            print("🛡️  GOOD: Solid performance with room for improvement")
        elif overall_acc >= 80:
            print("👍 ACCEPTABLE: Decent performance but needs optimization")
        else:
            print("⚠️  NEEDS IMPROVEMENT: Significant issues detected")
        
        # Recommendations
        print(f"\n💡 RECOMMENDATIONS:")
        if false_neg_rate > 5:
            print("   - High false negative rate: Consider stricter phishing detection")
        if false_pos_rate > 10:
            print("   - High false positive rate: Expand legitimate domain whitelist")
        if stats.get('edge_case_handling', 0) < 80:
            print("   - Improve edge case handling for better robustness")
        
        print(f"\n⏱️  Test Duration: {self.test_results.get('total_duration', 0):.1f} seconds")
        print("="*80)
    
    def save_results(self, filename: str = None):
        """Save test results to JSON file"""
        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"phishguard_test_results_{timestamp}.json"
        
        try:
            with open(filename, 'w') as f:
                json.dump(self.test_results, f, indent=2, default=str)
            print(f"📄 Test results saved to: {filename}")
        except Exception as e:
            print(f"❌ Failed to save results: {str(e)}")

def main():
    """Main testing function"""
    print("🧪 PhishGuard Unified Testing Framework")
    print("This comprehensive test will validate the entire PhishGuard system")
    print("")
    
    # Initialize test suite
    test_suite = PhishGuardTestSuite()
    
    try:
        # Run comprehensive tests
        results = test_suite.run_comprehensive_test()
        
        if "error" in results:
            print(f"❌ Testing failed: {results['error']}")
            return
        
        # Print report
        test_suite.print_test_report()
        
        # Save results
        test_suite.save_results()
        
        print("\n✅ Comprehensive testing completed successfully!")
        
    except KeyboardInterrupt:
        print("\n🛑 Testing interrupted by user")
        test_suite.stop_server()
    except Exception as e:
        print(f"❌ Testing failed with error: {str(e)}")
        test_suite.stop_server()

if __name__ == "__main__":
    main()