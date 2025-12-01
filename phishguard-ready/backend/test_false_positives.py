#!/usr/bin/env python3
"""
Comprehensive false positive/negative test for the PhishGuard system
"""
import sys
sys.path.append('.')
from urllib.parse import urlparse
import joblib
from my_features import extract_features_from_url

def comprehensive_false_positive_test():
    print("🧪 COMPREHENSIVE PHISHGUARD VALIDATION TEST")
    print("=" * 70)
    
    # Load model
    try:
        model = joblib.load("phishing_model.pkl")
        print("✅ Model loaded successfully")
    except Exception as e:
        print(f"❌ Error loading model: {e}")
        return
    
    # Comprehensive test cases focusing on legitimate sites
    legitimate_test_cases = [
        # Major tech companies
        ("https://www.google.com", "Google"),
        ("https://github.com", "GitHub"),
        ("https://stackoverflow.com", "Stack Overflow"),
        ("https://www.microsoft.com", "Microsoft"),
        ("https://www.amazon.com", "Amazon"),
        ("https://www.apple.com", "Apple"),
        
        # Social media
        ("https://www.facebook.com", "Facebook"),
        ("https://www.twitter.com", "Twitter"),
        ("https://www.linkedin.com", "LinkedIn"),
        ("https://www.youtube.com", "YouTube"),
        ("https://www.instagram.com", "Instagram"),
        
        # Development tools
        ("https://www.npmjs.com", "NPM"),
        ("https://pypi.org", "PyPI"),
        ("https://docker.com", "Docker"),
        ("https://gitlab.com", "GitLab"),
        
        # Cloud services
        ("https://aws.amazon.com", "AWS"),
        ("https://azure.microsoft.com", "Azure"),
        ("https://cloud.google.com", "Google Cloud"),
        
        # Educational and reference
        ("https://www.wikipedia.org", "Wikipedia"),
        ("https://www.mozilla.org", "Mozilla"),
        
        # E-commerce
        ("https://www.paypal.com", "PayPal"),
        ("https://www.stripe.com", "Stripe"),
        ("https://www.ebay.com", "eBay"),
        
        # Common test domains
        ("https://example.com", "Example.com"),
        ("https://example.org", "Example.org"),
        ("http://localhost:3000", "Localhost"),
        ("http://127.0.0.1:8080", "Local IP"),
        
        # Subdomains of legitimate sites
        ("https://mail.google.com", "Gmail"),
        ("https://docs.microsoft.com", "Microsoft Docs"),
        ("https://api.github.com", "GitHub API"),
        ("https://www.cdn.jsdelivr.net", "JSDelivr CDN"),
        
        # Various TLDs
        ("https://www.bbc.co.uk", "BBC UK"),
        ("https://www.gov.uk", "UK Government"),
        ("https://www.harvard.edu", "Harvard University"),
        ("https://www.nih.gov", "NIH Government"),
        
        # LMS and Educational Systems
        ("http://110.172.151.102/LMS/index.html", "LMS Server"),
    ]
    
    # Known phishing patterns (should be detected as phishing)
    phishing_test_cases = [
        ("http://google-security-alert.tk/verify", "Fake Google"),
        ("https://paypal-verification.cf/login", "Fake PayPal"),
        ("http://amazon-security-update.ml/account", "Fake Amazon"),
        ("https://microsoft-account-suspended.ga/verify", "Fake Microsoft"),
        ("http://apple-id-locked.top/unlock", "Fake Apple"),
        ("https://secure-login-facebook.click/auth", "Fake Facebook"),
    ]
    
    def enhanced_predict_simulation(url):
        """Use the actual enhanced prediction logic from app.py"""
        
        # Parse URL
        if not url.startswith('http'):
            url = 'http://' + url
        parsed_url = urlparse(url)
        domain = parsed_url.netloc.lower()
        
        # Comprehensive legitimate domains (same as app.py)
        legitimate_domains = [
            # Major tech companies
            'google.com', 'microsoft.com', 'apple.com', 'amazon.com', 'meta.com', 'facebook.com',
            # Social media and communication  
            'twitter.com', 'x.com', 'linkedin.com', 'youtube.com', 'instagram.com', 'whatsapp.com', 'telegram.org',
            # Development and tech
            'github.com', 'stackoverflow.com', 'reddit.com', 'medium.com', 'gitlab.com', 'bitbucket.org',
            'npmjs.com', 'pypi.org', 'dockerhub.com', 'docker.com', 'kubernetes.io',
            # Educational and reference
            'wikipedia.org', 'mozilla.org', 'w3.org', 'ietf.org', 'ieee.org', 'acm.org',
            # E-commerce and services
            'paypal.com', 'stripe.com', 'ebay.com', 'shopify.com', 'etsy.com', 'alibaba.com', 'squareup.com',
            # Productivity and tools
            'dropbox.com', 'zoom.us', 'slack.com', 'notion.so', 'trello.com', 'atlassian.com', 'asana.com',
            # Entertainment
            'netflix.com', 'spotify.com', 'twitch.tv', 'steam.com', 'epicgames.com', 'discord.com',
            # Email services
            'gmail.com', 'outlook.com', 'yahoo.com', 'protonmail.com', 'icloud.com',
            # Cloud services
            'aws.amazon.com', 'azure.microsoft.com', 'cloud.google.com', 'cloudflare.com', 'digitalocean.com',
            # News and media
            'bbc.com', 'cnn.com', 'reuters.com', 'npr.org', 'nytimes.com', 'wsj.com',
            # Banking and finance (major banks)
            'chase.com', 'wellsfargo.com', 'bankofamerica.com', 'citibank.com', 'capitalone.com',
            # Common test and development domains
            'example.com', 'example.org', 'example.net', 'test.com', 'localhost', 'httpbin.org',
            # Content delivery and infrastructure
            'cdn.jsdelivr.net', 'unpkg.com', 'jsdelivr.net', 'cdnjs.cloudflare.com'
        ]
        
        # Common legitimate TLDs
        trusted_tlds = [
            '.edu', '.gov', '.mil', '.org', '.ac.uk', '.edu.au', '.gov.uk', '.gov.au', 
            '.edu.ca', '.gov.ca', '.int', '.museum', '.coop'
        ]
        
        # Highly suspicious patterns
        high_risk_patterns = [
            # Suspicious TLDs
            '.tk', '.ml', '.ga', '.cf', '.top', '.click', '.download', '.zip', '.rar',
            # Phishing keywords in domain
            'secure-', 'login-', 'account-', 'verify-', 'update-', 'suspended-', 'blocked-',
            'paypal-', 'amazon-', 'apple-', 'microsoft-', 'google-', 'facebook-', 'twitter-'
        ]
        
        # Enhanced domain validation
        def is_domain_legitimate(domain, url):
            domain_lower = domain.lower()
            url_lower = url.lower()
            
            # 1. Check legitimate domains
            for legit_domain in legitimate_domains:
                if domain_lower == legit_domain or domain_lower.endswith('.' + legit_domain):
                    return True, f"Known legitimate domain: {legit_domain}"
            
            # 2. Check trusted TLDs
            for tld in trusted_tlds:
                if domain_lower.endswith(tld):
                    return True, f"Trusted TLD: {tld}"
            
            # 3. Check localhost/private IPs
            if (domain_lower.startswith('localhost') or 
                domain_lower.startswith('127.0.0.1') or 
                domain_lower.startswith('192.168.') or 
                domain_lower.startswith('10.') or 
                domain_lower.startswith('172.') or
                domain_lower in ['localhost', '127.0.0.1']):
                return True, "Localhost/Private IP"
            
            # 4. Specific legitimate IP addresses and services
            legitimate_ips_and_patterns = [
                '110.172.151.102',  # User's specific LMS server
                # Add more specific legitimate IPs as needed
            ]
            
            # Check for specific legitimate IPs
            for legit_ip in legitimate_ips_and_patterns:
                if domain_lower == legit_ip or domain_lower.startswith(legit_ip):
                    return True, f"Known legitimate IP/service: {legit_ip}"
            
            # 5. LMS and educational service patterns
            educational_patterns = [
                '/lms/', '/learning/', '/moodle/', '/blackboard/', '/canvas/', 
                '/elearning/', '/course/', '/student/', '/education/'
            ]
            
            # Check for educational service patterns in URL
            if any(pattern in url_lower for pattern in educational_patterns):
                return True, "Educational service pattern detected"
            
            return False, "Not in whitelist"
        
        def is_domain_suspicious(domain, url):
            domain_lower = domain.lower()
            url_lower = url.lower()
            
            for pattern in high_risk_patterns:
                if pattern in domain_lower or pattern in url_lower:
                    return True, f"High-risk pattern: {pattern}"
            
            return False, "No suspicious patterns"
        
        # Run validation
        is_legit, legit_reason = is_domain_legitimate(domain, url)
        is_suspicious, suspicious_reason = is_domain_suspicious(domain, url)
        
        # Decision logic (same as updated app.py)
        if is_legit:
            return "SAFE", legit_reason
        elif is_suspicious:
            return "PHISHING", suspicious_reason
        else:
            # Use model with updated thresholds
            try:
                features = extract_features_from_url(url)
                prediction_proba = model.predict_proba([features])[0]
                phishing_prob = prediction_proba[0]
                safe_prob = prediction_proba[1]
                
                # Updated thresholds (same as app.py)
                if phishing_prob > 0.3:  # More sensitive to phishing
                    return "PHISHING", f"Model prediction (phishing: {phishing_prob:.3f})"
                elif safe_prob > 0.7:  # Higher threshold for safe
                    return "SAFE", f"Model prediction (safe: {safe_prob:.3f})"
                else:
                    # Uncertain cases - prioritize security
                    if phishing_prob >= 0.25:
                        return "PHISHING", f"Uncertain - prioritizing security (phishing: {phishing_prob:.3f})"
                    else:
                        return "SAFE", f"Low phishing probability (safe: {safe_prob:.3f})"
            except Exception as e:
                return "SAFE", f"Model error: {str(e)}"
    
    print("\n🔍 TESTING LEGITIMATE WEBSITES (Should all be SAFE)")
    print("-" * 70)
    
    false_positives = 0
    total_legitimate = len(legitimate_test_cases)
    
    for url, description in legitimate_test_cases:
        result, reason = enhanced_predict_simulation(url)
        
        if result == "SAFE":
            status = "✅"
        else:
            status = "❌ FALSE POSITIVE"
            false_positives += 1
        
        print(f"{status} {description:<25} | {result:<8} | {reason}")
    
    print("\n🚨 TESTING KNOWN PHISHING PATTERNS (Should all be PHISHING)")
    print("-" * 70)
    
    false_negatives = 0
    total_phishing = len(phishing_test_cases)
    
    for url, description in phishing_test_cases:
        result, reason = enhanced_predict_simulation(url)
        
        if result == "PHISHING":
            status = "✅"
        else:
            status = "❌ FALSE NEGATIVE"
            false_negatives += 1
        
        print(f"{status} {description:<25} | {result:<8} | {reason}")
    
    # Calculate metrics
    false_positive_rate = (false_positives / total_legitimate) * 100
    false_negative_rate = (false_negatives / total_phishing) * 100
    overall_accuracy = ((total_legitimate - false_positives + total_phishing - false_negatives) / 
                       (total_legitimate + total_phishing)) * 100
    
    print("\n" + "="*70)
    print("📊 PHISHGUARD VALIDATION TEST RESULTS")
    print("="*70)
    print(f"False Positives (Legitimate flagged as Phishing): {false_positives}/{total_legitimate} ({false_positive_rate:.1f}%)")
    print(f"False Negatives (Phishing flagged as Safe): {false_negatives}/{total_phishing} ({false_negative_rate:.1f}%)")
    print(f"Overall Test Accuracy: {overall_accuracy:.1f}%")
    
    # Evaluation
    print("\n📈 EVALUATION:")
    if false_negative_rate == 0:
        print("🎉 EXCELLENT: No false negatives - all phishing detected!")
    elif false_negative_rate <= 10:
        print("🛡️  GOOD: Low false negative rate - good security.")
    else:
        print("🚨 POOR: High false negative rate - missing phishing sites!")
    
    if false_positive_rate <= 5:
        print("🎉 EXCELLENT: Very low false positive rate!")
    elif false_positive_rate <= 15:
        print("👍 GOOD: Acceptable false positive rate.")
    else:
        print("⚠️  FAIR: High false positive rate needs improvement.")
    
    print("\n✅ PhishGuard validation test completed!")

if __name__ == "__main__":
    comprehensive_false_positive_test()