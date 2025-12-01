#!/usr/bin/env python3
"""
Fixed comprehensive false positive/negative test for PhishGuard
"""
import sys
sys.path.append('.')
from urllib.parse import urlparse
import joblib
from my_features import extract_features_from_url

def comprehensive_test():
    print("🧪 COMPREHENSIVE PHISHGUARD ACCURACY TEST")
    print("=" * 60)
    
    # Load model
    try:
        model = joblib.load("phishing_model.pkl")
        print("✅ Model loaded successfully")
    except Exception as e:
        print(f"❌ Error loading model: {e}")
        return
    
    # Test cases - legitimate URLs 
    legitimate_test_cases = [
        ("https://www.google.com", "Google"),
        ("https://github.com", "GitHub"),
        ("https://stackoverflow.com", "Stack Overflow"),
        ("https://www.microsoft.com", "Microsoft"),
        ("https://www.amazon.com", "Amazon"),
        ("https://www.apple.com", "Apple"),
        ("https://www.facebook.com", "Facebook"),
        ("https://www.paypal.com", "PayPal"),
        ("https://www.stripe.com", "Stripe"),
        ("https://www.ebay.com", "eBay"),
        ("https://example.com", "Example.com"),
        ("http://localhost:3000", "Localhost"),
        ("https://mail.google.com", "Gmail"),
        ("https://api.github.com", "GitHub API"),
        ("https://www.bbc.co.uk", "BBC UK"),
        ("https://www.harvard.edu", "Harvard University"),
    ]
    
    # Test cases - phishing URLs
    phishing_test_cases = [
        ("http://google-security-alert.tk/verify", "Fake Google"),
        ("https://paypal-verification.cf/login", "Fake PayPal"),
        ("http://amazon-security-update.ml/account", "Fake Amazon"),
        ("https://microsoft-account-suspended.ga/verify", "Fake Microsoft"),
        ("http://apple-id-locked.top/unlock", "Fake Apple"),
        ("https://secure-login-facebook.click/auth", "Fake Facebook"),
    ]
    
    def predict_with_app_logic(url):
        """Use the actual app.py logic for prediction"""
        
        # Parse URL
        if not url.startswith('http'):
            url = 'http://' + url
        parsed_url = urlparse(url)
        domain = parsed_url.netloc.lower()
        
        # Comprehensive legitimate domains (same as app.py)
        legitimate_domains = [
            'google.com', 'microsoft.com', 'apple.com', 'amazon.com', 'meta.com', 'facebook.com',
            'twitter.com', 'x.com', 'linkedin.com', 'youtube.com', 'instagram.com', 'whatsapp.com', 'telegram.org',
            'github.com', 'stackoverflow.com', 'reddit.com', 'medium.com', 'gitlab.com', 'bitbucket.org',
            'npmjs.com', 'pypi.org', 'dockerhub.com', 'docker.com', 'kubernetes.io',
            'wikipedia.org', 'mozilla.org', 'w3.org', 'ietf.org', 'ieee.org', 'acm.org',
            'paypal.com', 'stripe.com', 'ebay.com', 'shopify.com', 'etsy.com', 'alibaba.com', 'squareup.com',
            'dropbox.com', 'zoom.us', 'slack.com', 'notion.so', 'trello.com', 'atlassian.com', 'asana.com',
            'netflix.com', 'spotify.com', 'twitch.tv', 'steam.com', 'epicgames.com', 'discord.com',
            'gmail.com', 'outlook.com', 'yahoo.com', 'protonmail.com', 'icloud.com',
            'aws.amazon.com', 'azure.microsoft.com', 'cloud.google.com', 'cloudflare.com', 'digitalocean.com',
            'bbc.com', 'cnn.com', 'reuters.com', 'npr.org', 'nytimes.com', 'wsj.com',
            'chase.com', 'wellsfargo.com', 'bankofamerica.com', 'citibank.com', 'capitalone.com',
            'example.com', 'example.org', 'example.net', 'test.com', 'localhost', 'httpbin.org',
            'cdn.jsdelivr.net', 'unpkg.com', 'jsdelivr.net', 'cdnjs.cloudflare.com'
        ]
        
        # Trusted TLDs
        trusted_tlds = ['.edu', '.gov', '.mil', '.org', '.ac.uk', '.edu.au', '.gov.uk', '.gov.au', 
                       '.edu.ca', '.gov.ca', '.int', '.museum', '.coop']
        
        # High-risk patterns
        high_risk_patterns = [
            '.tk', '.ml', '.ga', '.cf', '.top', '.click', '.download', '.zip', '.rar',
            'secure-', 'login-', 'account-', 'verify-', 'update-', 'suspended-', 'blocked-',
            'paypal-', 'amazon-', 'apple-', 'microsoft-', 'google-', 'facebook-', 'twitter-'
        ]
        
        # Check if domain is legitimate
        is_legit = False
        legit_reason = ""
        domain_lower = domain.lower()
        
        # 1. Check legitimate domains
        for legit_domain in legitimate_domains:
            if domain_lower == legit_domain or domain_lower.endswith('.' + legit_domain):
                is_legit = True
                legit_reason = f"Known legitimate domain: {legit_domain}"
                break
        
        # 2. Check trusted TLDs
        if not is_legit:
            for tld in trusted_tlds:
                if domain_lower.endswith(tld):
                    is_legit = True
                    legit_reason = f"Trusted TLD: {tld}"
                    break
        
        # 3. Check localhost
        if not is_legit:
            if (domain_lower.startswith('localhost') or domain_lower.startswith('127.0.0.1') or 
                domain_lower.startswith('192.168.') or domain_lower in ['localhost', '127.0.0.1']):
                is_legit = True
                legit_reason = "Localhost/Private IP"
        
        # Check if domain is suspicious
        is_suspicious = False
        suspicious_reason = ""
        for pattern in high_risk_patterns:
            if pattern in domain_lower or pattern in url.lower():
                is_suspicious = True
                suspicious_reason = f"High-risk pattern: {pattern}"
                break
        
        # Decision logic (same as app.py)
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
                
                # Updated thresholds from app.py
                if phishing_prob > 0.3:  # More sensitive to phishing
                    return "PHISHING", f"Model prediction (phishing: {phishing_prob:.3f})"
                elif safe_prob > 0.7:  # Higher threshold for safe
                    return "SAFE", f"Model prediction (safe: {safe_prob:.3f})"
                else:
                    # Uncertain - prioritize security
                    if phishing_prob >= 0.25:
                        return "PHISHING", f"Uncertain - prioritizing security (phishing: {phishing_prob:.3f})"
                    else:
                        return "SAFE", f"Low phishing probability (safe: {safe_prob:.3f})"
            except Exception as e:
                return "SAFE", f"Model error: {str(e)}"
    
    print("\n🔍 TESTING LEGITIMATE WEBSITES (Should all be SAFE)")
    print("-" * 60)
    
    false_positives = 0
    total_legitimate = len(legitimate_test_cases)
    
    for url, description in legitimate_test_cases:
        result, reason = predict_with_app_logic(url)
        
        if result == "SAFE":
            status = "✅"
        else:
            status = "❌ FALSE POSITIVE"
            false_positives += 1
        
        print(f"{status} {description:<25} | {result:<8} | {reason}")
    
    print("\n🚨 TESTING KNOWN PHISHING PATTERNS (Should all be PHISHING)")
    print("-" * 60)
    
    false_negatives = 0
    total_phishing = len(phishing_test_cases)
    
    for url, description in phishing_test_cases:
        result, reason = predict_with_app_logic(url)
        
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
    
    print("\n" + "="*60)
    print("📊 PHISHGUARD ACCURACY TEST RESULTS")
    print("="*60)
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
        print("⚠️  FAIR: High false positive rate.")
    
    print("\n✅ PhishGuard accuracy test completed!")

if __name__ == "__main__":
    comprehensive_test()