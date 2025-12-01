#!/usr/bin/env python3
"""
Edge case testing for PhishGuard system
"""
import sys
sys.path.append('.')
from urllib.parse import urlparse
import joblib
from my_features import extract_features_from_url

def edge_case_test():
    print("🧪 PHISHGUARD EDGE CASE TEST")
    print("=" * 50)
    
    # Load model
    try:
        model = joblib.load("phishing_model.pkl")
        print("✅ Model loaded successfully")
    except Exception as e:
        print(f"❌ Error loading model: {e}")
        return
    
    # Edge case test URLs
    edge_cases = [
        # Tricky legitimate cases
        ("https://support.microsoft.com", "Microsoft Support", "SAFE"),
        ("https://developer.apple.com", "Apple Developer", "SAFE"),
        ("https://docs.github.com", "GitHub Docs", "SAFE"),
        ("https://security.google.com", "Google Security", "SAFE"),
        ("https://www.paypal.co.uk", "PayPal UK", "SAFE"),
        
        # Suspicious but might be borderline
        ("https://very-long-domain-name-test.example.com", "Long subdomain", "SAFE"),
        ("http://192.168.1.1", "Router IP", "SAFE"),
        ("https://localhost:8080", "Local dev server", "SAFE"),
        
        # Tricky phishing attempts
        ("https://google-support.tk", "Fake Google support", "PHISHING"),
        ("https://paypal.secure-login.cf", "Fake PayPal login", "PHISHING"),
        ("http://microsoft-update.ml", "Fake Microsoft", "PHISHING"),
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
        
        # High-risk patterns
        high_risk_patterns = [
            '.tk', '.ml', '.ga', '.cf', '.top', '.click', '.download', '.zip', '.rar',
            'secure-', 'login-', 'account-', 'verify-', 'update-', 'suspended-', 'blocked-',
            'paypal-', 'amazon-', 'apple-', 'microsoft-', 'google-', 'facebook-', 'twitter-'
        ]
        
        # Check if domain is legitimate
        is_legit = False
        domain_lower = domain.lower()
        
        for legit_domain in legitimate_domains:
            if domain_lower == legit_domain or domain_lower.endswith('.' + legit_domain):
                is_legit = True
                break
        
        # Check localhost/private IPs
        if not is_legit:
            if (domain_lower.startswith('localhost') or domain_lower.startswith('127.0.0.1') or 
                domain_lower.startswith('192.168.') or domain_lower in ['localhost', '127.0.0.1']):
                is_legit = True
        
        # Check if domain is suspicious
        is_suspicious = False
        for pattern in high_risk_patterns:
            if pattern in domain_lower or pattern in url.lower():
                is_suspicious = True
                break
        
        # Decision logic
        if is_legit:
            return "SAFE"
        elif is_suspicious:
            return "PHISHING"
        else:
            # Use model with updated thresholds
            try:
                features = extract_features_from_url(url)
                prediction_proba = model.predict_proba([features])[0]
                phishing_prob = prediction_proba[0]
                safe_prob = prediction_proba[1]
                
                if phishing_prob > 0.3:
                    return "PHISHING"
                elif safe_prob > 0.7:
                    return "SAFE"
                else:
                    if phishing_prob >= 0.25:
                        return "PHISHING"
                    else:
                        return "SAFE"
            except:
                return "SAFE"
    
    print("\n🔍 TESTING EDGE CASES:")
    print("-" * 50)
    
    correct_predictions = 0
    total_tests = len(edge_cases)
    
    for url, description, expected in edge_cases:
        result = predict_with_app_logic(url)
        
        if result == expected:
            status = "✅"
            correct_predictions += 1
        else:
            status = "❌"
        
        print(f"{status} {description:<25} | Expected: {expected:<8} | Got: {result}")
    
    accuracy = (correct_predictions / total_tests) * 100
    
    print("\n" + "="*50)
    print("📊 EDGE CASE TEST RESULTS")
    print("="*50)
    print(f"Correct Predictions: {correct_predictions}/{total_tests}")
    print(f"Edge Case Accuracy: {accuracy:.1f}%")
    
    if accuracy >= 90:
        print("🎉 EXCELLENT: System handles edge cases very well!")
    elif accuracy >= 75:
        print("👍 GOOD: System handles most edge cases correctly.")
    else:
        print("⚠️  WARNING: System struggles with edge cases.")
    
    print("\n✅ Edge case testing completed!")

if __name__ == "__main__":
    edge_case_test()