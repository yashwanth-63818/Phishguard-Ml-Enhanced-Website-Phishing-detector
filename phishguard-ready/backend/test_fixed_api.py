#!/usr/bin/env python3
"""
Test the fixed API logic with phishing URLs to verify false negative reduction
"""
import sys
sys.path.append('.')
import joblib
from my_features import extract_features_from_url
from urllib.parse import urlparse

def load_model():
    """Load the trained model"""
    try:
        model = joblib.load("phishing_model.pkl")
        print("✅ Model loaded successfully")
        return model
    except Exception as e:
        print(f"❌ Error loading model: {e}")
        return None

def is_domain_suspicious(domain, url):
    """Check for high-risk phishing indicators"""
    domain_lower = domain.lower()
    url_lower = url.lower()
    
    # High-risk patterns
    high_risk_patterns = [
        '.tk', '.ml', '.ga', '.cf', '.top', '.click', '.download', '.zip', '.rar',
        'secure-', 'login-', 'account-', 'verify-', 'update-', 'suspended-', 'blocked-',
        'paypal-', 'amazon-', 'apple-', 'microsoft-', 'google-', 'facebook-', 'twitter-'
    ]
    
    for pattern in high_risk_patterns:
        if pattern in domain_lower or pattern in url_lower:
            return True, f"High-risk pattern detected: {pattern}"
    
    # Excessive subdomains
    if domain_lower.count('.') > 4:
        return True, "Too many subdomains"
    
    # Suspicious URL length
    if len(url) > 150:
        return True, "Excessively long URL"
    
    return False, "No suspicious patterns"

def is_domain_legitimate(domain, url):
    """Check if domain is in whitelist"""
    domain_lower = domain.lower()
    
    legitimate_domains = [
        'google.com', 'microsoft.com', 'apple.com', 'amazon.com', 'facebook.com',
        'github.com', 'stackoverflow.com', 'wikipedia.org', 'paypal.com'
    ]
    
    for legit_domain in legitimate_domains:
        if domain_lower == legit_domain or domain_lower.endswith('.' + legit_domain):
            return True, f"Known legitimate domain: {legit_domain}"
    
    # Check trusted TLDs
    trusted_tlds = ['.edu', '.gov', '.mil', '.org']
    for tld in trusted_tlds:
        if domain_lower.endswith(tld):
            return True, f"Trusted TLD: {tld}"
    
    # Special case for LMS
    if domain_lower == '110.172.151.102':
        return True, "Known LMS server"
    
    return False, "Not in whitelist"

def predict_url(model, url):
    """Predict if URL is phishing using the fixed logic"""
    if not url.startswith('http'):
        url = 'http://' + url
    
    parsed_url = urlparse(url)
    domain = parsed_url.netloc.lower()
    
    # Check legitimacy and suspiciousness
    is_legit, legit_reason = is_domain_legitimate(domain, url)
    is_suspicious, suspicious_reason = is_domain_suspicious(domain, url)
    
    if is_legit:
        return "SAFE", f"Whitelist: {legit_reason}"
    elif is_suspicious:
        return "PHISHING", f"High-risk: {suspicious_reason}"
    else:
        # Use model with lower threshold (0.4 instead of 0.5)
        try:
            features = extract_features_from_url(url)
            prediction_proba = model.predict_proba([features])[0]
            phishing_prob = prediction_proba[0]
            safe_prob = prediction_proba[1]
            
            if phishing_prob > 0.4:  # Lower threshold for better detection
                return "PHISHING", f"Model: {phishing_prob:.3f}"
            else:
                return "SAFE", f"Model: {safe_prob:.3f}"
        except Exception as e:
            return "SAFE", f"Error: {e}"

def test_fixed_api():
    """Test the fixed API logic"""
    print("🧪 TESTING FIXED FALSE NEGATIVE REDUCTION")
    print("=" * 60)
    
    model = load_model()
    if not model:
        return
    
    # Test phishing URLs from dataset
    phishing_urls = [
        "https://www.southbankmosaics.com",
        "https://www.uni-mainz.de",
        "https://www.voicefmradio.co.uk",
        "https://www.accounts4tutorials.com",
        "https://www.nowsecure.com",
        "https://www.sfnmjournal.com",
        "https://www.rewildingargentina.org"
    ]
    
    # Test obviously malicious URLs
    obvious_phishing = [
        "http://google-security-alert.tk/verify",
        "https://paypal-verification.cf/login",
        "http://amazon-security-update.ml/account",
        "https://secure-login-facebook.click/auth"
    ]
    
    # Test legitimate URLs
    legitimate_urls = [
        "https://www.google.com",
        "https://github.com",
        "https://www.wikipedia.org",
        "http://110.172.151.102/LMS/index.html?errorcode=4"
    ]
    
    print("\\n🚨 Testing Phishing URLs from Dataset:")
    print("-" * 50)
    phishing_detected = 0
    for url in phishing_urls:
        result, reason = predict_url(model, url)
        status = "✅" if result == "PHISHING" else "❌ FALSE NEGATIVE"
        if result == "PHISHING":
            phishing_detected += 1
        print(f"{status} {result:<8} | {reason} | {url}")
    
    print("\\n💀 Testing Obviously Malicious URLs:")
    print("-" * 50)
    obvious_detected = 0
    for url in obvious_phishing:
        result, reason = predict_url(model, url)
        status = "✅" if result == "PHISHING" else "❌ FALSE NEGATIVE"
        if result == "PHISHING":
            obvious_detected += 1
        print(f"{status} {result:<8} | {reason} | {url}")
    
    print("\\n✅ Testing Legitimate URLs:")
    print("-" * 50)
    legitimate_correct = 0
    for url in legitimate_urls:
        result, reason = predict_url(model, url)
        status = "✅" if result == "SAFE" else "❌ FALSE POSITIVE"
        if result == "SAFE":
            legitimate_correct += 1
        print(f"{status} {result:<8} | {reason} | {url}")
    
    # Summary
    print("\\n" + "=" * 60)
    print("📊 RESULTS SUMMARY")
    print("=" * 60)
    print(f"Phishing URLs detected: {phishing_detected}/{len(phishing_urls)} ({phishing_detected/len(phishing_urls)*100:.1f}%)")
    print(f"Obviously malicious detected: {obvious_detected}/{len(obvious_phishing)} ({obvious_detected/len(obvious_phishing)*100:.1f}%)")
    print(f"Legitimate URLs correct: {legitimate_correct}/{len(legitimate_urls)} ({legitimate_correct/len(legitimate_urls)*100:.1f}%)")
    
    total_correct = phishing_detected + obvious_detected + legitimate_correct
    total_tests = len(phishing_urls) + len(obvious_phishing) + len(legitimate_urls)
    overall_accuracy = (total_correct / total_tests) * 100
    
    print(f"Overall accuracy: {overall_accuracy:.1f}%")
    
    if phishing_detected >= len(phishing_urls) * 0.7:  # At least 70% detection
        print("🎉 GOOD: False negative reduction is working!")
    else:
        print("⚠️  NEEDS IMPROVEMENT: Still too many false negatives")

if __name__ == "__main__":
    test_fixed_api()