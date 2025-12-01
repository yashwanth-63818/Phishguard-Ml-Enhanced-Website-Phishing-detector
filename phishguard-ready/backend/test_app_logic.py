#!/usr/bin/env python3

import sys
import joblib
from urllib.parse import urlparse
from my_features import extract_features_from_url

def test_app_logic():
    print("🧪 Testing App.py Logic")
    print("=" * 40)
    
    # Load model
    try:
        model = joblib.load("phishing_model.pkl")
        print("✅ Model loaded successfully")
    except Exception as e:
        print(f"❌ Error loading model: {e}")
        return
    
    # Test URLs
    test_urls = [
        "https://github.com",
        "https://www.github.com", 
        "https://api.github.com"
    ]
    
    # Replicate the app.py logic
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
    
    def is_domain_legitimate(domain, url):
        domain_lower = domain.lower()
        
        # Check exact match or subdomain
        for legit_domain in legitimate_domains:
            if domain_lower == legit_domain or domain_lower.endswith('.' + legit_domain):
                return True, f"Known legitimate domain: {legit_domain}"
        
        return False, "Not in whitelist"
    
    for url in test_urls:
        parsed_url = urlparse(url)
        domain = parsed_url.netloc.lower()
        
        print(f"\n🔍 Testing: {url}")
        print(f"   Domain: {domain}")
        
        is_legit, reason = is_domain_legitimate(domain, url)
        print(f"   Whitelist check: {is_legit} ({reason})")
        
        if is_legit:
            print("   Result: Should be SAFE (whitelisted)")
        else:
            # Test model prediction
            features = extract_features_from_url(url)
            prediction = model.predict([features])[0]
            probabilities = model.predict_proba([features])[0]
            
            print(f"   Model prediction: {prediction} (0=phishing, 1=safe)")
            print(f"   Probabilities: Phishing={probabilities[0]:.3f}, Safe={probabilities[1]:.3f}")

if __name__ == "__main__":
    test_app_logic()