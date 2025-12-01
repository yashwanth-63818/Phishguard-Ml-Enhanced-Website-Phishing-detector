#!/usr/bin/env python3

from my_features import extract_features_from_url

def analyze_features():
    urls = [
        "https://www.google.com",
        "https://github.com", 
        "https://www.paypal.com"
    ]
    
    feature_names = [
        "URLLength", "DomainLength", "IsDomainIP", "URLSimilarityIndex", "CharContinuationRate",
        "TLDLegitimateProb", "URLCharProb", "TLDLength", "NoOfSubDomain", "HasObfuscation",
        "NoOfObfuscatedChar", "ObfuscationRatio", "NoOfLettersInURL", "LetterRatioInURL",
        "NoOfDigitsInURL", "DigitRatioInURL", "NoOfEqualsInURL", "NoOfQMarkInURL",
        "NoOfAmpersandInURL", "NoOfOtherSpecialCharsInURL", "SpecialCharRatioInURL", "IsHTTPS"
    ]
    
    for url in urls:
        print(f"\n🔍 Analyzing: {url}")
        features = extract_features_from_url(url)
        
        for i, (name, value) in enumerate(zip(feature_names, features)):
            print(f"  {i+1:2d}. {name:<25}: {value}")

if __name__ == "__main__":
    analyze_features()