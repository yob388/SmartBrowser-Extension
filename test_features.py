#!/usr/bin/env python3
"""
Test script to analyze the efficiency of the three new features:
1. is_new_domain
2. is_suspicious_tld  
3. has_whois_info
"""

import time
import whois
from datetime import datetime
from urllib.parse import urlparse

# Feature extraction constants
suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.cc', '.ru', '.cn']

def get_domain_info(domain):
    """Get domain registration information."""
    try:
        w = whois.whois(domain)
        
        # Check if domain has creation date
        if w.creation_date:
            if isinstance(w.creation_date, list):
                creation_date = w.creation_date[0]
            else:
                creation_date = w.creation_date
            
            if creation_date:
                age_days = (datetime.now() - creation_date).days
                is_new_domain = int(age_days <= 30)  # New if registered in last 30 days
            else:
                age_days = 0
                is_new_domain = 1  # Assume new if no creation date
        else:
            age_days = 0
            is_new_domain = 1
        
        # Check if domain has WHOIS info
        has_whois_info = int(bool(w.domain_name or w.registrar))
        
        return is_new_domain, has_whois_info, age_days
        
    except Exception as e:
        # If WHOIS lookup fails, assume suspicious
        return 1, 0, 0

def extract_suspicious_tld(domain):
    """Extract suspicious TLD feature."""
    return int(any(tld in domain for tld in suspicious_tlds))

def test_feature_efficiency():
    """Test the efficiency of each feature."""
    
    # Test URLs - mix of legitimate and suspicious
    test_urls = [
        "https://www.google.com",           # Legitimate
        "https://www.paypal.com",           # Legitimate  
        "https://www.amazon.com",           # Legitimate
        "https://login-secure.tk",          # Suspicious TLD
        "https://paypal-secure.ml",         # Suspicious TLD
        "https://google-login.xyz",         # Suspicious TLD
        "https://newdomain123.com",         # Might be new
        "https://suspicious-site.ru",       # Suspicious TLD
        "https://www.github.com",           # Legitimate
        "https://fake-paypal.cf"            # Suspicious TLD
    ]
    
    print("=== FEATURE EFFICIENCY ANALYSIS ===\n")
    
    # Test 1: Suspicious TLD Detection
    print("1. SUSPICIOUS TLD DETECTION:")
    print("-" * 40)
    suspicious_tld_count = 0
    start_time = time.time()
    
    for url in test_urls:
        domain = urlparse(url).netloc.lower()
        is_suspicious = extract_suspicious_tld(domain)
        if is_suspicious:
            suspicious_tld_count += 1
            print(f"✓ {url} -> Suspicious TLD detected")
        else:
            print(f"✗ {url} -> Clean TLD")
    
    tld_time = time.time() - start_time
    print(f"\nSuspicious TLDs found: {suspicious_tld_count}/{len(test_urls)}")
    print(f"Processing time: {tld_time:.4f} seconds")
    print(f"Average time per URL: {tld_time/len(test_urls):.4f} seconds")
    
    # Test 2: Domain Age Detection
    print("\n\n2. DOMAIN AGE DETECTION:")
    print("-" * 40)
    new_domain_count = 0
    start_time = time.time()
    
    for url in test_urls:
        domain = urlparse(url).netloc.lower()
        try:
            is_new, has_info, age_days = get_domain_info(domain)
            if is_new:
                new_domain_count += 1
                print(f"✓ {url} -> New domain (≤30 days) or no WHOIS info")
            else:
                print(f"✗ {url} -> Established domain ({age_days} days old)")
        except Exception as e:
            print(f"? {url} -> Error: {str(e)[:50]}...")
    
    age_time = time.time() - start_time
    print(f"\nNew domains found: {new_domain_count}/{len(test_urls)}")
    print(f"Processing time: {age_time:.4f} seconds")
    print(f"Average time per URL: {age_time/len(test_urls):.4f} seconds")
    
    # Test 3: WHOIS Info Detection
    print("\n\n3. WHOIS INFO DETECTION:")
    print("-" * 40)
    has_whois_count = 0
    start_time = time.time()
    
    for url in test_urls:
        domain = urlparse(url).netloc.lower()
        try:
            is_new, has_info, age_days = get_domain_info(domain)
            if has_info:
                has_whois_count += 1
                print(f"✓ {url} -> Has WHOIS information")
            else:
                print(f"✗ {url} -> No WHOIS information")
        except Exception as e:
            print(f"? {url} -> Error: {str(e)[:50]}...")
    
    whois_time = time.time() - start_time
    print(f"\nDomains with WHOIS info: {has_whois_count}/{len(test_urls)}")
    print(f"Processing time: {whois_time:.4f} seconds")
    print(f"Average time per URL: {whois_time/len(test_urls):.4f} seconds")
    
    # Summary
    print("\n\n=== EFFICIENCY SUMMARY ===")
    print("-" * 40)
    print(f"1. Suspicious TLD: {tld_time:.4f}s total, {tld_time/len(test_urls):.4f}s per URL")
    print(f"2. Domain Age: {age_time:.4f}s total, {age_time/len(test_urls):.4f}s per URL")
    print(f"3. WHOIS Info: {whois_time:.4f}s total, {whois_time/len(test_urls):.4f}s per URL")
    
    # Determine most efficient
    times = [tld_time, age_time, whois_time]
    features = ["Suspicious TLD", "Domain Age", "WHOIS Info"]
    most_efficient = features[times.index(min(times))]
    
    print(f"\n🏆 MOST EFFICIENT FEATURE: {most_efficient}")
    print(f"   (Fastest processing time: {min(times):.4f} seconds)")
    
    # Effectiveness analysis
    print(f"\n📊 EFFECTIVENESS:")
    print(f"   - Suspicious TLD detection rate: {suspicious_tld_count}/{len(test_urls)} ({suspicious_tld_count/len(test_urls)*100:.1f}%)")
    print(f"   - New domain detection rate: {new_domain_count}/{len(test_urls)} ({new_domain_count/len(test_urls)*100:.1f}%)")
    print(f"   - WHOIS info availability: {has_whois_count}/{len(test_urls)} ({has_whois_count/len(test_urls)*100:.1f}%)")

if __name__ == "__main__":
    test_feature_efficiency() 