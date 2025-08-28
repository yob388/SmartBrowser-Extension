import csv
import os
from urllib.parse import urlparse
import re

input_csv = os.path.join(os.path.dirname(__file__), '../train/data/custom_phishing_dataset.csv')
output_csv = os.path.join(os.path.dirname(__file__), 'selected_features_labels.csv')

brands = ['google', 'apple', 'paypal', 'amazon']
suspicious_words = ['login', 'secure', 'recovery', 'update', 'verify']
file_sharing_services = ['drive.google.com', 'dropbox.com', 'onedrive.live.com']
url_shorteners = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly']
suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.cc', '.ru', '.cn', '.tk']

def extract_phishing_features(url):
    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    path = parsed.path.lower()
    subdomains = domain.split('.')[:-2]
    num_subdomains = len(subdomains)
    brand_in_subdomain = int(any(brand in '.'.join(subdomains) for brand in brands))
    bitsquatting = int(bool(re.search(r'[lI0O]', domain)))
    typosquatting = int(any(word in domain for word in suspicious_words))
    is_shortener = int(any(short in domain for short in url_shorteners))
    homoglyph = int(bool(re.search(r'[а-яА-ЯёЁ]', domain)))
    is_file_sharing = int(any(service in domain for service in file_sharing_services))
    is_suspicious_tld = int(any(tld in domain for tld in suspicious_tlds))
    return [
        num_subdomains,
        brand_in_subdomain,
        bitsquatting,
        typosquatting,
        is_shortener,
        homoglyph,
        is_file_sharing,
        is_suspicious_tld
    ]

with open(input_csv, newline='') as infile, open(output_csv, 'w', newline='') as outfile:
    reader = csv.DictReader(infile)
    writer = csv.writer(outfile)
    writer.writerow([
        'num_subdomains', 'brand_in_subdomain', 'bitsquatting', 'typosquatting',
        'is_shortener', 'homoglyph', 'is_file_sharing', 'is_suspicious_tld', 'label'
    ])
    for row in reader:
        url = row['url']
        label = row.get('label')
        if label is None or label.strip() == "":
            print(f"Skipping row with missing label: {row}")
            continue
        label = label.strip().lower()
        features = extract_phishing_features(url)
        writer.writerow(features + [label])

print(f"Selected features extracted to {output_csv}") 