from flask import Flask, request, jsonify
import joblib
import os
from urllib.parse import urlparse
import re

app = Flask(__name__)

# Robust model path
script_dir = os.path.dirname(os.path.abspath(__file__))
model_path = os.path.join(script_dir, '../models/phishing_model.joblib')
model_path = os.path.normpath(model_path)
if not os.path.exists(model_path):
    raise FileNotFoundError(f"Model not found at {model_path}")
model = joblib.load(model_path)

# Feature extraction constants
brands = ['google', 'apple', 'paypal', 'amazon']
suspicious_words = ['login', 'secure', 'recovery', 'update', 'verify']
file_sharing_services = ['drive.google.com', 'dropbox.com', 'onedrive.live.com']
url_shorteners = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly']
suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.cc', '.ru', '.cn']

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
    print(f"Features for {url}: {[num_subdomains, brand_in_subdomain, bitsquatting, typosquatting, is_shortener, homoglyph, is_file_sharing, is_suspicious_tld]}")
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

@app.route('/predict', methods=['POST'])
def predict():
    data = request.get_json()
    url = data.get('url')
    if not url:
        return jsonify({'error': 'No URL provided'}), 400
    features = extract_phishing_features(url)
    proba = model.predict_proba([features])[0]
    print("Probabilities for", url, ":", proba)
    if proba[1] > 0.5:
        label = 'phishing'
    else:
        label = 'safe'
    return jsonify({'label': label})

if __name__ == "__main__":
    app.run(host='0.0.0.0', port=5000) 