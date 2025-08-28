# SmartSec_Extension (Minimal Selected Features Pipeline)

A lightweight phishing detection system using only robust, hand-picked URL features. This setup is clean, minimal, and easy to maintain.

---

## 🚀 Quick Start

### 1. **Retrain the Model (if needed)**

Extract features from your dataset:
```bash
python train/extract_selected_features_for_training.py
```

Train the model:
```bash
python train/train_selected_features_model.py
```

### 2. **Start the Backend API**

```bash
cd backend
python ml_service.py
```
- The API will be available at: `http://localhost:5000/predict`
- POST JSON: `{ "url": "http://example.com" }`
- Response: `{ "label": "phishing" }` or `{ "label": "safe" }`

### 3. **Integrate with Your Extension**

In your extension JavaScript:
```javascript
fetch('http://localhost:5000/predict', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ url: 'http://go0gle.com/' })
})
.then(res => res.json())
.then(data => {
  if (data.label === 'phishing') {
    // Show warning
  } else {
    // Show safe
  }
});
```

---

## 📁 Project Structure

```
SmartSec_Extension/
├── backend/
│   ├── ml_service.py           # Flask backend API (selected features)
│   └── requirements.txt        # Backend dependencies
├── models/
│   └── phishing_model.joblib   # Trained model (selected features)
├── train/
│   ├── extract_selected_features_for_training.py  # Feature extraction
│   ├── train_selected_features_model.py           # Model training
│   ├── selected_features_labels.csv               # Features for training
│   └── data/
│       └── custom_phishing_dataset.csv            # Your labeled dataset
└── extension/
    └── (your extension code)
```

---

## 🔬 Features Used (11 total)
- `num_subdomains` - Number of subdomains
- `brand_in_subdomain` - Brand name in subdomain
- `bitsquatting` - Character substitution (l/I/0/O)
- `typosquatting` - Suspicious words in domain
- `is_shortener` - URL shortener service
- `homoglyph` - Non-ASCII characters
- `is_file_sharing` - File sharing service
- `is_new_domain` - Domain registered in last 30 days
- `is_suspicious_tld` - Suspicious top-level domain
- `has_whois_info` - Domain has public WHOIS info
- `domain_age_days` - Age of domain in days

---

## 🛠️ Retraining Pipeline
1. Update/add URLs in `train/data/custom_phishing_dataset.csv` (columns: `url,label`)
2. Run feature extraction and training scripts as above
3. Restart the backend to use the new model

---

## 🧩 Extension Integration
- POST to `/predict` endpoint with `{ "url": "..." }`
- Use the `label` field in the response to show warnings or allow navigation

---

## 🧹 Maintenance
- Only keep files/scripts related to the selected features pipeline
- For new features, update both the training and backend scripts

---

## 📞 Support
For help, open an issue or contact the maintainer.

---

**Happy phishing detection! 🛡️**
