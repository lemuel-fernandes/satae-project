# SATAE – Synaptic Adaptive Threat Analysis Engine

A production-ready Streamlit application for behavioral AI detection and malware analysis.

## 🎯 Features

✅ **Behavioral Intelligence** - Detect AI bots vs human users through mouse movement analysis  
✅ **Malware Analysis** - Static analysis of executable files with risk scoring  
✅ **ML Integration** - Pre-trained models for classification and threat detection  
✅ **Risk Scoring Engine** - Comprehensive threat assessment with confidence metrics  
✅ **Session Logging** - Track and analyze all historical detections  
✅ **Dashboard Analytics** - Real-time threat statistics and visualization  
✅ **CAPTCHA Fallback** - Challenge suspected bot activity  

## 📁 Project Structure

```
satae/
├── app.py                    # Main Streamlit application
├── requirements.txt          # Python dependencies
│
├── utils/
│   ├── mouse_features.py    # Behavioral feature extraction
│   ├── malware_features.py  # Static analysis features
│   └── hash_utils.py        # File integrity utilities
│
├── services/
│   ├── behavior_service.py  # AI vs Human classification
│   ├── malware_service.py   # File threat classification
│   └── scoring_service.py   # Risk assessment engine
│
├── models/                  # ML models (auto-generated)
│   ├── mouse_model.pkl
│   └── malware_model.pkl
│
└── logs/
    └── sessions.json        # Analysis history
```

## 🚀 Quick Start

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run the Application
```bash
streamlit run app.py
```

The app will open at `http://localhost:8501`

## 📊 Usage

### Behavioral Intelligence Module
- **Auto Simulation**: Test with simulated human or AI mouse movements
- **Pattern Detection**: Identifies velocity variance, acceleration patterns, curvature, and jitter
- **CAPTCHA Challenge**: Triggers verification for suspected bots

### Malware Analysis Module
- **File Upload**: Support for EXE, DLL, SYS, BIN, PDF, ZIP, JAR
- **Static Analysis**: PE header extraction, entropy calculation, import analysis
- **Hash Verification**: SHA-256 and MD5 hash generation

### Dashboard
- Real-time threat statistics
- Risk score trends
- Classification distribution
- Historical analysis tracking

### Session History
- Complete analysis logs
- Threat detection timeline
- Filterable by analysis type
- Performance metrics

## 🧠 How It Works

### Behavioral Detection
1. Captures mouse movement data (position, timing)
2. Extracts behavioral features:
   - Velocity variance (humans less consistent)
   - Acceleration variance
   - Movement curvature
   - Jitter (natural human tremor)
3. ML classifier predicts Human vs AI Bot
4. Confidence score indicates certainty

### Malware Detection
1. Static file analysis without execution
2. Feature extraction:
   - PE header analysis
   - Section entropy calculation
   - Import directory inspection
   - File size and packing detection
3. ML classifier predicts Safe vs Malicious
4. Risk scoring based on confidence and classification

### Risk Scoring
- **Low** (0-25): Safe, benign behavior
- **Medium** (25-50): Suspicious, requires investigation
- **High** (50-75): High risk, likely malicious
- **Critical** (75-100): Definite threat, immediate action

## 🤖 ML Models

Models are automatically created on first run using synthetic training data:

- **mouse_model.pkl**: Random Forest classifier (behavioral analysis)
- **malware_model.pkl**: Random Forest classifier (static analysis)

For production use, retrain with real datasets:

```python
from sklearn.ensemble import RandomForestClassifier
# Load your real labeled data
X_train, y_train = load_real_data()
model = RandomForestClassifier(n_estimators=100)
model.fit(X_train, y_train)
joblib.dump(model, 'models/mouse_model.pkl')
```

## 📝 Logging

All analyses are logged to `logs/sessions.json` with:
- Timestamp
- Analysis type (behavioral/malware)
- Filename/identifier
- Classification result
- Confidence level
- Risk score
- Risk level

## 🛡️ Security Considerations

- **No Execution**: Malware analysis is static only (files not executed)
- **Sandboxed**: Works in isolated environment
- **Privacy**: Local file processing, no cloud uploads
- **Audit Trail**: Complete logging for compliance

## 📦 Dependencies

- **streamlit**: Web UI framework
- **scikit-learn**: ML algorithms
- **numpy/pandas**: Data processing
- **xgboost**: Advanced ML models
- **pefile**: PE header parsing
- **matplotlib**: Data visualization
- **joblib**: Model serialization

## 🔧 Configuration

Edit these values in `services/behavior_service.py` and `services/malware_service.py`:

```python
# Confidence thresholds
BEHAVIOR_THRESHOLD = 0.70
MALWARE_THRESHOLD = 0.70

# Model paths
BEHAVIOR_MODEL_PATH = "models/mouse_model.pkl"
MALWARE_MODEL_PATH = "models/malware_model.pkl"

# Risk scoring parameters
RISK_WEIGHTS = {
    "AI Bot": 1.0,
    "Malicious": 1.0,
    "Suspicious": 0.7,
    "Safe": 0.2
}
```

## 📈 Advanced Features

### Custom Model Training
Train on your own datasets for better accuracy:

```python
from services.behavior_service import BehaviorService
service = BehaviorService()
service.train_custom_model(X_train, y_train)
```

### Integration with External Systems
- Export analysis logs to SIEM
- Webhook notifications for critical threats
- API endpoints for programmatic access

## 🐛 Troubleshooting

**Q: Models not loading?**
A: Models are auto-generated on first run. Delete `models/` folder to regenerate.

**Q: Session history not saving?**
A: Ensure `logs/` directory has write permissions.

**Q: File upload fails?**
A: Check file type is in supported list. Ensure temp file path is writable.

## 📄 License

This project is provided as-is for educational and security analysis purposes.

## 🤝 Contributing

Contributions welcome! Areas for enhancement:
- Additional feature extraction methods
- Support for more file formats
- Real-time monitoring dashboard
- API server implementation
- Advanced visualization

---

**SATAE v1.0** - Threat Analysis Engine for Modern Security
