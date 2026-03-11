"""
Threat scoring and risk assessment engine.
"""
import json
from datetime import datetime
import os


class ScoringService:
    """Service for threat scoring and risk assessment."""
    
    def __init__(self, log_path="logs/sessions.json"):
        """Initialize scoring service."""
        self.log_path = log_path
        self.sessions = self._load_sessions()
    
    def _load_sessions(self):
        """Load existing session logs."""
        if os.path.exists(self.log_path):
            try:
                with open(self.log_path, 'r') as f:
                    return json.load(f)
            except:
                return []
        return []
    
    def _save_sessions(self):
        """Save session logs."""
        os.makedirs(os.path.dirname(self.log_path) or ".", exist_ok=True)
        with open(self.log_path, 'w') as f:
            json.dump(self.sessions, f, indent=2)
    
    def calculate_risk_score(self, confidence, classification):
        """
        Calculate risk score (0-100) based on classification and confidence.
        
        Args:
            confidence: Confidence level (0-1)
            classification: Classification string
            
        Returns:
            Risk score (0-100)
        """
        base_score = int(confidence * 100)
        
        if classification in ["AI Bot", "Malicious"]:
            return min(base_score, 100)
        elif classification == "Suspicious":
            return int(base_score * 0.7)
        elif classification in ["Human", "Safe"]:
            return int(base_score * 0.2)
        else:
            return base_score
    
    def get_risk_level(self, risk_score):
        """
        Get risk level label based on score.
        
        Args:
            risk_score: Numerical risk score (0-100)
            
        Returns:
            Risk level string (Low, Medium, High, Critical)
        """
        if risk_score < 25:
            return "Low"
        elif risk_score < 50:
            return "Medium"
        elif risk_score < 75:
            return "High"
        else:
            return "Critical"
    
    def get_risk_color(self, risk_score):
        """
        Get color for risk visualization.
        
        Args:
            risk_score: Numerical risk score (0-100)
            
        Returns:
            Color string for Streamlit
        """
        if risk_score < 25:
            return "🟢"  # Green
        elif risk_score < 50:
            return "🟡"  # Yellow
        elif risk_score < 75:
            return "🟠"  # Orange
        else:
            return "🔴"  # Red
    
    def log_analysis(self, analysis_type, filename, classification, confidence, risk_score):
        """
        Log analysis result to session history.
        
        Args:
            analysis_type: "behavioral" or "malware"
            filename: File or identifier being analyzed
            classification: Classification result
            confidence: Confidence level
            risk_score: Calculated risk score
        """
        session = {
            "timestamp": datetime.now().isoformat(),
            "type": analysis_type,
            "filename": filename,
            "classification": classification,
            "confidence": round(confidence, 3),
            "risk_score": risk_score,
            "risk_level": self.get_risk_level(risk_score)
        }
        self.sessions.append(session)
        self._save_sessions()
    
    def get_recent_analyses(self, limit=10):
        """Get recent analysis logs."""
        return self.sessions[-limit:]
    
    def get_statistics(self):
        """Get statistics from all sessions."""
        if not self.sessions:
            return {
                "total_analyses": 0,
                "malware_detected": 0,
                "detection_rate": 0.0,
                "avg_risk_score": 0.0
            }
        
        total = len(self.sessions)
        malware_count = sum(1 for s in self.sessions 
                           if s["classification"] in ["AI Bot", "Malicious"])
        
        avg_score = sum(s["risk_score"] for s in self.sessions) / total
        
        return {
            "total_analyses": total,
            "malware_detected": malware_count,
            "detection_rate": round((malware_count / total) * 100, 2),
            "avg_risk_score": round(avg_score, 2)
        }


# Global service instance
_scoring_service = None


def get_scoring_service():
    """Get or create scoring service instance."""
    global _scoring_service
    if _scoring_service is None:
        _scoring_service = ScoringService()
    return _scoring_service
