"""
Behavioral detection service for AI vs Human classification.
"""
import numpy as np
from sklearn.ensemble import RandomForestClassifier
import joblib
import os


class BehaviorService:
    """Service for behavioral AI detection."""
    
    def __init__(self, model_path="models/mouse_model.pkl"):
        """Initialize behavior detection service."""
        self.model_path = model_path
        self.model = None
        self._ensure_model()
    
    def _ensure_model(self):
        """Load or create default model."""
        if os.path.exists(self.model_path):
            try:
                self.model = joblib.load(self.model_path)
            except Exception as e:
                print(f"Error loading model: {e}")
                self._create_default_model()
        else:
            self._create_default_model()
    
    def _create_default_model(self):
        """Create a default trained model with synthetic data."""
        # Generate synthetic training data
        np.random.seed(42)
        
        # Human-like data: high variance, non-linear
        human_data = []
        for _ in range(500):
            velocity_var = np.random.uniform(50, 200)
            accel_var = np.random.uniform(10, 100)
            curvature = np.random.uniform(0.1, 0.8)
            jitter = np.random.uniform(5, 20)
            human_data.append([velocity_var, accel_var, curvature, jitter])
        
        # AI/Bot data: low variance, predictable
        ai_data = []
        for _ in range(500):
            velocity_var = np.random.uniform(1, 30)
            accel_var = np.random.uniform(0.1, 10)
            curvature = np.random.uniform(0.01, 0.1)
            jitter = np.random.uniform(0.5, 3)
            ai_data.append([velocity_var, accel_var, curvature, jitter])
        
        X = np.array(human_data + ai_data)
        y = np.array([0] * len(human_data) + [1] * len(ai_data))  # 0=Human, 1=Bot
        
        # Train model
        self.model = RandomForestClassifier(n_estimators=100, random_state=42)
        self.model.fit(X, y)
        
        # Save model
        os.makedirs(os.path.dirname(self.model_path) or ".", exist_ok=True)
        joblib.dump(self.model, self.model_path)
        print(f"Default model trained and saved to {self.model_path}")
    
    def classify_behavior(self, features):
        """
        Classify mouse behavior as Human or AI Bot.
        
        Args:
            features: [velocity_var, accel_var, curvature, jitter]
            
        Returns:
            Tuple of (classification, confidence)
        """
        if self.model is None:
            return "Unknown", 0.0
        
        try:
            features = np.array(features).reshape(1, -1)
            prediction = self.model.predict(features)[0]
            probas = self.model.predict_proba(features)[0]
            confidence = float(np.max(probas))
            
            classification = "Human" if prediction == 0 else "AI Bot"
            return classification, confidence
        except Exception as e:
            print(f"Error classifying behavior: {e}")
            return "Error", 0.0


# Global service instance
_behavior_service = None


def get_behavior_service():
    """Get or create behavior service instance."""
    global _behavior_service
    if _behavior_service is None:
        _behavior_service = BehaviorService()
    return _behavior_service
