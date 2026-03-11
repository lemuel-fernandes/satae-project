"""
Mouse behavioral feature extraction for AI vs Human detection.
"""
import numpy as np


def extract_mouse_features(mouse_data):
    """
    Extract behavioral features from mouse movement data.
    
    Args:
        mouse_data: List of [x, y, timestamp] tuples
        
    Returns:
        Feature vector [velocity_var, accel_var, curvature, jitter]
    """
    if len(mouse_data) < 3:
        return [0.0, 0.0, 0.0, 0.0]
    
    mouse_data = np.array(mouse_data)
    
    x = mouse_data[:, 0]
    y = mouse_data[:, 1]
    t = mouse_data[:, 2]
    
    # Compute deltas
    dx = np.diff(x)
    dy = np.diff(y)
    dt = np.diff(t) + 1e-5  # Avoid division by zero
    
    # Velocity and acceleration
    velocity = np.sqrt(dx**2 + dy**2) / dt
    acceleration = np.diff(velocity) if len(velocity) > 1 else np.array([0])
    
    # Feature 1: Velocity variance (humans have less consistent velocity)
    velocity_var = float(np.var(velocity))
    
    # Feature 2: Acceleration variance
    accel_var = float(np.var(acceleration)) if len(acceleration) > 0 else 0.0
    
    # Feature 3: Curvature (measure of directional changes)
    angles = np.arctan2(dy, dx)
    curvature = float(np.mean(np.abs(np.diff(angles)))) if len(angles) > 1 else 0.0
    
    # Feature 4: Jitter (small random movements characteristic of humans)
    jitter = float(np.mean(np.abs(dx)) + np.mean(np.abs(dy)))
    
    return [velocity_var, accel_var, curvature, jitter]


def simulate_ai_mouse(num_points=100):
    """
    Simulate robotic AI mouse movement (predictable, linear).
    """
    data = []
    for i in range(num_points):
        x = i * 5
        y = 200 + np.sin(i * 0.1) * 10  # Slight wave pattern
        t = i * 0.01
        data.append([x, y, t])
    return data


def simulate_human_mouse(num_points=100):
    """
    Simulate human mouse movement (random, natural variability).
    """
    data = []
    x, y = 100, 100
    for i in range(num_points):
        # Human movements have natural variability
        x += np.random.randint(-15, 15)
        y += np.random.randint(-15, 15)
        t = i * (0.01 + np.random.uniform(-0.003, 0.003))
        data.append([x, y, t])
    return data
